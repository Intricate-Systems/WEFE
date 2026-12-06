#include "wefe/writer.hpp"

#include <algorithm>
#include <cstring>
#include <fstream>
#include <functional>
#include <string>

#include "wefe/headers.hpp"
#include "wefe/image.hpp"
#include "wefe/section.hpp"
#include "wefe/text.hpp"

namespace wefe {

namespace {

constexpr std::uint32_t FallbackSectionAlignment = 0x1000;
constexpr std::uint32_t FallbackFileAlignment = 0x200;
constexpr std::uint32_t MetadataBlobAlignment = 8;

std::uint32_t NormalizeAlignment(std::uint32_t value, std::uint32_t fallback, const char* what) {
    if (value == 0) {
        return fallback;
    }
    if (!IsPowerOfTwo(value) || value < 0x200) {
        throw Error(ErrorCode::InvalidAlignment,
                    std::string(what) + " 0x" + Hex(value) + " is not a valid power of two >= 0x200");
    }
    return value;
}

bool NeedsMetadataSection(const PeImage& image) {
    return image.ImportDirectory().Modified() || image.ExportDirectory().Modified() ||
           image.ResourceDirectory().Modified() || image.RelocationDirectory().Modified() ||
           image.Tls().Modified() || image.Exceptions().Modified() ||
           image.LoadConfig().Modified() || image.Debug().Modified() ||
           image.DelayImportDirectory().Modified() || image.BoundImportDirectory().Modified() ||
           image.Clr().Modified();
}

struct PendingDirectory {
    DirectoryIndex Index;
    DirectoryBlob Blob;
    bool Clear = false;
};

} // namespace

ImageWriter::ImageWriter(const PeImage& image) : m_Image(image) {}

WriteResult ImageWriter::Build(const WriteOptions& options) const {
    const PeImage& image = m_Image;
    if (!image.IsValid()) {
        throw Error(ErrorCode::InvalidState, "cannot write an image that failed to parse");
    }
    if (!image.IsPe32Plus()) {
        throw Error(ErrorCode::UnsupportedFormat, "WEFE writes PE32+ images only");
    }

    WriteResult result;

    const std::uint32_t sectionAlignment =
        NormalizeAlignment(options.SectionAlignment.value_or(image.SectionAlignment()),
                           FallbackSectionAlignment, "section alignment");
    const std::uint32_t fileAlignment =
        NormalizeAlignment(options.FileAlignment.value_or(image.FileAlignment()), FallbackFileAlignment,
                           "file alignment");
    if (sectionAlignment < fileAlignment) {
        throw Error(ErrorCode::InvalidAlignment, "section alignment is smaller than file alignment");
    }

    std::vector<Section> sections = image.Sections();

    bool relayout = image.IsImageLayout() || options.AllowRelayout;
    for (const Section& section : sections) {
        if (!section.Added() && section.SizeOfRawData() != section.Data().size()) {
            if (!options.AllowRelayout) {
                throw Error(ErrorCode::LayoutConflict,
                            "section '" + section.Name() +
                                "' changed size and cannot be written in place; enable AllowRelayout");
            }
            relayout = true;
        }
    }

    OptionalHeader optional = image.Optional();
    CoffHeader coff = image.Coff();

    optional.SectionAlignment = sectionAlignment;
    optional.FileAlignment = fileAlignment;

    const bool willPublishMetadata = NeedsMetadataSection(image);
    const std::uint64_t sectionTableEnd = static_cast<std::uint64_t>(image.SectionTableOffset()) +
                                          (sections.size() + (willPublishMetadata ? 1 : 0)) *
                                              SectionHeaderSize;
    std::uint64_t headerSize =
        relayout ? AlignUp<std::uint64_t>(sectionTableEnd, fileAlignment)
                 : AlignUp<std::uint64_t>(
                       std::max<std::uint64_t>(sectionTableEnd, image.SizeOfHeaders()), fileAlignment);
    if (!relayout && willPublishMetadata) {
        std::uint64_t firstRawOffset = 0;
        bool foundRawSection = false;
        for (const Section& section : sections) {
            if (section.SizeOfRawData() != 0) {
                firstRawOffset = foundRawSection
                                     ? std::min<std::uint64_t>(firstRawOffset,
                                                               section.PointerToRawData())
                                     : section.PointerToRawData();
                foundRawSection = true;
            }
        }
        if (foundRawSection && headerSize > firstRawOffset) {
            // The extra metadata section header no longer fits in front of the existing section
            // data, so re-pack instead of writing a section table over raw bytes.
            relayout = true;
            headerSize = AlignUp<std::uint64_t>(sectionTableEnd, fileAlignment);
        }
    }

    const auto padSection = [fileAlignment](Section& section) {
        if (section.Data().size() % fileAlignment != 0) {
            Bytes padded = section.Data();
            padded.resize(
                static_cast<std::size_t>(AlignUp<std::uint64_t>(padded.size(), fileAlignment)), 0);
            section.SetData(std::move(padded));
        }
    };

    if (relayout) {
        Rva rvaCursor = static_cast<Rva>(AlignUp<std::uint64_t>(headerSize, sectionAlignment));
        std::uint64_t rawCursor = headerSize;
        for (Section& section : sections) {
            padSection(section);
            const Rva rva = static_cast<Rva>(AlignUp<std::uint64_t>(rvaCursor, sectionAlignment));
            const std::uint64_t raw = AlignUp<std::uint64_t>(rawCursor, fileAlignment);
            section.SetVirtualAddress(rva);
            section.SetPointerToRawData(static_cast<std::uint32_t>(raw));
            const std::uint64_t extent =
                std::max<std::uint64_t>(section.VirtualSize(), section.SizeOfRawData());
            rvaCursor = static_cast<Rva>(rva + extent);
            rawCursor = raw + section.SizeOfRawData();
        }
        result.RelaidOut = true;
        result.Notes.push_back("sections were re-packed; inter-section gaps were not preserved");
    } else {
        for (Section& section : sections) {
            padSection(section);
            if (section.SizeOfRawData() > 0 && section.PointerToRawData() < headerSize) {
                throw Error(ErrorCode::LayoutConflict,
                            "section '" + section.Name() +
                                "' would overlap the header region; enable AllowRelayout");
            }
        }
        for (std::size_t left = 0; left < sections.size(); ++left) {
            for (std::size_t right = left + 1; right < sections.size(); ++right) {
                const Section& a = sections[left];
                const Section& b = sections[right];
                if (a.SizeOfRawData() == 0 || b.SizeOfRawData() == 0) {
                    continue;
                }
                if (a.PointerToRawData() < b.PointerToRawData() + b.SizeOfRawData() &&
                    b.PointerToRawData() < a.PointerToRawData() + a.SizeOfRawData()) {
                    throw Error(ErrorCode::LayoutConflict,
                                "sections '" + a.Name() + "' and '" + b.Name() +
                                    "' overlap after modification; enable AllowRelayout");
                }
            }
        }
    }

    // ---- directories that must be republished -------------------------------------------------
    std::vector<PendingDirectory> pending;
    const auto addDirectory = [&pending](DirectoryIndex index, DirectoryBlob blob) {
        pending.push_back(PendingDirectory{index, std::move(blob), false});
    };

    if (image.ImportDirectory().Modified()) {
        addDirectory(DirectoryIndex::Import, image.ImportDirectory().Serialize());
    }
    if (image.ExportDirectory().Modified()) {
        addDirectory(DirectoryIndex::Export, image.ExportDirectory().Serialize());
    }
    if (image.ResourceDirectory().Modified()) {
        addDirectory(DirectoryIndex::Resource, image.ResourceDirectory().Serialize());
    }
    if (image.RelocationDirectory().Modified()) {
        addDirectory(DirectoryIndex::BaseRelocation, image.RelocationDirectory().Serialize());
    }
    if (image.Tls().Modified()) {
        addDirectory(DirectoryIndex::Tls, image.Tls().Serialize());
    }
    if (image.Exceptions().Modified()) {
        addDirectory(DirectoryIndex::Exception, image.Exceptions().Serialize());
    }
    if (image.LoadConfig().Modified()) {
        addDirectory(DirectoryIndex::LoadConfig, image.LoadConfig().Serialize());
    }
    if (image.Debug().Modified()) {
        addDirectory(DirectoryIndex::Debug, image.Debug().Serialize());
    }
    if (image.DelayImportDirectory().Modified()) {
        addDirectory(DirectoryIndex::DelayImport, image.DelayImportDirectory().Serialize());
    }
    if (image.BoundImportDirectory().Modified()) {
        if (image.BoundImportDirectory().Descriptors().empty()) {
            pending.push_back(PendingDirectory{DirectoryIndex::BoundImport, DirectoryBlob{}, true});
        } else {
            addDirectory(DirectoryIndex::BoundImport, image.BoundImportDirectory().Serialize());
        }
    }

    // Edited CLR metadata is not a data directory of its own: the loader finds it through the
    // CLR header's metadata field, so the rebuilt blob is published and that field is patched.
    const bool clrModified = image.Clr().Modified();
    Bytes clrMetadataBlob;
    Rva clrMetadataRva = 0;
    std::uint32_t clrMetadataSize = 0;
    if (clrModified) {
        clrMetadataBlob = image.Clr().SerializeMetadata();
    }

    if (!pending.empty() || clrModified) {
        std::string baseName = options.MetadataSectionName.empty() ? ".wefedata"
                                                                  : options.MetadataSectionName;
        if (baseName.size() > MaxSectionNameLength) {
            baseName = baseName.substr(0, MaxSectionNameLength);
        }
        std::string name = baseName;
        int suffix = 0;
        const auto exists = [&sections](const std::string& candidateName) {
            return std::any_of(sections.begin(), sections.end(),
                               [&candidateName](const Section& section) {
                                   return IEquals(section.Name(), candidateName);
                               });
        };
        while (exists(name)) {
            const std::string stem = baseName.size() > 2 ? baseName.substr(0, baseName.size() - 2)
                                                          : baseName;
            name = stem + std::to_string(++suffix);
        }

        Rva rvaCursor = static_cast<Rva>(headerSize);
        std::uint64_t rawCursor = headerSize;
        for (const Section& section : sections) {
            rvaCursor = static_cast<Rva>(std::max<std::uint64_t>(
                AlignUp<std::uint64_t>(rvaCursor, sectionAlignment),
                static_cast<std::uint64_t>(section.VirtualAddress()) + section.VirtualExtent()));
            rawCursor = std::max<std::uint64_t>(
                rawCursor, static_cast<std::uint64_t>(section.PointerToRawData()) + section.SizeOfRawData());
        }

        Section metadata(name, SectionCharacteristics::InitializedData | SectionCharacteristics::Read);
        const Rva metadataRva = static_cast<Rva>(AlignUp<std::uint64_t>(rvaCursor, sectionAlignment));
        const std::uint64_t metadataRawOffset = AlignUp<std::uint64_t>(rawCursor, fileAlignment);
        metadata.SetVirtualAddress(metadataRva);
        metadata.SetPointerToRawData(static_cast<std::uint32_t>(metadataRawOffset));
        metadata.SetAdded(true);

        // First pass: reserve aligned slots so every blob base is known before rebasing.
        std::vector<std::size_t> offsets;
        offsets.reserve(pending.size());
        std::size_t cursor = 0;
        for (const PendingDirectory& entry : pending) {
            cursor = static_cast<std::size_t>(AlignUp<std::uint64_t>(cursor, MetadataBlobAlignment));
            offsets.push_back(cursor);
            cursor += entry.Blob.Size();
        }
        std::size_t clrOffset = 0;
        if (clrModified) {
            cursor = static_cast<std::size_t>(AlignUp<std::uint64_t>(cursor, MetadataBlobAlignment));
            clrOffset = cursor;
            cursor += clrMetadataBlob.size();
        }
        const std::size_t metadataTotal = static_cast<std::size_t>(
            AlignUp<std::uint64_t>(cursor, MetadataBlobAlignment));

        for (std::size_t index = 0; index < pending.size(); ++index) {
            const Rva blobBase = static_cast<Rva>(metadataRva + offsets[index]);
            const auto resolveFileOffset = [&sections, metadataRva, metadataRawOffset,
                                            metadataTotal](Rva rva) -> std::uint64_t {
                if (rva >= metadataRva && rva - metadataRva < metadataTotal) {
                    return metadataRawOffset + (rva - metadataRva);
                }
                for (const Section& section : sections) {
                    const std::uint64_t begin = section.VirtualAddress();
                    if (rva < begin) {
                        continue;
                    }
                    const std::uint64_t delta = rva - begin;
                    if (delta < section.SizeOfRawData()) {
                        return section.PointerToRawData() + delta;
                    }
                }
                return 0;
            };

            const Bytes serialized =
                pending[index].Blob.Rebase(blobBase, image.ImageBase(), resolveFileOffset);

            DataDirectory directory;
            if (!pending[index].Clear) {
                directory.Address = blobBase;
                directory.Size =
                    static_cast<std::uint32_t>(pending[index].Blob.DeclaredSize());
            }
            optional.Directories[DirectoryOrdinal(pending[index].Index)] = directory;

            // Keep the rebased bytes for the second pass.
            pending[index].Blob.Data = serialized;
            pending[index].Blob.Patches.clear();
        }

        Bytes metadataData(metadataTotal, 0);
        if (clrModified && !clrMetadataBlob.empty()) {
            std::memcpy(metadataData.data() + clrOffset, clrMetadataBlob.data(),
                        clrMetadataBlob.size());
            result.Notes.push_back("rebuilt clr metadata at rva 0x" +
                                   Hex(metadataRva + clrOffset) + " (" +
                                   std::to_string(clrMetadataBlob.size()) + " bytes)");
        }
        for (std::size_t index = 0; index < pending.size(); ++index) {
            if (!pending[index].Blob.Data.empty()) {
                std::memcpy(metadataData.data() + offsets[index], pending[index].Blob.Data.data(),
                            pending[index].Blob.Data.size());
            }
            result.Notes.push_back("rebuilt " + std::string(ToString(pending[index].Index)) +
                                   " directory at rva 0x" + Hex(optional.Directories[
                                       DirectoryOrdinal(pending[index].Index)].Address) + " (" +
                                   std::to_string(optional.Directories[
                                       DirectoryOrdinal(pending[index].Index)].Size) +
                                   " bytes)");
        }

        metadataData.resize(
            static_cast<std::size_t>(AlignUp<std::uint64_t>(metadataData.size(), fileAlignment)), 0);
        metadata.SetData(std::move(metadataData));
        clrMetadataRva = static_cast<Rva>(metadataRva + clrOffset);
        clrMetadataSize = static_cast<std::uint32_t>(clrMetadataBlob.size());
        sections.push_back(std::move(metadata));
        result.Notes.push_back("published rebuilt directories in section '" + name + "' at rva 0x" +
                               Hex(metadataRva));
        result.Notes.push_back("metadata section consumes " + std::to_string(metadataTotal) + " bytes");
    }

    // ---- certificates and overlay -------------------------------------------------------------
    const Certificates& certificates = image.CertificatesTable();
    const bool certificatesModified = certificates.Modified();
    const Bytes& overlay = image.Overlay();
    const bool overlayInFile = !overlay.empty();

    Bytes overlayBody;
    Bytes overlayTail;
    DataDirectory security = image.Directory(DirectoryIndex::Security);
    if (overlayInFile) {
        const bool certInsideOverlay =
            security.Present() && security.Address >= image.OverlayOffset() &&
            security.Address + security.Size <= image.OverlayOffset() + overlay.size();
        if (certificatesModified && certInsideOverlay) {
            const std::size_t certificateStart =
                static_cast<std::size_t>(security.Address - image.OverlayOffset());
            const std::size_t certificateEnd = certificateStart + security.Size;
            overlayBody.assign(overlay.begin(), overlay.begin() + static_cast<std::ptrdiff_t>(certificateStart));
            overlayTail.assign(overlay.begin() + static_cast<std::ptrdiff_t>(certificateEnd),
                               overlay.end());
        } else {
            overlayBody = overlay;
        }
    }

    std::uint64_t maxRawEnd = headerSize;
    Rva maxRva = static_cast<Rva>(headerSize);
    for (const Section& section : sections) {
        maxRawEnd = std::max<std::uint64_t>(
            maxRawEnd, static_cast<std::uint64_t>(section.PointerToRawData()) + section.SizeOfRawData());
        maxRva = std::max<Rva>(
            maxRva, static_cast<Rva>(static_cast<std::uint64_t>(section.VirtualAddress()) +
                                     std::max(section.VirtualSize(), section.SizeOfRawData())));
    }

    std::uint64_t newOverlayOffset = maxRawEnd;
    if (!image.IsImageLayout() && !relayout) {
        // Without a relayout the original file tail stays where it was, including the padding
        // between the last section and the overlay.
        newOverlayOffset = std::max<std::uint64_t>(newOverlayOffset, image.OverlayOffset());
    }

    if (coff.PointerToSymbolTable != 0) {
        if (!options.PreserveOverlay) {
            coff.PointerToSymbolTable = 0;
            coff.NumberOfSymbols = 0;
            result.Discarded.push_back("coff symbol and string tables were dropped with the overlay");
        } else if (!image.IsImageLayout() &&
                   image.Coff().PointerToSymbolTable >= image.OverlayOffset() &&
                   image.Coff().PointerToSymbolTable <= image.RawFile().size()) {
            const std::uint64_t delta =
                image.Coff().PointerToSymbolTable - image.OverlayOffset();
            if (delta < overlay.size()) {
                coff.PointerToSymbolTable = static_cast<std::uint32_t>(newOverlayOffset + delta);
            }
        }
    }
    Bytes certificateTable;
    if (certificatesModified) {
        certificateTable = certificates.Serialize();
    }

    std::uint64_t certificateOffset = 0;
    std::uint32_t certificateSize = 0;
    std::uint64_t totalSize = maxRawEnd;

    if (options.PreserveOverlay) {
        totalSize = std::max<std::uint64_t>(totalSize,
                                            newOverlayOffset + overlayBody.size() + overlayTail.size());
        if (certificatesModified) {
            if (!certificateTable.empty()) {
                certificateOffset = AlignUp<std::uint64_t>(totalSize, 8);
                certificateSize = static_cast<std::uint32_t>(certificateTable.size());
                totalSize = certificateOffset + certificateSize;
            }
            security = DataDirectory{};
        } else if (security.Present() && overlayInFile) {
            const std::uint64_t certificateStart =
                security.Address >= image.OverlayOffset() ? security.Address - image.OverlayOffset() : 0;
            certificateOffset = newOverlayOffset + certificateStart;
            certificateSize = security.Size;
            totalSize = std::max<std::uint64_t>(totalSize, certificateOffset + certificateSize);
        }
    } else {
        if (overlayInFile) {
            result.Discarded.push_back("overlay of " + std::to_string(overlay.size()) +
                                       " bytes was dropped");
        }
        security = DataDirectory{};
        if (certificatesModified && !certificateTable.empty()) {
            certificateOffset = AlignUp<std::uint64_t>(totalSize, 8);
            certificateSize = static_cast<std::uint32_t>(certificateTable.size());
            totalSize = certificateOffset + certificateSize;
        }
    }

    result.Data.assign(static_cast<std::size_t>(totalSize), 0);

    if (!image.IsImageLayout()) {
        std::uint64_t preserveEnd =
            std::min<std::uint64_t>(static_cast<std::uint64_t>(image.RawFile().size()),
                                    image.OverlayOffset());
        if (relayout) {
            preserveEnd = std::min<std::uint64_t>(
                {static_cast<std::uint64_t>(image.RawFile().size()), headerSize,
                 static_cast<std::uint64_t>(image.SizeOfHeaders())});
        }
        const std::uint64_t copyLength =
            std::min<std::uint64_t>(preserveEnd, static_cast<std::uint64_t>(result.Data.size()));
        if (copyLength > 0) {
            std::memcpy(result.Data.data(), image.RawFile().data(), static_cast<std::size_t>(copyLength));
        }
        if (!relayout && options.ScrubRemovedSections) {
            for (const RemovedRange& range : image.RemovedRanges()) {
                if (range.Offset >= result.Data.size()) {
                    continue;
                }
                const std::size_t length = static_cast<std::size_t>(
                    std::min<std::uint64_t>(range.Size, result.Data.size() - range.Offset));
                std::memset(result.Data.data() + range.Offset, 0, length);
            }
        }
    }

    Writer writer(result.Data);

    DosHeader dos = image.Dos();
    if (image.IsImageLayout()) {
        dos.PeOffset = static_cast<std::uint32_t>(image.PeOffset());
    }
    dos.WriteTo(writer, 0);
    if (options.PreserveDosStub && !image.DosStub().empty()) {
        writer.PutBytes(DosHeaderSize, AsBytes(image.DosStub()));
    }
    writer.PutU32(image.PeOffset(), PeSignature);

    coff.NumberOfSections = static_cast<std::uint16_t>(sections.size());
    coff.SizeOfOptionalHeader =
        static_cast<std::uint16_t>(OptionalHeader32PlusSize + DirectoryCount * DataDirectoryEntrySize);
    if (options.Timestamp != 0) {
        coff.TimeDateStamp = options.Timestamp;
    }
    coff.WriteTo(writer, image.CoffHeaderOffset());

    std::uint32_t sizeOfCode = 0;
    std::uint32_t sizeOfInitializedData = 0;
    std::uint32_t sizeOfUninitializedData = 0;
    for (const Section& section : sections) {
        if (section.IsExecutable()) {
            sizeOfCode += section.SizeOfRawData();
        } else if (HasFlag(section.Characteristics(), SectionCharacteristics::UninitializedData)) {
            sizeOfUninitializedData += section.VirtualSize() > section.SizeOfRawData()
                                           ? section.VirtualSize() - section.SizeOfRawData()
                                           : 0;
        } else {
            sizeOfInitializedData += section.SizeOfRawData();
        }
    }

    // Keep the summary fields of an untouched image exactly as they were. Real images do not
    // always follow the sum-of-sections rule, and a no-op rebuild should not rewrite them.
    if (image.Dirty() || willPublishMetadata || relayout) {
        optional.SizeOfHeaders = static_cast<std::uint32_t>(headerSize);
        optional.SizeOfCode = sizeOfCode;
        optional.SizeOfInitializedData = sizeOfInitializedData;
        optional.SizeOfUninitializedData = sizeOfUninitializedData;
        optional.SizeOfImage = static_cast<std::uint32_t>(AlignUp<std::uint64_t>(
            std::max<std::uint64_t>(maxRva, headerSize), sectionAlignment));
    }
    if (options.RecomputeChecksum) {
        optional.CheckSum = 0;
    }
    optional.Directory(DirectoryIndex::Security) = security;
    optional.WriteTo(writer, image.OptionalHeaderOffset());

    for (std::size_t index = 0; index < sections.size(); ++index) {
        const SectionHeader header = sections[index].Header();
        header.WriteTo(writer, image.SectionTableOffset() + index * SectionHeaderSize);
    }

    for (const Section& section : sections) {
        if (section.SizeOfRawData() == 0) {
            continue;
        }
        if (static_cast<std::uint64_t>(section.PointerToRawData()) + section.Data().size() >
            result.Data.size()) {
            throw Error(ErrorCode::LayoutConflict,
                        "section '" + section.Name() + "' does not fit in the output image");
        }
        writer.PutBytes(section.PointerToRawData(), AsBytes(section.Data()));
    }

    if (clrModified && clrMetadataSize != 0) {
        // Find the CLR header in the output layout. Sections keep their order, so the original
        // section that held the header identifies the new address after a relayout.
        const Rva originalHeaderRva = image.Directory(DirectoryIndex::ClrRuntime).Address;
        const std::vector<Section> originalSections = image.Sections();
        Rva headerRva = originalHeaderRva;
        std::uint64_t headerFileOffset = 0;
        bool located = false;
        for (std::size_t index = 0; index < originalSections.size() && index < sections.size();
             ++index) {
            const Section& original = originalSections[index];
            if (originalHeaderRva < original.VirtualAddress() ||
                originalHeaderRva - original.VirtualAddress() >=
                    std::max(original.VirtualSize(), original.SizeOfRawData())) {
                continue;
            }
            const std::uint64_t delta = originalHeaderRva - original.VirtualAddress();
            headerRva = static_cast<Rva>(sections[index].VirtualAddress() + delta);
            headerFileOffset = sections[index].PointerToRawData() + delta;
            located = true;
            break;
        }
        if (!located) {
            for (const Section& section : sections) {
                if (originalHeaderRva < section.VirtualAddress() ||
                    originalHeaderRva - section.VirtualAddress() >= section.SizeOfRawData()) {
                    continue;
                }
                headerRva = originalHeaderRva;
                headerFileOffset = section.PointerToRawData() +
                                   (originalHeaderRva - section.VirtualAddress());
                located = true;
                break;
            }
        }
        if (!located || headerFileOffset + 16 > result.Data.size()) {
            throw Error(ErrorCode::LayoutConflict,
                        "cannot locate the clr header to republish the rebuilt metadata");
        }
        writer.PutU32(headerFileOffset + 8, clrMetadataRva);
        writer.PutU32(headerFileOffset + 12, clrMetadataSize);
        optional.Directories[DirectoryOrdinal(DirectoryIndex::ClrRuntime)].Address = headerRva;
        optional.WriteTo(writer, image.OptionalHeaderOffset());
        result.Notes.push_back("patched clr header at rva 0x" + Hex(headerRva) +
                               " to reference the rebuilt metadata");
    }

    if (options.PreserveOverlay) {
        if (!overlayBody.empty()) {
            writer.PutBytes(newOverlayOffset, AsBytes(overlayBody));
        }
        if (!overlayTail.empty()) {
            writer.PutBytes(newOverlayOffset + overlayBody.size(), AsBytes(overlayTail));
        }
        if (!certificateTable.empty()) {
            writer.PutBytes(certificateOffset, AsBytes(certificateTable));
        }
        if (certificateSize > 0) {
            optional.Directory(DirectoryIndex::Security) =
                DataDirectory{static_cast<Rva>(certificateOffset), certificateSize};
            optional.WriteTo(writer, image.OptionalHeaderOffset());
        }
    }

    if (options.RecomputeChecksum) {
        const std::uint32_t checksum =
            ComputeImageChecksum(AsBytes(result.Data), image.OptionalHeaderOffset() + 64);
        writer.PutU32(image.OptionalHeaderOffset() + 64, checksum);
    }

    for (const std::string& warning : image.Warnings()) {
        result.Notes.push_back("input warning: " + warning);
    }
    if (image.TruncatedSections()) {
        result.Notes.push_back("input image had truncated sections; missing bytes were zero filled");
    }
    if (certificatesModified) {
        result.Notes.push_back(certificateTable.empty() ? "certificate table cleared"
                                                       : "certificate table rebuilt");
    }
    if (certificates.Signed()) {
        result.SignatureInvalidated = image.Dirty();
        if (result.SignatureInvalidated) {
            result.Notes.push_back(
                "the embedded signature no longer covers the written image");
        }
    }

    return result;
}

void ImageWriter::SaveToFile(const std::filesystem::path& path, const WriteOptions& options) const {
    const WriteResult result = Build(options);
    std::ofstream stream(path, std::ios::binary | std::ios::trunc);
    if (!stream) {
        throw Error(ErrorCode::IoFailure, "cannot open '" + path.string() + "' for writing");
    }
    if (!result.Data.empty()) {
        stream.write(reinterpret_cast<const char*>(result.Data.data()),
                     static_cast<std::streamsize>(result.Data.size()));
    }
    if (!stream) {
        throw Error(ErrorCode::IoFailure, "failed to write '" + path.string() + "'");
    }
}

} // namespace wefe
