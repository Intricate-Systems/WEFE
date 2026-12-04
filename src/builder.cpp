#include "wefe/builder.hpp"

#include <algorithm>
#include <cstring>
#include <map>

#include "wefe/error.hpp"
#include "wefe/headers.hpp"
#include "wefe/text.hpp"

namespace wefe {

namespace {

enum class FixupKind : std::uint8_t {
    Rva,
    Va,
    VaFromRva,
    FileOffset,
};

struct Fixup {
    std::size_t Offset = 0;
    FixupKind Kind = FixupKind::Rva;
};

struct PendingSection {
    std::string Name;
    Bytes Data;
    SectionCharacteristics Characteristics = SectionCharacteristics::None;
    Rva VirtualAddress = 0;
    std::uint32_t RawOffset = 0;
    std::vector<Fixup> Fixups = {};
};

void PadBytes(Bytes& buffer, std::size_t alignment, std::uint8_t fill = 0) {
    if (alignment <= 1) {
        return;
    }
    const std::size_t remainder = buffer.size() % alignment;
    if (remainder != 0) {
        buffer.insert(buffer.end(), alignment - remainder, fill);
    }
}

void AppendU16(Bytes& buffer, std::uint16_t value) {
    buffer.push_back(static_cast<std::uint8_t>(value & 0xFF));
    buffer.push_back(static_cast<std::uint8_t>((value >> 8) & 0xFF));
}

void AppendU32(Bytes& buffer, std::uint32_t value) {
    for (int shift = 0; shift < 32; shift += 8) {
        buffer.push_back(static_cast<std::uint8_t>((value >> shift) & 0xFF));
    }
}

void AppendU64(Bytes& buffer, std::uint64_t value) {
    for (int shift = 0; shift < 64; shift += 8) {
        buffer.push_back(static_cast<std::uint8_t>((value >> shift) & 0xFF));
    }
}

void AppendString(Bytes& buffer, std::string_view text) {
    buffer.insert(buffer.end(), text.begin(), text.end());
    buffer.push_back(0);
}

void PutU16At(Bytes& buffer, std::size_t offset, std::uint16_t value) {
    buffer[offset] = static_cast<std::uint8_t>(value & 0xFF);
    buffer[offset + 1] = static_cast<std::uint8_t>((value >> 8) & 0xFF);
}

void PutU32At(Bytes& buffer, std::size_t offset, std::uint32_t value) {
    for (int byte = 0; byte < 4; ++byte) {
        buffer[offset + static_cast<std::size_t>(byte)] =
            static_cast<std::uint8_t>((value >> (byte * 8)) & 0xFF);
    }
}

void PutU64At(Bytes& buffer, std::size_t offset, std::uint64_t value) {
    for (int byte = 0; byte < 8; ++byte) {
        buffer[offset + static_cast<std::size_t>(byte)] =
            static_cast<std::uint8_t>((value >> (byte * 8)) & 0xFF);
    }
}

std::uint32_t ReadU32At(const Bytes& buffer, std::size_t offset) {
    return static_cast<std::uint32_t>(buffer[offset]) |
           (static_cast<std::uint32_t>(buffer[offset + 1]) << 8) |
           (static_cast<std::uint32_t>(buffer[offset + 2]) << 16) |
           (static_cast<std::uint32_t>(buffer[offset + 3]) << 24);
}

std::uint64_t ReadU64At(const Bytes& buffer, std::size_t offset) {
    return static_cast<std::uint64_t>(ReadU32At(buffer, offset)) |
           (static_cast<std::uint64_t>(ReadU32At(buffer, offset + 4)) << 32);
}

} // namespace

ImageBuilder::ImageBuilder(Subsystem subsystem) : m_Subsystem(subsystem) {}

void ImageBuilder::SetSubsystem(Subsystem subsystem) noexcept { m_Subsystem = subsystem; }
void ImageBuilder::SetMachine(Machine machine) noexcept { m_Machine = machine; }
void ImageBuilder::SetImageBase(std::uint64_t imageBase) noexcept { m_ImageBase = imageBase; }
void ImageBuilder::SetEntryPoint(Rva rva) noexcept { m_EntryPoint = rva; }

void ImageBuilder::SetDll(bool dll) noexcept {
    m_Dll = dll;
    if (dll) {
        m_FileCharacteristics = m_FileCharacteristics | FileCharacteristics::Dll;
    } else {
        m_FileCharacteristics = static_cast<FileCharacteristics>(
            static_cast<std::uint16_t>(m_FileCharacteristics) &
            ~static_cast<std::uint16_t>(FileCharacteristics::Dll));
    }
}

void ImageBuilder::SetConsoleApplication() noexcept {
    m_Subsystem = Subsystem::WindowsCui;
    m_OsMajorVersion = 6;
    m_OsMinorVersion = 0;
}

void ImageBuilder::SetDriver(std::uint16_t osMajor) noexcept {
    m_Subsystem = Subsystem::Native;
    m_OsMajorVersion = osMajor;
    m_OsMinorVersion = 0;
    SetDll(true);
    m_DllCharacteristics = m_DllCharacteristics | DllCharacteristics::WdmDriver;
}

void ImageBuilder::SetUefiApplication() noexcept {
    m_Subsystem = Subsystem::EfiApplication;
    m_OsMajorVersion = 10;
    m_OsMinorVersion = 0;
}

void ImageBuilder::SetSectionAlignment(std::uint32_t value) noexcept { m_SectionAlignment = value; }
void ImageBuilder::SetFileAlignment(std::uint32_t value) noexcept { m_FileAlignment = value; }
void ImageBuilder::SetTimestamp(std::uint32_t value) noexcept { m_Timestamp = value; }
void ImageBuilder::SetChecksumEnabled(bool enabled) noexcept { m_Checksum = enabled; }
void ImageBuilder::SetPdbPath(std::string path) { m_PdbPath = std::move(path); }

void ImageBuilder::AddDllCharacteristic(DllCharacteristics characteristic) noexcept {
    m_DllCharacteristics = m_DllCharacteristics | characteristic;
}

void ImageBuilder::AddFileCharacteristic(FileCharacteristics characteristic) noexcept {
    m_FileCharacteristics = m_FileCharacteristics | characteristic;
}

void ImageBuilder::SetStackSizes(std::uint64_t reserve, std::uint64_t commit) noexcept {
    m_StackReserve = reserve;
    m_StackCommit = commit;
}

void ImageBuilder::AddSection(std::string name, Bytes data, SectionCharacteristics characteristics) {
    if (name.size() > MaxSectionNameLength) {
        throw Error(ErrorCode::InvalidArgument, "section name '" + name + "' is too long");
    }
    SectionSpec spec;
    spec.Name = std::move(name);
    spec.Data = std::move(data);
    spec.Characteristics = characteristics;
    m_Sections.push_back(std::move(spec));
}

void ImageBuilder::AddImport(std::string library, BuilderImportSymbol symbol) {
    for (BuilderImportLibrary& existing : m_Imports) {
        if (IEquals(existing.Name, library)) {
            existing.Symbols.push_back(std::move(symbol));
            return;
        }
    }
    BuilderImportLibrary entry;
    entry.Name = std::move(library);
    entry.Symbols.push_back(std::move(symbol));
    m_Imports.push_back(std::move(entry));
}

void ImageBuilder::AddExport(BuilderExport symbol) { m_Exports.push_back(std::move(symbol)); }

void ImageBuilder::AddRelocation(BuilderRelocation relocation) { m_Relocations.push_back(relocation); }

void ImageBuilder::SetTlsCallbacks(const std::vector<Rva>& callbacks) {
    m_TlsCallbacks = callbacks;
    m_TlsEnabled = true;
}

void ImageBuilder::SetDosStub(Bytes stub) { m_DosStub = std::move(stub); }

Bytes ImageBuilder::Build() const {
    if (m_Sections.empty()) {
        throw Error(ErrorCode::InvalidState, "image builder requires at least one section");
    }
    if (!IsPowerOfTwo(m_SectionAlignment) || m_SectionAlignment < 0x200) {
        throw Error(ErrorCode::InvalidAlignment, "invalid section alignment");
    }
    if (!IsPowerOfTwo(m_FileAlignment) || m_FileAlignment < 0x200) {
        throw Error(ErrorCode::InvalidAlignment, "invalid file alignment");
    }

    std::vector<PendingSection> sections;
    sections.reserve(m_Sections.size() + 4);
    for (const SectionSpec& spec : m_Sections) {
        PendingSection section;
        section.Name = spec.Name;
        section.Data = spec.Data;
        section.Characteristics = spec.Characteristics;
        sections.push_back(std::move(section));
    }

    const auto makeSection = [](std::string name, SectionCharacteristics characteristics) {
        PendingSection section;
        section.Name = std::move(name);
        section.Characteristics = characteristics;
        return section;
    };

    // ---- imports ----
    if (!m_Imports.empty()) {
        PendingSection idata = makeSection(".idata", SectionCharacteristics::InitializedData |
                                                        SectionCharacteristics::Read |
                                                        SectionCharacteristics::Write);
        Bytes& data = idata.Data;
        data.resize((m_Imports.size() + 1) * 20, 0);

        for (std::size_t index = 0; index < m_Imports.size(); ++index) {
            const BuilderImportLibrary& library = m_Imports[index];
            const std::size_t descriptor = index * 20;

            const std::size_t nameOffset = data.size();
            AppendString(data, library.Name);
            PutU32At(data, descriptor + 12, static_cast<std::uint32_t>(nameOffset));
            idata.Fixups.push_back({descriptor + 12, FixupKind::Rva});

            const std::size_t iltOffset = data.size();
            for (const BuilderImportSymbol& symbol : library.Symbols) {
                if (symbol.ByOrdinal) {
                    AppendU64(data, 0x8000000000000000ull | symbol.Ordinal);
                } else {
                    AppendU64(data, 0);
                }
            }
            AppendU64(data, 0);

            const std::size_t iatOffset = data.size();
            for (const BuilderImportSymbol& symbol : library.Symbols) {
                if (symbol.ByOrdinal) {
                    AppendU64(data, 0x8000000000000000ull | symbol.Ordinal);
                } else {
                    AppendU64(data, 0);
                }
            }
            AppendU64(data, 0);

            PutU32At(data, descriptor + 0, static_cast<std::uint32_t>(iltOffset));
            idata.Fixups.push_back({descriptor + 0, FixupKind::Rva});
            PutU32At(data, descriptor + 16, static_cast<std::uint32_t>(iatOffset));
            idata.Fixups.push_back({descriptor + 16, FixupKind::Rva});

            for (std::size_t symbolIndex = 0; symbolIndex < library.Symbols.size(); ++symbolIndex) {
                const BuilderImportSymbol& symbol = library.Symbols[symbolIndex];
                if (symbol.ByOrdinal) {
                    continue;
                }
                const std::size_t hintOffset = data.size();
                AppendU16(data, symbol.Hint);
                AppendString(data, symbol.Name);
                const std::size_t iltSlot = iltOffset + symbolIndex * 8;
                const std::size_t iatSlot = iatOffset + symbolIndex * 8;
                PutU32At(data, iltSlot, static_cast<std::uint32_t>(hintOffset));
                PutU32At(data, iatSlot, static_cast<std::uint32_t>(hintOffset));
                idata.Fixups.push_back({iltSlot, FixupKind::Rva});
                idata.Fixups.push_back({iatSlot, FixupKind::Rva});
            }
        }
        sections.push_back(std::move(idata));
    }

    // ---- exports ----
    if (!m_Exports.empty()) {
        PendingSection edata = makeSection(".edata", SectionCharacteristics::InitializedData |
                                                        SectionCharacteristics::Read);
        Bytes& data = edata.Data;
        data.resize(40, 0);

        std::vector<BuilderExport> sorted = m_Exports;
        std::sort(sorted.begin(), sorted.end(), [](const BuilderExport& left, const BuilderExport& right) {
            return left.Name < right.Name;
        });

        std::uint32_t maxOrdinal = 0;
        for (const BuilderExport& symbol : sorted) {
            maxOrdinal = std::max(maxOrdinal, symbol.Ordinal);
        }
        std::uint32_t ordinalBase = maxOrdinal == 0 ? 1 : maxOrdinal;
        for (const BuilderExport& symbol : sorted) {
            if (symbol.Ordinal != 0) {
                ordinalBase = std::min(ordinalBase, symbol.Ordinal);
            }
        }

        const std::size_t moduleNameOffset = data.size();
        AppendString(data, "wefe-image.dll");
        PutU32At(data, 12, static_cast<std::uint32_t>(moduleNameOffset));
        edata.Fixups.push_back({12, FixupKind::Rva});

        const std::size_t addressTableOffset = data.size();
        data.resize(addressTableOffset + static_cast<std::size_t>(maxOrdinal - ordinalBase + 1) * 4, 0);
        PutU32At(data, 28, static_cast<std::uint32_t>(addressTableOffset));
        edata.Fixups.push_back({28, FixupKind::Rva});

        const std::size_t nameTableOffset = data.size();
        data.resize(nameTableOffset + sorted.size() * 4, 0);
        PutU32At(data, 32, static_cast<std::uint32_t>(nameTableOffset));
        edata.Fixups.push_back({32, FixupKind::Rva});

        const std::size_t ordinalTableOffset = data.size();
        data.resize(ordinalTableOffset + sorted.size() * 2, 0);
        PutU32At(data, 36, static_cast<std::uint32_t>(ordinalTableOffset));
        edata.Fixups.push_back({36, FixupKind::Rva});

        for (std::size_t index = 0; index < sorted.size(); ++index) {
            const BuilderExport& symbol = sorted[index];
            const std::size_t slot = addressTableOffset +
                                     static_cast<std::size_t>(symbol.Ordinal - ordinalBase) * 4;
            if (!symbol.Forwarder.empty()) {
                const std::size_t forwarderOffset = data.size();
                AppendString(data, symbol.Forwarder);
                PutU32At(data, slot, static_cast<std::uint32_t>(forwarderOffset));
                edata.Fixups.push_back({slot, FixupKind::Rva});
            } else {
                PutU32At(data, slot, symbol.Address);
            }

            const std::size_t nameOffset = data.size();
            AppendString(data, symbol.Name);
            PutU32At(data, nameTableOffset + index * 4, static_cast<std::uint32_t>(nameOffset));
            edata.Fixups.push_back({nameTableOffset + index * 4, FixupKind::Rva});
            PutU16At(data, ordinalTableOffset + index * 2,
                     static_cast<std::uint16_t>(symbol.Ordinal - ordinalBase));
        }

        PutU32At(data, 16, ordinalBase);
        PutU32At(data, 20, maxOrdinal - ordinalBase + 1);
        PutU32At(data, 24, static_cast<std::uint32_t>(sorted.size()));
        PadBytes(data, 4);
        sections.push_back(std::move(edata));
    }

    // ---- relocations ----
    if (!m_Relocations.empty()) {
        PendingSection reloc = makeSection(".reloc", SectionCharacteristics::InitializedData |
                                                        SectionCharacteristics::Read |
                                                        SectionCharacteristics::Discardable);
        std::map<Rva, std::vector<BuilderRelocation>> blocks;
        for (const BuilderRelocation& relocation : m_Relocations) {
            blocks[relocation.Address & 0xFFFFF000u].push_back(relocation);
        }
        for (const auto& [page, entries] : blocks) {
            const std::size_t count = entries.size() + (entries.size() % 2);
            AppendU32(reloc.Data, page);
            AppendU32(reloc.Data, static_cast<std::uint32_t>(8 + count * 2));
            for (const BuilderRelocation& entry : entries) {
                AppendU16(reloc.Data, static_cast<std::uint16_t>(
                                          (static_cast<std::uint16_t>(entry.Type) << 12) |
                                          (entry.Address & 0x0FFF)));
            }
            if (entries.size() % 2 != 0) {
                AppendU16(reloc.Data, 0);
            }
        }
        sections.push_back(std::move(reloc));
    }

    // ---- tls ----
    if (m_TlsEnabled) {
        PendingSection tls = makeSection(".tls", SectionCharacteristics::InitializedData |
                                                     SectionCharacteristics::Read |
                                                     SectionCharacteristics::Write);
        tls.Data.resize(40, 0);
        const std::size_t indexOffset = tls.Data.size();
        AppendU32(tls.Data, 0);
        PadBytes(tls.Data, 8);
        const std::size_t callbacksOffset = tls.Data.size();
        for (const Rva callback : m_TlsCallbacks) {
            AppendU64(tls.Data, callback);
            tls.Fixups.push_back({tls.Data.size() - 8, FixupKind::VaFromRva});
        }
        AppendU64(tls.Data, 0);

        PutU64At(tls.Data, 16, indexOffset);
        tls.Fixups.push_back({16, FixupKind::Va});
        if (!m_TlsCallbacks.empty()) {
            PutU64At(tls.Data, 24, callbacksOffset);
            tls.Fixups.push_back({24, FixupKind::Va});
        }
        sections.push_back(std::move(tls));
    }

    // ---- debug ----
    if (!m_PdbPath.empty()) {
        PendingSection debug = makeSection(".debug", SectionCharacteristics::InitializedData |
                                                         SectionCharacteristics::Read |
                                                         SectionCharacteristics::Discardable);
        debug.Data.resize(28, 0);
        size_t payloadOffset = debug.Data.size();
        debug.Data.insert(debug.Data.end(), {'R', 'S', 'D', 'S'});
        for (int index = 0; index < 16; ++index) {
            debug.Data.push_back(static_cast<std::uint8_t>(index + 1));
        }
        AppendU32(debug.Data, 1);
        AppendString(debug.Data, m_PdbPath);

        PutU32At(debug.Data, 12, static_cast<std::uint32_t>(DebugType::CodeView));
        PutU32At(debug.Data, 16, static_cast<std::uint32_t>(debug.Data.size() - payloadOffset));
        PutU32At(debug.Data, 20, static_cast<std::uint32_t>(payloadOffset));
        debug.Fixups.push_back({20, FixupKind::Rva});
        PutU32At(debug.Data, 24, static_cast<std::uint32_t>(payloadOffset));
        debug.Fixups.push_back({24, FixupKind::FileOffset});
        sections.push_back(std::move(debug));
    }

    // ---- layout ----
    const std::uint64_t headerSize = AlignUp<std::uint64_t>(
        DosHeaderSize + m_DosStub.size() + 4 + CoffHeaderSize + OptionalHeader32PlusSize +
            DirectoryCount * DataDirectoryEntrySize + sections.size() * SectionHeaderSize + 0x40,
        m_FileAlignment);

    Rva rvaCursor = static_cast<Rva>(AlignUp<std::uint64_t>(headerSize, m_SectionAlignment));
    std::uint32_t rawCursor = static_cast<std::uint32_t>(headerSize);
    for (PendingSection& section : sections) {
        PadBytes(section.Data, m_FileAlignment);
        section.VirtualAddress = rvaCursor;
        section.RawOffset = rawCursor;
        rvaCursor = static_cast<Rva>(AlignUp<std::uint64_t>(
            static_cast<std::uint64_t>(section.VirtualAddress) + section.Data.size(), m_SectionAlignment));
        rawCursor += static_cast<std::uint32_t>(section.Data.size());
    }

    // ---- apply fixups ----
    for (PendingSection& section : sections) {
        for (const Fixup& fixup : section.Fixups) {
            if (fixup.Offset + (fixup.Kind == FixupKind::Va ? 8u : 4u) > section.Data.size()) {
                throw Error(ErrorCode::InternalFailure, "builder fixup lies outside its section");
            }
            switch (fixup.Kind) {
            case FixupKind::Rva: {
                const std::uint32_t relative = ReadU32At(section.Data, fixup.Offset);
                PutU32At(section.Data, fixup.Offset,
                         static_cast<std::uint32_t>(section.VirtualAddress + relative));
                break;
            }
            case FixupKind::Va: {
                const std::uint64_t relative = ReadU64At(section.Data, fixup.Offset);
                PutU64At(section.Data, fixup.Offset,
                         m_ImageBase + section.VirtualAddress + relative);
                break;
            }
            case FixupKind::VaFromRva: {
                PutU64At(section.Data, fixup.Offset, m_ImageBase + ReadU64At(section.Data, fixup.Offset));
                break;
            }
            case FixupKind::FileOffset: {
                const std::uint32_t relative = ReadU32At(section.Data, fixup.Offset);
                PutU32At(section.Data, fixup.Offset,
                         static_cast<std::uint32_t>(section.RawOffset + relative));
                break;
            }
            }
        }
    }

    // ---- headers ----
    Bytes image(headerSize, 0);
    Writer writer(image);

    DosHeader dos;
    dos.PeOffset = static_cast<std::uint32_t>(DosHeaderSize + m_DosStub.size());
    dos.WriteTo(writer, 0);
    if (!m_DosStub.empty()) {
        writer.PutBytes(DosHeaderSize, AsBytes(m_DosStub));
    }
    writer.PutU32(dos.PeOffset, PeSignature);

    CoffHeader coff;
    coff.MachineType = m_Machine;
    coff.NumberOfSections = static_cast<std::uint16_t>(sections.size());
    coff.TimeDateStamp = m_Timestamp;
    coff.SizeOfOptionalHeader =
        static_cast<std::uint16_t>(OptionalHeader32PlusSize + DirectoryCount * DataDirectoryEntrySize);
    coff.Characteristics = m_FileCharacteristics;
    coff.WriteTo(writer, dos.PeOffset + 4);

    OptionalHeader optional;
    optional.ImageBase = m_ImageBase;
    optional.SectionAlignment = m_SectionAlignment;
    optional.FileAlignment = m_FileAlignment;
    optional.AddressOfEntryPoint = m_EntryPoint;
    optional.BaseOfCode = sections.empty() ? 0 : sections.front().VirtualAddress;
    optional.MajorOperatingSystemVersion = m_OsMajorVersion;
    optional.MinorOperatingSystemVersion = m_OsMinorVersion;
    optional.MajorSubsystemVersion = m_OsMajorVersion;
    optional.MinorSubsystemVersion = m_OsMinorVersion;
    optional.SubsystemType = m_Subsystem;
    optional.DllCharacteristicsValue = m_DllCharacteristics;
    optional.SizeOfStackReserve = m_StackReserve;
    optional.SizeOfStackCommit = m_StackCommit;
    optional.SizeOfHeaders = static_cast<std::uint32_t>(headerSize);
    optional.SizeOfImage =
        static_cast<std::uint32_t>(AlignUp<std::uint64_t>(rvaCursor, m_SectionAlignment));

    std::uint32_t sizeOfCode = 0;
    std::uint32_t sizeOfInitializedData = 0;
    for (const PendingSection& section : sections) {
        if (section.Name == ".idata") {
            optional.Directory(DirectoryIndex::Import) =
                DataDirectory{section.VirtualAddress, static_cast<std::uint32_t>(section.Data.size())};
            sizeOfInitializedData += static_cast<std::uint32_t>(section.Data.size());
        } else if (section.Name == ".edata") {
            optional.Directory(DirectoryIndex::Export) =
                DataDirectory{section.VirtualAddress, static_cast<std::uint32_t>(section.Data.size())};
            sizeOfInitializedData += static_cast<std::uint32_t>(section.Data.size());
        } else if (section.Name == ".reloc") {
            optional.Directory(DirectoryIndex::BaseRelocation) =
                DataDirectory{section.VirtualAddress, static_cast<std::uint32_t>(section.Data.size())};
            sizeOfInitializedData += static_cast<std::uint32_t>(section.Data.size());
        } else if (section.Name == ".tls") {
            optional.Directory(DirectoryIndex::Tls) = DataDirectory{section.VirtualAddress, 40};
            sizeOfInitializedData += static_cast<std::uint32_t>(section.Data.size());
        } else if (section.Name == ".debug") {
            optional.Directory(DirectoryIndex::Debug) =
                DataDirectory{section.VirtualAddress, static_cast<std::uint32_t>(28)};
            sizeOfInitializedData += static_cast<std::uint32_t>(section.Data.size());
        } else if (HasFlag(section.Characteristics, SectionCharacteristics::Code) ||
                   HasFlag(section.Characteristics, SectionCharacteristics::Execute)) {
            sizeOfCode += static_cast<std::uint32_t>(section.Data.size());
        } else {
            sizeOfInitializedData += static_cast<std::uint32_t>(section.Data.size());
        }
    }
    optional.SizeOfCode = sizeOfCode;
    optional.SizeOfInitializedData = sizeOfInitializedData;

    optional.WriteTo(writer, dos.PeOffset + 4 + CoffHeaderSize);

    const std::uint64_t sectionTableOffset = dos.PeOffset + 4 + CoffHeaderSize +
                                             OptionalHeader32PlusSize +
                                             DirectoryCount * DataDirectoryEntrySize;
    for (std::size_t index = 0; index < sections.size(); ++index) {
        SectionHeader header;
        header.Name = sections[index].Name;
        header.VirtualAddress = sections[index].VirtualAddress;
        header.VirtualSize = static_cast<std::uint32_t>(sections[index].Data.size());
        header.SizeOfRawData = static_cast<std::uint32_t>(sections[index].Data.size());
        header.PointerToRawData = sections[index].RawOffset;
        header.Characteristics = sections[index].Characteristics;
        header.WriteTo(writer, sectionTableOffset + index * SectionHeaderSize);
    }

    const std::uint64_t totalSize = std::max<std::uint64_t>(headerSize, rawCursor);
    image.resize(static_cast<std::size_t>(totalSize), 0);
    writer.EnsureRegion(0, totalSize);
    for (const PendingSection& section : sections) {
        writer.PutBytes(section.RawOffset, AsBytes(section.Data));
    }

    if (m_Checksum) {
        const std::uint32_t checksum =
            ComputeImageChecksum(AsBytes(image), dos.PeOffset + 4 + CoffHeaderSize + 64);
        writer.PutU32(dos.PeOffset + 4 + CoffHeaderSize + 64, checksum);
    }

    return image;
}

} // namespace wefe
