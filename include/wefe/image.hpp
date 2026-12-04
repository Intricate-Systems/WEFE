#pragma once

#include <cstdint>
#include <filesystem>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "wefe/byteio.hpp"
#include "wefe/certificates.hpp"
#include "wefe/clr.hpp"
#include "wefe/debug.hpp"
#include "wefe/directories.hpp"
#include "wefe/error.hpp"
#include "wefe/exceptions.hpp"
#include "wefe/exports.hpp"
#include "wefe/headers.hpp"
#include "wefe/imports.hpp"
#include "wefe/limits.hpp"
#include "wefe/loadconfig.hpp"
#include "wefe/relocations.hpp"
#include "wefe/resources.hpp"
#include "wefe/section.hpp"
#include "wefe/tls.hpp"
#include "wefe/types.hpp"
#include "wefe/validation.hpp"
#include "wefe/writer.hpp"

namespace wefe {

struct ImageLoadOptions {
    // Pad section data that extends past the end of the file instead of failing the load.
    bool ZeroFillTruncatedSections = true;
    // Accept sections whose virtual or raw ranges overlap; validation reports the overlap.
    bool AllowOverlappingSections = true;
    // Hard cap on the number of sections accepted from untrusted headers.
    std::size_t MaximumSections = limits::MaxSections;
};

class PeImage {
public:
    PeImage();
    ~PeImage();

    PeImage(PeImage&&) noexcept;
    PeImage& operator=(PeImage&&) noexcept;
    PeImage(const PeImage&) = delete;
    PeImage& operator=(const PeImage&) = delete;

    // ---- loading -------------------------------------------------------------------------

    [[nodiscard]] static PeImage FromFile(const std::filesystem::path& path,
                                          const ImageLoadOptions& options = {});

    // Parses a buffer in on-disk (file) layout.
    [[nodiscard]] static PeImage FromBytes(Bytes buffer, const ImageLoadOptions& options = {});

    // Parses a buffer already mapped in memory: section raw data is read from its RVA.
    [[nodiscard]] static PeImage FromMappedImage(Bytes image, Va mappedBase,
                                                 const ImageLoadOptions& options = {});

    [[nodiscard]] bool IsValid() const noexcept { return m_Valid; }

    // True when the image came from a mapped buffer rather than a file.
    [[nodiscard]] bool IsImageLayout() const noexcept { return m_ImageLayout; }

    [[nodiscard]] const std::vector<std::string>& Warnings() const noexcept { return m_Warnings; }

    [[nodiscard]] bool TruncatedSections() const noexcept { return m_TruncatedSections; }

    [[nodiscard]] bool OverlappingSections() const noexcept { return m_OverlappingSections; }

    // ---- headers -------------------------------------------------------------------------

    [[nodiscard]] const DosHeader& Dos() const noexcept { return m_DosHeader; }

    [[nodiscard]] DosHeader& Dos() noexcept { return m_DosHeader; }

    [[nodiscard]] const CoffHeader& Coff() const noexcept { return m_CoffHeader; }

    [[nodiscard]] CoffHeader& Coff() noexcept { return m_CoffHeader; }

    [[nodiscard]] const OptionalHeader& Optional() const noexcept { return m_OptionalHeader; }

    [[nodiscard]] OptionalHeader& Optional() noexcept { return m_OptionalHeader; }

    [[nodiscard]] const RichHeader& Rich() const noexcept { return m_RichHeader; }

    [[nodiscard]] bool IsPe32Plus() const noexcept { return m_OptionalHeader.IsPe32Plus(); }

    [[nodiscard]] Machine MachineType() const noexcept { return m_CoffHeader.MachineType; }

    [[nodiscard]] Subsystem SubsystemType() const noexcept { return m_OptionalHeader.SubsystemType; }

    [[nodiscard]] ImageKind Kind() const noexcept { return m_Kind; }

    [[nodiscard]] Va ImageBase() const noexcept { return m_OptionalHeader.ImageBase; }

    [[nodiscard]] Rva EntryPoint() const noexcept { return m_OptionalHeader.AddressOfEntryPoint; }

    void SetEntryPoint(Rva rva) noexcept;

    [[nodiscard]] Va EntryPointVa() const noexcept {
        return m_OptionalHeader.AddressOfEntryPoint == 0
                   ? 0
                   : m_OptionalHeader.ImageBase + m_OptionalHeader.AddressOfEntryPoint;
    }

    [[nodiscard]] std::uint32_t SectionAlignment() const noexcept { return m_OptionalHeader.SectionAlignment; }

    [[nodiscard]] std::uint32_t FileAlignment() const noexcept { return m_OptionalHeader.FileAlignment; }

    [[nodiscard]] bool IsDll() const noexcept {
        return HasFlag(m_CoffHeader.Characteristics, FileCharacteristics::Dll);
    }

    [[nodiscard]] bool IsDriver() const noexcept;
    [[nodiscard]] bool IsUefi() const noexcept;
    [[nodiscard]] bool IsManaged() const noexcept;

    // ---- layout --------------------------------------------------------------------------

    [[nodiscard]] std::uint64_t PeOffset() const noexcept { return m_PeOffset; }

    [[nodiscard]] std::uint64_t CoffHeaderOffset() const noexcept { return m_PeOffset + 4; }

    [[nodiscard]] std::uint64_t OptionalHeaderOffset() const noexcept { return CoffHeaderOffset() + CoffHeaderSize; }

    [[nodiscard]] std::uint64_t DataDirectoryOffset() const noexcept {
        return OptionalHeaderOffset() + OptionalHeader32PlusSize;
    }

    [[nodiscard]] std::uint64_t SectionTableOffset() const noexcept {
        return OptionalHeaderOffset() + m_CoffHeader.SizeOfOptionalHeader;
    }

    [[nodiscard]] std::uint32_t SizeOfHeaders() const noexcept { return m_OptionalHeader.SizeOfHeaders; }

    [[nodiscard]] std::uint32_t SizeOfImage() const noexcept { return m_OptionalHeader.SizeOfImage; }

    [[nodiscard]] std::uint64_t OverlayOffset() const noexcept { return m_OverlayOffset; }

    [[nodiscard]] const Bytes& Overlay() const noexcept { return m_Overlay; }

    void SetOverlay(Bytes overlay);

    [[nodiscard]] const Bytes& DosStub() const noexcept { return m_DosStub; }

    void SetDosStub(Bytes stub);

    [[nodiscard]] const Bytes& RawFile() const noexcept { return m_Bytes; }

    [[nodiscard]] Bytes& MutableRawFile() noexcept { return m_Bytes; }

    // Maximum RVA covered by a section, and maximum raw end offset in the file.
    [[nodiscard]] Rva EndOfSectionsRva() const noexcept;

    [[nodiscard]] std::uint64_t EndOfSectionsOffset() const noexcept;

    // ---- sections ------------------------------------------------------------------------

    [[nodiscard]] const std::vector<Section>& Sections() const noexcept { return m_Sections; }

    [[nodiscard]] std::vector<Section>& Sections() noexcept { return m_Sections; }

    [[nodiscard]] std::size_t SectionCount() const noexcept { return m_Sections.size(); }

    [[nodiscard]] Section* FindSection(std::string_view name);

    [[nodiscard]] const Section* FindSection(std::string_view name) const;

    [[nodiscard]] Section* FindSectionByRva(Rva rva);

    [[nodiscard]] const Section* FindSectionByRva(Rva rva) const;

    [[nodiscard]] Section* FindSectionByOffset(std::uint64_t offset);

    [[nodiscard]] std::optional<std::size_t> SectionIndex(std::string_view name) const;

    // Adds a section, assigning it an appended virtual address and raw offset.
    Section& AddSection(Section section);

    Section& AddSection(Section section, std::optional<std::size_t> index);

    bool RemoveSection(std::string_view name);

    bool RenameSection(std::string_view from, std::string_view to);

    bool ReplaceSectionData(std::string_view name, Bytes data);

    // Creates (or reuses) a writable section used to publish new imports and metadata.
    Section& AcquireDataSection(std::string_view name);

    // ---- rva and offset mapping ----------------------------------------------------------

    [[nodiscard]] bool RvaInImage(Rva rva) const noexcept;

    [[nodiscard]] bool RvaMapped(Rva rva) const noexcept;

    [[nodiscard]] std::optional<FileOffset> TryOffsetFromRva(Rva rva) const noexcept;

    [[nodiscard]] FileOffset OffsetFromRva(Rva rva) const;

    [[nodiscard]] std::optional<Rva> TryRvaFromOffset(FileOffset offset) const noexcept;

    [[nodiscard]] Rva RvaFromOffset(FileOffset offset) const;

    [[nodiscard]] std::optional<ByteView> TryReadRva(Rva rva, std::uint64_t length) const;

    [[nodiscard]] ByteView ReadRva(Rva rva, std::uint64_t length) const;

    [[nodiscard]] Bytes ReadBytesRva(Rva rva, std::uint64_t length) const;

    [[nodiscard]] std::uint8_t ReadU8Rva(Rva rva) const;

    [[nodiscard]] std::uint16_t ReadU16Rva(Rva rva) const;

    [[nodiscard]] std::uint32_t ReadU32Rva(Rva rva) const;

    [[nodiscard]] std::uint64_t ReadU64Rva(Rva rva) const;

    [[nodiscard]] Va ReadPointerRva(Rva rva) const;

    [[nodiscard]] std::string ReadStringRva(Rva rva, std::uint64_t limit = limits::MaxStringLength) const;

    // ---- data directories ----------------------------------------------------------------

    [[nodiscard]] const DataDirectory& Directory(DirectoryIndex index) const noexcept {
        return m_OptionalHeader.Directories[DirectoryOrdinal(index)];
    }

    [[nodiscard]] DataDirectory& Directory(DirectoryIndex index) noexcept {
        return m_OptionalHeader.Directories[DirectoryOrdinal(index)];
    }

    void SetDirectory(DirectoryIndex index, DataDirectory directory) noexcept;

    [[nodiscard]] DirectoryState DirectoryStateOf(DirectoryIndex index) const;

    [[nodiscard]] Exports& ExportDirectory();
    [[nodiscard]] Imports& ImportDirectory();
    [[nodiscard]] Resources& ResourceDirectory();
    [[nodiscard]] Relocations& RelocationDirectory();
    [[nodiscard]] TlsDirectory& Tls();
    [[nodiscard]] ExceptionDirectory& Exceptions();
    [[nodiscard]] LoadConfigDirectory& LoadConfig();
    [[nodiscard]] DebugDirectory& Debug();
    [[nodiscard]] Certificates& CertificatesTable();
    [[nodiscard]] ClrRuntime& Clr();
    [[nodiscard]] DelayImports& DelayImportDirectory();
    [[nodiscard]] BoundImports& BoundImportDirectory();

    [[nodiscard]] const Exports& ExportDirectory() const;
    [[nodiscard]] const Imports& ImportDirectory() const;
    [[nodiscard]] const Resources& ResourceDirectory() const;
    [[nodiscard]] const Relocations& RelocationDirectory() const;
    [[nodiscard]] const TlsDirectory& Tls() const;
    [[nodiscard]] const ExceptionDirectory& Exceptions() const;
    [[nodiscard]] const LoadConfigDirectory& LoadConfig() const;
    [[nodiscard]] const DebugDirectory& Debug() const;
    [[nodiscard]] const Certificates& CertificatesTable() const;
    [[nodiscard]] const ClrRuntime& Clr() const;
    [[nodiscard]] const DelayImports& DelayImportDirectory() const;
    [[nodiscard]] const BoundImports& BoundImportDirectory() const;

    // ---- modification --------------------------------------------------------------------

    // Adds an import through a fresh descriptor with its own ILT/IAT so existing call sites stay
    // valid. Returns the IAT slot RVA.
    Rva AddImport(std::string library, std::string symbol, std::uint16_t hint = 0);
    ImportLibrary& AcquireImportLibrary(std::string_view name);

    Rva AddImportOrdinal(std::string library, std::uint16_t ordinal);

    Rva AddDelayImport(std::string library, std::string symbol, std::uint16_t hint = 0);

    ExportSymbol& AddExport(std::string name, Rva address);

    ExportSymbol& AddForwardedExport(std::string name, std::string forwarder);

    void AddRelocation(Rva address, RelocationType type = RelocationType::Dir64);

    ResourceEntry& AddResource(ResourceType type, std::uint32_t name, std::uint32_t language, Bytes data);

    ResourceEntry& AddResource(const ResourceIdentifier& type, const ResourceIdentifier& name,
                               std::uint32_t language, Bytes data);

    void AddTlsCallback(Rva callback);

    void PatchBytes(Rva rva, ByteView bytes);

    [[nodiscard]] bool Dirty() const noexcept;

    void MarkModified() noexcept { m_Modified = true; }

    // ---- output --------------------------------------------------------------------------

    [[nodiscard]] Bytes Serialize(const WriteOptions& options = {}) const;

    [[nodiscard]] WriteResult Build(const WriteOptions& options = {}) const;

    void SaveToFile(const std::filesystem::path& path, const WriteOptions& options = {}) const;

    // ---- validation ----------------------------------------------------------------------

    [[nodiscard]] ValidationReport Validate(const ValidationOptions& options = {}) const;

    [[nodiscard]] std::uint32_t ComputeChecksum() const;

    [[nodiscard]] std::string Summary() const;

private:
    void ParseFileLayout(const ImageLoadOptions& options);
    void ParseMappedLayout(const ImageLoadOptions& options);
    void FinalizeParse(const ImageLoadOptions& options);
    void ClassifyImage();

    Section& AppendSectionLayout(Section section);

    template <typename T>
    T& EnsureDirectory(std::unique_ptr<T>& holder) {
        if (!holder) {
            holder = std::make_unique<T>();
        }
        return *holder;
    }

    Bytes m_Bytes;
    bool m_ImageLayout = false;
    bool m_Valid = false;
    bool m_Modified = false;
    bool m_TruncatedSections = false;
    bool m_OverlappingSections = false;
    ImageKind m_Kind = ImageKind::Unknown;
    std::vector<std::string> m_Warnings;

    std::uint64_t m_PeOffset = 0;
    DosHeader m_DosHeader;
    CoffHeader m_CoffHeader;
    OptionalHeader m_OptionalHeader;
    RichHeader m_RichHeader;
    Bytes m_DosStub;
    std::vector<Section> m_Sections;
    Bytes m_Overlay;
    std::uint64_t m_OverlayOffset = 0;

    mutable std::unique_ptr<Exports> m_Exports;
    mutable std::unique_ptr<Imports> m_Imports;
    mutable std::unique_ptr<Resources> m_Resources;
    mutable std::unique_ptr<Relocations> m_Relocations;
    mutable std::unique_ptr<TlsDirectory> m_Tls;
    mutable std::unique_ptr<ExceptionDirectory> m_Exceptions;
    mutable std::unique_ptr<LoadConfigDirectory> m_LoadConfig;
    mutable std::unique_ptr<DebugDirectory> m_Debug;
    mutable std::unique_ptr<Certificates> m_Certificates;
    mutable std::unique_ptr<ClrRuntime> m_Clr;
    mutable std::unique_ptr<DelayImports> m_DelayImports;
    mutable std::unique_ptr<BoundImports> m_BoundImports;
};

} // namespace wefe
