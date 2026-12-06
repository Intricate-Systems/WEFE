#include "wefe/image.hpp"

#include <algorithm>
#include <cstring>
#include <fstream>
#include <set>

#include "wefe/text.hpp"
#include "wefe/validation.hpp"
#include "wefe/writer.hpp"

namespace wefe {

namespace {

constexpr std::uint32_t DefaultSectionAlignment = 0x1000;
constexpr std::uint32_t DefaultFileAlignment = 0x200;

std::uint32_t ValidAlignment(std::uint32_t value, std::uint32_t fallback) noexcept {
    return IsPowerOfTwo(value) && value >= 0x200 ? value : fallback;
}

bool RawRangeOverlaps(const Section& left, const Section& right) noexcept {
    if (left.SizeOfRawData() == 0 || right.SizeOfRawData() == 0) {
        return false;
    }
    return left.PointerToRawData() < right.PointerToRawData() + right.SizeOfRawData() &&
           right.PointerToRawData() < left.PointerToRawData() + left.SizeOfRawData();
}

} // namespace

PeImage::PeImage() = default;
PeImage::~PeImage() = default;
PeImage::PeImage(PeImage&&) noexcept = default;
PeImage& PeImage::operator=(PeImage&&) noexcept = default;

PeImage PeImage::FromFile(const std::filesystem::path& path, const ImageLoadOptions& options) {
    std::ifstream stream(path, std::ios::binary | std::ios::ate);
    if (!stream) {
        throw Error(ErrorCode::FileNotFound, "cannot open '" + path.string() + "'");
    }
    const std::streamoff size = stream.tellg();
    if (size < 0) {
        throw Error(ErrorCode::IoFailure, "cannot determine the size of '" + path.string() + "'");
    }
    if (static_cast<std::uint64_t>(size) > limits::MaxImageSize) {
        throw Error(ErrorCode::LimitExceeded,
                    "file '" + path.string() + "' exceeds the supported image size");
    }
    Bytes buffer(static_cast<std::size_t>(size));
    stream.seekg(0, std::ios::beg);
    if (!buffer.empty() && !stream.read(reinterpret_cast<char*>(buffer.data()), size)) {
        throw Error(ErrorCode::IoFailure, "short read while loading '" + path.string() + "'");
    }
    return FromBytes(std::move(buffer), options);
}

PeImage PeImage::FromBytes(Bytes buffer, const ImageLoadOptions& options) {
    PeImage image;
    image.m_Bytes = std::move(buffer);
    image.m_ImageLayout = false;
    image.ParseFileLayout(options);
    return image;
}

PeImage PeImage::FromMappedImage(Bytes image, Va mappedBase, const ImageLoadOptions& options) {
    PeImage result;
    result.m_Bytes = std::move(image);
    result.m_ImageLayout = true;
    result.ParseMappedLayout(options);
    if (mappedBase != 0) {
        result.m_OptionalHeader.ImageBase = mappedBase;
    }
    return result;
}

void PeImage::ParseFileLayout(const ImageLoadOptions& options) {
    const Reader reader(AsBytes(m_Bytes), "image");
    if (m_Bytes.size() < DosHeaderSize) {
        throw Error(ErrorCode::FileTooSmall,
                    "file is smaller than a DOS header (" + std::to_string(m_Bytes.size()) + " bytes)");
    }

    m_DosHeader = DosHeader::Parse(reader, 0);
    m_PeOffset = m_DosHeader.PeOffset;
    if (m_PeOffset < DosHeaderSize) {
        throw Error(ErrorCode::InvalidDosHeader,
                    "e_lfanew 0x" + Hex(m_PeOffset) + " points inside the DOS header", 0x3C);
    }
    if (m_PeOffset + 4 + CoffHeaderSize > m_Bytes.size()) {
        throw Error(ErrorCode::TruncatedData,
                    "PE header at 0x" + Hex(m_PeOffset) + " lies outside the file", m_PeOffset);
    }
    if (reader.U32(m_PeOffset) != PeSignature) {
        throw Error(ErrorCode::InvalidPeSignature,
                    "missing PE\\0\\0 signature at 0x" + Hex(m_PeOffset), m_PeOffset);
    }

    m_DosStub.assign(m_Bytes.begin() + static_cast<std::ptrdiff_t>(DosHeaderSize),
                     m_Bytes.begin() + static_cast<std::ptrdiff_t>(m_PeOffset));

    m_CoffHeader = CoffHeader::Parse(reader, CoffHeaderOffset());
    if (m_CoffHeader.NumberOfSections > options.MaximumSections) {
        throw Error(ErrorCode::LimitExceeded,
                    "image declares " + std::to_string(m_CoffHeader.NumberOfSections) +
                        " sections, above the configured limit");
    }
    if (m_CoffHeader.SizeOfOptionalHeader < OptionalHeader32Size) {
        throw Error(ErrorCode::InvalidCoffHeader,
                    "optional header size " + std::to_string(m_CoffHeader.SizeOfOptionalHeader) +
                        " is smaller than the PE32 minimum");
    }
    if (OptionalHeaderOffset() + m_CoffHeader.SizeOfOptionalHeader > m_Bytes.size()) {
        throw Error(ErrorCode::InvalidOptionalHeader, "optional header lies outside the file");
    }

    const std::uint16_t optionalMagic = reader.U16(OptionalHeaderOffset());
    const std::size_t fixedHeaderSize = optionalMagic == OptionalHeader32Magic
                                            ? OptionalHeader32Size
                                            : OptionalHeader32PlusSize;
    const std::size_t directoryBytes =
        m_CoffHeader.SizeOfOptionalHeader >= fixedHeaderSize
            ? m_CoffHeader.SizeOfOptionalHeader - fixedHeaderSize
            : 0;
    const std::uint32_t availableDirectories =
        static_cast<std::uint32_t>(directoryBytes / DataDirectoryEntrySize);
    m_OptionalHeader = OptionalHeader::Parse(reader, OptionalHeaderOffset(), availableDirectories);

    if (m_CoffHeader.MachineType != Machine::Amd64) {
        m_Warnings.push_back("machine is " + std::string(ToString(m_CoffHeader.MachineType)) +
                             "; WEFE targets AMD64 images but parses this image structurally");
    }

    const std::uint64_t tableOffset = SectionTableOffset();
    const std::uint64_t tableSize = static_cast<std::uint64_t>(m_CoffHeader.NumberOfSections) *
                                    SectionHeaderSize;
    if (tableOffset + tableSize > m_Bytes.size()) {
        throw Error(ErrorCode::InvalidSectionTable,
                    "section table (" + std::to_string(m_CoffHeader.NumberOfSections) +
                        " entries) extends past the end of the file");
    }

    m_Sections.clear();
    m_Sections.reserve(m_CoffHeader.NumberOfSections);
    std::uint64_t zeroFillBudget = options.MaximumZeroFillBytes;
    for (std::size_t index = 0; index < m_CoffHeader.NumberOfSections; ++index) {
        SectionHeader header = SectionHeader::Parse(reader, tableOffset + index * SectionHeaderSize);
        Bytes data;
        if (header.SizeOfRawData > 0) {
            const std::uint64_t begin = header.PointerToRawData;
            const std::uint64_t length = header.SizeOfRawData;
            if (length > limits::MaxImageSize) {
                throw Error(ErrorCode::LimitExceeded, "section '" + header.Name + "' is too large");
            }
            if (begin <= m_Bytes.size() && length <= m_Bytes.size() - begin) {
                data.assign(m_Bytes.begin() + static_cast<std::ptrdiff_t>(begin),
                            m_Bytes.begin() + static_cast<std::ptrdiff_t>(begin + length));
            } else if (options.ZeroFillTruncatedSections) {
                const std::uint64_t available =
                    begin < m_Bytes.size() ? m_Bytes.size() - begin : 0;
                const std::uint64_t missing = length > available ? length - available : 0;
                if (missing > zeroFillBudget) {
                    throw Error(ErrorCode::LimitExceeded,
                                "section '" + header.Name + "' needs " +
                                    std::to_string(missing) +
                                    " bytes of zero fill, above the configured limit",
                                begin);
                }
                zeroFillBudget -= missing;
                m_TruncatedSections = true;
                data.resize(static_cast<std::size_t>(length), 0);
                if (begin < m_Bytes.size()) {
                    const std::size_t available = static_cast<std::size_t>(m_Bytes.size() - begin);
                    std::memcpy(data.data(), m_Bytes.data() + begin, available);
                }
                m_Warnings.push_back("section '" + header.Name + "' extends past the end of the file");
            } else {
                throw Error(ErrorCode::TruncatedData,
                            "section '" + header.Name + "' extends past the end of the file", begin);
            }
        }
        m_Sections.emplace_back(std::move(header), std::move(data));
    }

    m_RichHeader = RichHeader::Parse(reader, static_cast<std::uint32_t>(
                                                  std::min<std::uint64_t>(m_PeOffset, 0xFFFFFFFFull)));

    std::uint64_t rawEnd = std::min<std::uint64_t>(m_OptionalHeader.SizeOfHeaders, m_Bytes.size());
    for (const Section& section : m_Sections) {
        const std::uint64_t end = static_cast<std::uint64_t>(section.PointerToRawData()) +
                                  section.SizeOfRawData();
        rawEnd = std::max(rawEnd, end);
    }
    m_OverlayOffset = std::min<std::uint64_t>(rawEnd, m_Bytes.size());
    m_Overlay.assign(m_Bytes.begin() + static_cast<std::ptrdiff_t>(m_OverlayOffset), m_Bytes.end());

    FinalizeParse(options);
}

void PeImage::ParseMappedLayout(const ImageLoadOptions& options) {
    const Reader reader(AsBytes(m_Bytes), "mapped image");
    if (m_Bytes.size() < DosHeaderSize) {
        throw Error(ErrorCode::FileTooSmall, "mapped buffer is smaller than a DOS header");
    }

    m_DosHeader = DosHeader::Parse(reader, 0);
    m_PeOffset = m_DosHeader.PeOffset;
    if (m_PeOffset + 4 + CoffHeaderSize > m_Bytes.size()) {
        throw Error(ErrorCode::TruncatedData, "PE header lies outside the mapped buffer");
    }
    if (reader.U32(m_PeOffset) != PeSignature) {
        throw Error(ErrorCode::InvalidPeSignature, "missing PE signature in mapped buffer");
    }

    m_DosStub.assign(m_Bytes.begin() + static_cast<std::ptrdiff_t>(DosHeaderSize),
                     m_Bytes.begin() + static_cast<std::ptrdiff_t>(m_PeOffset));

    m_CoffHeader = CoffHeader::Parse(reader, CoffHeaderOffset());
    if (m_CoffHeader.NumberOfSections > options.MaximumSections) {
        throw Error(ErrorCode::LimitExceeded, "mapped image declares too many sections");
    }
    const std::uint16_t optionalMagic = reader.U16(OptionalHeaderOffset());
    const std::size_t fixedHeaderSize = optionalMagic == OptionalHeader32Magic
                                            ? OptionalHeader32Size
                                            : OptionalHeader32PlusSize;
    const std::size_t directoryBytes =
        m_CoffHeader.SizeOfOptionalHeader >= fixedHeaderSize
            ? m_CoffHeader.SizeOfOptionalHeader - fixedHeaderSize
            : 0;
    const std::uint32_t availableDirectories =
        static_cast<std::uint32_t>(directoryBytes / DataDirectoryEntrySize);
    m_OptionalHeader = OptionalHeader::Parse(reader, OptionalHeaderOffset(), availableDirectories);

    const std::uint64_t tableOffset = SectionTableOffset();
    if (tableOffset + static_cast<std::uint64_t>(m_CoffHeader.NumberOfSections) * SectionHeaderSize >
        m_Bytes.size()) {
        throw Error(ErrorCode::InvalidSectionTable, "section table lies outside the mapped buffer");
    }

    m_Sections.clear();
    m_Sections.reserve(m_CoffHeader.NumberOfSections);
    std::uint64_t zeroFillBudget = options.MaximumZeroFillBytes;
    for (std::size_t index = 0; index < m_CoffHeader.NumberOfSections; ++index) {
        SectionHeader header = SectionHeader::Parse(reader, tableOffset + index * SectionHeaderSize);
        Bytes data;
        const std::uint64_t extent = header.VirtualSize > header.SizeOfRawData ? header.VirtualSize
                                                                               : header.SizeOfRawData;
        const std::uint64_t begin = header.VirtualAddress;
        if (extent > 0) {
            if (begin <= m_Bytes.size() && extent <= m_Bytes.size() - begin) {
                data.assign(m_Bytes.begin() + static_cast<std::ptrdiff_t>(begin),
                            m_Bytes.begin() + static_cast<std::ptrdiff_t>(begin + extent));
            } else if (options.ZeroFillTruncatedSections) {
                const std::uint64_t available =
                    begin < m_Bytes.size() ? m_Bytes.size() - begin : 0;
                const std::uint64_t missing = extent > available ? extent - available : 0;
                if (missing > zeroFillBudget) {
                    throw Error(ErrorCode::LimitExceeded,
                                "mapped section '" + header.Name + "' needs " +
                                    std::to_string(missing) +
                                    " bytes of zero fill, above the configured limit");
                }
                zeroFillBudget -= missing;
                m_TruncatedSections = true;
                data.resize(static_cast<std::size_t>(extent), 0);
                if (begin < m_Bytes.size()) {
                    const std::size_t available = static_cast<std::size_t>(m_Bytes.size() - begin);
                    std::memcpy(data.data(), m_Bytes.data() + begin, available);
                }
                m_Warnings.push_back("mapped section '" + header.Name + "' is truncated");
            } else {
                throw Error(ErrorCode::TruncatedData, "mapped section exceeds the buffer");
            }
        }
        m_Sections.emplace_back(std::move(header), std::move(data));
    }

    m_RichHeader = RichHeader::Parse(reader, static_cast<std::uint32_t>(
                                                  std::min<std::uint64_t>(m_PeOffset, 0xFFFFFFFFull)));
    m_OverlayOffset = m_Bytes.size();
    m_Overlay.clear();

    FinalizeParse(options);
}

void PeImage::FinalizeParse(const ImageLoadOptions& options) {
    m_OptionalHeader.NumberOfRvaAndSizes =
        std::min<std::uint32_t>(m_OptionalHeader.NumberOfRvaAndSizes, DirectoryCount);

    m_OverlappingSections = false;
    for (std::size_t left = 0; left < m_Sections.size(); ++left) {
        for (std::size_t right = left + 1; right < m_Sections.size(); ++right) {
            const Section& a = m_Sections[left];
            const Section& b = m_Sections[right];
            const bool virtualOverlap = a.VirtualExtent() != 0 && b.VirtualExtent() != 0 &&
                                        a.VirtualAddress() < b.EndRva() &&
                                        b.VirtualAddress() < a.EndRva();
            if (virtualOverlap || RawRangeOverlaps(a, b)) {
                m_OverlappingSections = true;
            }
        }
    }
    if (m_OverlappingSections) {
        m_Warnings.push_back("sections overlap in virtual or raw address space");
        if (!options.AllowOverlappingSections) {
            throw Error(ErrorCode::OverlappingSections, "image contains overlapping sections");
        }
    }

    m_Valid = true;
    ClassifyImage();
}

void PeImage::ClassifyImage() {
    switch (m_OptionalHeader.SubsystemType) {
    case Subsystem::EfiApplication:
    case Subsystem::EfiBootServiceDriver:
    case Subsystem::EfiRuntimeDriver:
    case Subsystem::EfiRom:
        m_Kind = ImageKind::Uefi;
        return;
    case Subsystem::WindowsBootApplication:
        m_Kind = ImageKind::Boot;
        return;
    case Subsystem::Native:
    case Subsystem::NativeWindows:
        m_Kind = IsDll() ? ImageKind::KernelDriver : ImageKind::Native;
        return;
    case Subsystem::Unknown:
        m_Kind = ImageKind::Unknown;
        return;
    default:
        m_Kind = ImageKind::UserMode;
        return;
    }
}

bool PeImage::IsDriver() const noexcept {
    return m_Kind == ImageKind::KernelDriver ||
           HasFlag(m_OptionalHeader.DllCharacteristicsValue, DllCharacteristics::WdmDriver) ||
           m_OptionalHeader.SubsystemType == Subsystem::Native;
}

bool PeImage::IsUefi() const noexcept { return m_Kind == ImageKind::Uefi; }

bool PeImage::IsManaged() const noexcept { return m_OptionalHeader.Directory(DirectoryIndex::ClrRuntime).Present(); }

void PeImage::SetEntryPoint(Rva rva) noexcept {
    m_OptionalHeader.AddressOfEntryPoint = rva;
    m_Modified = true;
}

Rva PeImage::EndOfSectionsRva() const noexcept {
    Rva end = m_OptionalHeader.SizeOfHeaders;
    for (const Section& section : m_Sections) {
        if (section.VirtualExtent() != 0) {
            end = std::max(end, section.EndRva());
        }
    }
    return end;
}

std::uint64_t PeImage::EndOfSectionsOffset() const noexcept {
    std::uint64_t end = m_OptionalHeader.SizeOfHeaders;
    for (const Section& section : m_Sections) {
        end = std::max(end, static_cast<std::uint64_t>(section.PointerToRawData()) +
                                section.SizeOfRawData());
    }
    return end;
}

Section* PeImage::FindSection(std::string_view name) {
    for (Section& section : m_Sections) {
        if (IEquals(section.Name(), name)) {
            return &section;
        }
    }
    return nullptr;
}

const Section* PeImage::FindSection(std::string_view name) const {
    return const_cast<PeImage*>(this)->FindSection(name);
}

Section* PeImage::FindSectionByRva(Rva rva) {
    for (Section& section : m_Sections) {
        if (section.ContainsRva(rva)) {
            return &section;
        }
    }
    return nullptr;
}

const Section* PeImage::FindSectionByRva(Rva rva) const {
    return const_cast<PeImage*>(this)->FindSectionByRva(rva);
}

Section* PeImage::FindSectionByOffset(std::uint64_t offset) {
    if (m_ImageLayout) {
        return FindSectionByRva(static_cast<Rva>(offset));
    }
    for (Section& section : m_Sections) {
        const std::uint64_t begin = section.PointerToRawData();
        if (offset >= begin && offset < begin + section.SizeOfRawData()) {
            return &section;
        }
    }
    return nullptr;
}

std::optional<std::size_t> PeImage::SectionIndex(std::string_view name) const {
    for (std::size_t index = 0; index < m_Sections.size(); ++index) {
        if (IEquals(m_Sections[index].Name(), name)) {
            return index;
        }
    }
    return std::nullopt;
}

Section& PeImage::AppendSectionLayout(Section section) {
    if (section.Name().empty()) {
        throw Error(ErrorCode::InvalidArgument, "section name must not be empty");
    }
    if (FindSection(section.Name()) != nullptr) {
        throw Error(ErrorCode::AlreadyExists, "section '" + section.Name() + "' already exists");
    }
    if (m_Sections.size() >= limits::MaxSections) {
        throw Error(ErrorCode::LimitExceeded, "section count limit reached");
    }

    const std::uint32_t sectionAlignment = ValidAlignment(m_OptionalHeader.SectionAlignment,
                                                          DefaultSectionAlignment);
    const std::uint32_t fileAlignment = ValidAlignment(m_OptionalHeader.FileAlignment,
                                                       DefaultFileAlignment);

    Rva rva = static_cast<Rva>(AlignUp<std::uint64_t>(
        std::max<std::uint64_t>(EndOfSectionsRva(), m_OptionalHeader.SizeOfHeaders), sectionAlignment));
    std::uint64_t raw = AlignUp<std::uint64_t>(
        std::max<std::uint64_t>(EndOfSectionsOffset(), m_OptionalHeader.SizeOfHeaders), fileAlignment);

    section.SetVirtualAddress(rva);
    section.SetPointerToRawData(static_cast<std::uint32_t>(raw));
    if (section.VirtualSize() < section.SizeOfRawData()) {
        section.SetVirtualSize(section.SizeOfRawData());
    }
    section.SetAdded(true);
    m_Modified = true;
    m_Sections.push_back(std::move(section));
    return m_Sections.back();
}

Section& PeImage::AddSection(Section section) { return AppendSectionLayout(std::move(section)); }

Section& PeImage::AddSection(Section section, std::optional<std::size_t> index) {
    if (!index.has_value()) {
        return AppendSectionLayout(std::move(section));
    }
    Section& added = AppendSectionLayout(std::move(section));
    const std::size_t target = std::min(*index, m_Sections.size() - 1);
    if (target != m_Sections.size() - 1) {
        Section moved = std::move(added);
        m_Sections.pop_back();
        m_Sections.insert(m_Sections.begin() + static_cast<std::ptrdiff_t>(target), std::move(moved));
    }
    return m_Sections[target];
}

bool PeImage::RemoveSection(std::string_view name) {
    const auto iterator = std::find_if(m_Sections.begin(), m_Sections.end(),
                                       [name](const Section& section) {
                                           return IEquals(section.Name(), name);
                                       });
    if (iterator == m_Sections.end()) {
        return false;
    }
    if (!m_ImageLayout && iterator->SizeOfRawData() != 0) {
        m_RemovedRanges.push_back(
            RemovedRange{iterator->PointerToRawData(), iterator->SizeOfRawData()});
    }
    m_Sections.erase(iterator);
    m_Modified = true;
    return true;
}

bool PeImage::RenameSection(std::string_view from, std::string_view to) {
    Section* section = FindSection(from);
    if (section == nullptr) {
        return false;
    }
    if (FindSection(to) != nullptr) {
        throw Error(ErrorCode::AlreadyExists, "section '" + std::string(to) + "' already exists");
    }
    section->SetName(std::string(to));
    m_Modified = true;
    return true;
}

bool PeImage::ReplaceSectionData(std::string_view name, Bytes data) {
    Section* section = FindSection(name);
    if (section == nullptr) {
        return false;
    }
    section->SetData(std::move(data));
    m_Modified = true;
    return true;
}

Section& PeImage::AcquireDataSection(std::string_view name) {
    if (Section* existing = FindSection(name)) {
        return *existing;
    }
    return AddSection(Section(std::string(name), SectionCharacteristics::InitializedData |
                                                  SectionCharacteristics::Read |
                                                  SectionCharacteristics::Write));
}

void PeImage::SetOverlay(Bytes overlay) {
    m_Overlay = std::move(overlay);
    m_Modified = true;
}

void PeImage::SetDosStub(Bytes stub) {
    m_DosStub = std::move(stub);
    m_Modified = true;
}

void PeImage::SetDirectory(DirectoryIndex index, DataDirectory directory) noexcept {
    m_OptionalHeader.Directories[DirectoryOrdinal(index)] = directory;
    m_Modified = true;
}

bool PeImage::RvaInImage(Rva rva) const noexcept {
    if (rva < m_OptionalHeader.SizeOfImage) {
        return true;
    }
    for (const Section& section : m_Sections) {
        if (section.ContainsRva(rva)) {
            return true;
        }
    }
    return false;
}

bool PeImage::RvaMapped(Rva rva) const noexcept {
    if (rva < m_OptionalHeader.SizeOfHeaders) {
        return true;
    }
    for (const Section& section : m_Sections) {
        const std::uint64_t delta = static_cast<std::uint64_t>(rva) - section.VirtualAddress();
        if (rva >= section.VirtualAddress() && delta < section.Data().size()) {
            return true;
        }
        if (section.ContainsRva(rva)) {
            return true;
        }
    }
    return false;
}

std::optional<FileOffset> PeImage::TryOffsetFromRva(Rva rva) const noexcept {
    if (m_ImageLayout) {
        return rva <= m_Bytes.size() ? std::optional<FileOffset>(rva) : std::nullopt;
    }
    for (const Section& section : m_Sections) {
        const std::uint64_t begin = section.VirtualAddress();
        if (rva < begin) {
            continue;
        }
        const std::uint64_t delta = rva - begin;
        if (delta < section.SizeOfRawData()) {
            return static_cast<FileOffset>(section.PointerToRawData() + delta);
        }
    }
    return std::nullopt;
}

FileOffset PeImage::OffsetFromRva(Rva rva) const {
    const std::optional<FileOffset> offset = TryOffsetFromRva(rva);
    if (!offset.has_value()) {
        throw Error(ErrorCode::RvaOutOfRange,
                    "rva 0x" + Hex(rva) + " is not backed by file data", rva);
    }
    return *offset;
}

std::optional<Rva> PeImage::TryRvaFromOffset(FileOffset offset) const noexcept {
    if (m_ImageLayout) {
        return offset <= 0xFFFFFFFFull ? std::optional<Rva>(static_cast<Rva>(offset)) : std::nullopt;
    }
    for (const Section& section : m_Sections) {
        const std::uint64_t begin = section.PointerToRawData();
        if (offset < begin) {
            continue;
        }
        const std::uint64_t delta = offset - begin;
        if (delta < section.SizeOfRawData()) {
            return static_cast<Rva>(section.VirtualAddress() + delta);
        }
    }
    if (offset < m_OptionalHeader.SizeOfHeaders) {
        return static_cast<Rva>(offset);
    }
    return std::nullopt;
}

Rva PeImage::RvaFromOffset(FileOffset offset) const {
    const std::optional<Rva> rva = TryRvaFromOffset(offset);
    if (!rva.has_value()) {
        throw Error(ErrorCode::OffsetOutOfRange,
                    "file offset 0x" + Hex(offset) + " does not map to an rva", offset);
    }
    return *rva;
}

std::optional<ByteView> PeImage::TryReadRva(Rva rva, std::uint64_t length) const {
    for (const Section& section : m_Sections) {
        const std::uint64_t begin = section.VirtualAddress();
        if (rva < begin) {
            continue;
        }
        const std::uint64_t delta = rva - begin;
        const Bytes& data = section.Data();
        if (delta <= data.size() && length <= data.size() - delta) {
            return ByteView(data.data() + delta, static_cast<std::size_t>(length));
        }
    }
    if (rva < m_OptionalHeader.SizeOfHeaders && RvaMapped(rva)) {
        const std::uint64_t delta = rva;
        if (delta <= m_Bytes.size() && length <= m_Bytes.size() - delta) {
            return ByteView(m_Bytes.data() + delta, static_cast<std::size_t>(length));
        }
    }
    return std::nullopt;
}

ByteView PeImage::ReadRva(Rva rva, std::uint64_t length) const {
    const std::optional<ByteView> view = TryReadRva(rva, length);
    if (!view.has_value()) {
        throw Error(ErrorCode::RvaOutOfRange,
                    "cannot read " + std::to_string(length) + " bytes at rva 0x" + Hex(rva), rva);
    }
    return *view;
}

Bytes PeImage::ReadBytesRva(Rva rva, std::uint64_t length) const {
    const ByteView view = ReadRva(rva, length);
    return Bytes(view.begin(), view.end());
}

std::uint8_t PeImage::ReadU8Rva(Rva rva) const { return ReadRva(rva, 1)[0]; }

std::uint16_t PeImage::ReadU16Rva(Rva rva) const {
    return Reader(ReadRva(rva, 2), "rva").U16(0);
}

std::uint32_t PeImage::ReadU32Rva(Rva rva) const {
    return Reader(ReadRva(rva, 4), "rva").U32(0);
}

std::uint64_t PeImage::ReadU64Rva(Rva rva) const {
    return Reader(ReadRva(rva, 8), "rva").U64(0);
}

Va PeImage::ReadPointerRva(Rva rva) const {
    return IsPe32Plus() ? ReadU64Rva(rva) : static_cast<Va>(ReadU32Rva(rva));
}

std::string PeImage::ReadStringRva(Rva rva, std::uint64_t limit) const {
    for (const Section& section : m_Sections) {
        const std::uint64_t begin = section.VirtualAddress();
        if (rva < begin) {
            continue;
        }
        const std::uint64_t delta = rva - begin;
        const Bytes& data = section.Data();
        if (delta >= data.size()) {
            continue;
        }
        const Reader reader(AsBytes(data), "section " + section.Name());
        return reader.CString(delta, limit);
    }
    const ByteView headerView = ReadRva(rva, 1);
    (void)headerView;
    throw Error(ErrorCode::NotFound, "string rva 0x" + Hex(rva) + " is not inside a section", rva);
}

DirectoryState PeImage::DirectoryStateOf(DirectoryIndex index) const {
    switch (index) {
    case DirectoryIndex::Export: return ExportDirectory().Status().State();
    case DirectoryIndex::Import: return ImportDirectory().Status().State();
    case DirectoryIndex::Resource: return ResourceDirectory().Status().State();
    case DirectoryIndex::Exception: return Exceptions().Status().State();
    case DirectoryIndex::Security: return CertificatesTable().Status().State();
    case DirectoryIndex::BaseRelocation: return RelocationDirectory().Status().State();
    case DirectoryIndex::Debug: return Debug().Status().State();
    case DirectoryIndex::Tls: return Tls().Status().State();
    case DirectoryIndex::LoadConfig: return LoadConfig().Status().State();
    case DirectoryIndex::BoundImport: return BoundImportDirectory().Status().State();
    case DirectoryIndex::DelayImport: return DelayImportDirectory().Status().State();
    case DirectoryIndex::ClrRuntime: return Clr().Status().State();
    case DirectoryIndex::Architecture:
    case DirectoryIndex::GlobalPointer:
    case DirectoryIndex::ImportAddressTable:
    case DirectoryIndex::Reserved:
        return Directory(index).Present() ? DirectoryState::Preserved : DirectoryState::Absent;
    default: {
        if (Directory(index).Present()) {
            return DirectoryState::Unparsed;
        }
        return DirectoryState::Absent;
    }
    }
}

Exports& PeImage::ExportDirectory() {
    if (!m_Exports) {
        m_Exports = std::make_unique<Exports>(Exports::Parse(*this));
    }
    return *m_Exports;
}

Imports& PeImage::ImportDirectory() {
    if (!m_Imports) {
        m_Imports = std::make_unique<Imports>(Imports::Parse(*this));
    }
    return *m_Imports;
}

Resources& PeImage::ResourceDirectory() {
    if (!m_Resources) {
        m_Resources = std::make_unique<Resources>(Resources::Parse(*this));
    }
    return *m_Resources;
}

Relocations& PeImage::RelocationDirectory() {
    if (!m_Relocations) {
        m_Relocations = std::make_unique<Relocations>(Relocations::Parse(*this));
    }
    return *m_Relocations;
}

TlsDirectory& PeImage::Tls() {
    if (!m_Tls) {
        m_Tls = std::make_unique<TlsDirectory>(TlsDirectory::Parse(*this));
    }
    return *m_Tls;
}

ExceptionDirectory& PeImage::Exceptions() {
    if (!m_Exceptions) {
        m_Exceptions = std::make_unique<ExceptionDirectory>(ExceptionDirectory::Parse(*this));
    }
    return *m_Exceptions;
}

LoadConfigDirectory& PeImage::LoadConfig() {
    if (!m_LoadConfig) {
        m_LoadConfig = std::make_unique<LoadConfigDirectory>(LoadConfigDirectory::Parse(*this));
    }
    return *m_LoadConfig;
}

DebugDirectory& PeImage::Debug() {
    if (!m_Debug) {
        m_Debug = std::make_unique<DebugDirectory>(DebugDirectory::Parse(*this));
    }
    return *m_Debug;
}

Certificates& PeImage::CertificatesTable() {
    if (!m_Certificates) {
        m_Certificates = std::make_unique<Certificates>(Certificates::Parse(*this));
    }
    return *m_Certificates;
}

ClrRuntime& PeImage::Clr() {
    if (!m_Clr) {
        m_Clr = std::make_unique<ClrRuntime>(ClrRuntime::Parse(*this));
    }
    return *m_Clr;
}

DelayImports& PeImage::DelayImportDirectory() {
    if (!m_DelayImports) {
        m_DelayImports = std::make_unique<DelayImports>(DelayImports::Parse(*this));
    }
    return *m_DelayImports;
}

BoundImports& PeImage::BoundImportDirectory() {
    if (!m_BoundImports) {
        m_BoundImports = std::make_unique<BoundImports>(BoundImports::Parse(*this));
    }
    return *m_BoundImports;
}

const Exports& PeImage::ExportDirectory() const { return const_cast<PeImage*>(this)->ExportDirectory(); }
const Imports& PeImage::ImportDirectory() const { return const_cast<PeImage*>(this)->ImportDirectory(); }
const Resources& PeImage::ResourceDirectory() const { return const_cast<PeImage*>(this)->ResourceDirectory(); }
const Relocations& PeImage::RelocationDirectory() const { return const_cast<PeImage*>(this)->RelocationDirectory(); }
const TlsDirectory& PeImage::Tls() const { return const_cast<PeImage*>(this)->Tls(); }
const ExceptionDirectory& PeImage::Exceptions() const { return const_cast<PeImage*>(this)->Exceptions(); }
const LoadConfigDirectory& PeImage::LoadConfig() const { return const_cast<PeImage*>(this)->LoadConfig(); }
const DebugDirectory& PeImage::Debug() const { return const_cast<PeImage*>(this)->Debug(); }
const Certificates& PeImage::CertificatesTable() const { return const_cast<PeImage*>(this)->CertificatesTable(); }
const ClrRuntime& PeImage::Clr() const { return const_cast<PeImage*>(this)->Clr(); }
const DelayImports& PeImage::DelayImportDirectory() const { return const_cast<PeImage*>(this)->DelayImportDirectory(); }
const BoundImports& PeImage::BoundImportDirectory() const { return const_cast<PeImage*>(this)->BoundImportDirectory(); }

CoffSymbolTable& PeImage::SymbolTable() {
    if (!m_CoffSymbols) {
        m_CoffSymbols = std::make_unique<CoffSymbolTable>(CoffSymbolTable::Parse(*this));
    }
    return *m_CoffSymbols;
}

const CoffSymbolTable& PeImage::SymbolTable() const {
    return const_cast<PeImage*>(this)->SymbolTable();
}

std::string_view ToString(SignatureState state) noexcept {
    switch (state) {
    case SignatureState::Unsigned: return "unsigned";
    case SignatureState::DigestMatches: return "digest matches";
    case SignatureState::DigestMismatch: return "digest mismatch";
    case SignatureState::InvalidatedByModification: return "invalidated by modification";
    }
    return "unknown";
}

std::optional<ByteView> PeImage::TryDirectoryBytes(DirectoryIndex index) const {
    const DataDirectory& directory = Directory(index);
    if (directory.Address == 0 || directory.Size == 0) {
        return std::nullopt;
    }
    if (index == DirectoryIndex::Security) {
        if (m_ImageLayout) {
            return std::nullopt;
        }
        if (directory.Address > m_Bytes.size()) {
            return std::nullopt;
        }
        const std::size_t available = m_Bytes.size() - directory.Address;
        const std::size_t length = std::min<std::size_t>(directory.Size, available);
        return ByteView(m_Bytes.data() + directory.Address, length);
    }
    return TryReadRva(directory.Address, directory.Size);
}

Bytes PeImage::DirectoryBytes(DirectoryIndex index) const {
    const std::optional<ByteView> view = TryDirectoryBytes(index);
    if (!view.has_value()) {
        return {};
    }
    return Bytes(view->begin(), view->end());
}

namespace {

// Each descriptor created by AddImport owns ILT and IAT arrays with reserve slots so further
// symbols can be appended without moving the slots that already exist.
constexpr std::size_t AddedImportCapacity = 16;

std::uint64_t ThunkFor(const ImportSymbol& symbol) {
    return symbol.ByOrdinal ? (0x8000000000000000ull | symbol.Ordinal) : symbol.HintNameRva;
}

} // namespace

ImportLibrary& PeImage::AcquireImportLibrary(std::string_view name) {
    Imports& imports = ImportDirectory();
    try {
        return imports.AcquireAddedLibrary(name);
    } catch (const Error&) {
        Section& section = AcquireDataSection(".wefeimp");
        Rva nameRva = 0;
        if (const ImportLibrary* existing = imports.FindLibrary(name)) {
            nameRva = existing->NameRva;
        }
        if (nameRva == 0) {
            nameRva = section.AppendData(AsBytes(std::string(name) + '\0'), 1);
        }
        const Rva iltRva = section.AppendData(Bytes((AddedImportCapacity + 1) * 8, 0), 8);
        const Rva iatRva = section.AppendData(Bytes((AddedImportCapacity + 1) * 8, 0), 8);
        return imports.AddLibraryDescriptor(std::string(name), nameRva, iltRva, iatRva);
    }
}

Rva PeImage::AddImport(std::string library, std::string symbol, std::uint16_t hint) {
    Imports& imports = ImportDirectory();

    if (const ImportSymbol* existing = imports.FindSymbol(library, symbol)) {
        if (!existing->ByOrdinal && existing->IatRva != 0) {
            return existing->IatRva;
        }
    }

    ImportLibrary& added = AcquireImportLibrary(library);
    if (added.Symbols.size() >= AddedImportCapacity) {
        throw Error(ErrorCode::LimitExceeded,
                    "import library '" + library + "' already holds the maximum added symbols");
    }

    Section& section = AcquireDataSection(".wefeimp");
    Bytes hintName;
    hintName.reserve(symbol.size() + 3);
    hintName.push_back(static_cast<std::uint8_t>(hint & 0xFF));
    hintName.push_back(static_cast<std::uint8_t>(hint >> 8));
    hintName.insert(hintName.end(), symbol.begin(), symbol.end());
    hintName.push_back(0);

    ImportSymbol entry;
    entry.Name = symbol;
    entry.Hint = hint;
    entry.HintNameRva = section.AppendData(AsBytes(hintName), 2);
    entry.LookupRva = static_cast<Rva>(added.LookupTableRva + added.Symbols.size() * 8);
    entry.IatRva = static_cast<Rva>(added.AddressTableRva + added.Symbols.size() * 8);
    section.PatchU64(entry.LookupRva, entry.HintNameRva);
    section.PatchU64(entry.IatRva, entry.HintNameRva);

    imports.RecordAddedSymbol(added, std::move(entry));
    m_Modified = true;
    return added.Symbols.back().IatRva;
}

Rva PeImage::AddImportOrdinal(std::string library, std::uint16_t ordinal) {
    Imports& imports = ImportDirectory();
    ImportLibrary& added = AcquireImportLibrary(library);
    if (added.Symbols.size() >= AddedImportCapacity) {
        throw Error(ErrorCode::LimitExceeded,
                    "import library '" + library + "' already holds the maximum added symbols");
    }

    Section& section = AcquireDataSection(".wefeimp");
    ImportSymbol entry;
    entry.ByOrdinal = true;
    entry.Ordinal = ordinal;
    entry.LookupRva = static_cast<Rva>(added.LookupTableRva + added.Symbols.size() * 8);
    entry.IatRva = static_cast<Rva>(added.AddressTableRva + added.Symbols.size() * 8);
    const std::uint64_t thunk = ThunkFor(entry);
    section.PatchU64(entry.LookupRva, thunk);
    section.PatchU64(entry.IatRva, thunk);

    imports.RecordAddedSymbol(added, std::move(entry));
    m_Modified = true;
    return added.Symbols.back().IatRva;
}

Rva PeImage::AddDelayImport(std::string library, std::string symbol, std::uint16_t hint) {
    DelayImports& imports = DelayImportDirectory();
    Section& section = AcquireDataSection(".wefeimp");

    DelayImportLibrary* added = nullptr;
    try {
        added = &imports.AcquireAddedLibrary(library);
    } catch (const Error&) {
        added = nullptr;
    }

    if (added == nullptr) {
        const Rva nameRva = section.AppendData(AsBytes(library + '\0'), 1);
        const Rva intRva = section.AppendData(Bytes((AddedImportCapacity + 1) * 8, 0), 8);
        const Rva iatRva = section.AppendData(Bytes((AddedImportCapacity + 1) * 8, 0), 8);
        added = &imports.AddLibraryDescriptor(library, nameRva, intRva, iatRva);
    }
    if (added->Symbols.size() >= AddedImportCapacity) {
        throw Error(ErrorCode::LimitExceeded,
                    "delay import library '" + library + "' holds the maximum added symbols");
    }

    Bytes hintName;
    hintName.push_back(static_cast<std::uint8_t>(hint & 0xFF));
    hintName.push_back(static_cast<std::uint8_t>(hint >> 8));
    hintName.insert(hintName.end(), symbol.begin(), symbol.end());
    hintName.push_back(0);

    ImportSymbol entry;
    entry.Name = symbol;
    entry.Hint = hint;
    entry.HintNameRva = section.AppendData(AsBytes(hintName), 2);
    entry.LookupRva = static_cast<Rva>(added->NameTableRva + added->Symbols.size() * 8);
    entry.IatRva = static_cast<Rva>(added->AddressTableRva + added->Symbols.size() * 8);
    section.PatchU64(entry.LookupRva, entry.HintNameRva);
    section.PatchU64(entry.IatRva, entry.HintNameRva);

    added->Symbols.push_back(std::move(entry));
    imports.MarkModified();
    m_Modified = true;
    return added->Symbols.back().IatRva;
}

ExportSymbol& PeImage::AddExport(std::string name, Rva address) {
    ExportSymbol& symbol = ExportDirectory().Add(std::move(name), address);
    m_Modified = true;
    return symbol;
}

ExportSymbol& PeImage::AddForwardedExport(std::string name, std::string forwarder) {
    ExportSymbol& symbol = ExportDirectory().AddForwarder(std::move(name), std::move(forwarder));
    m_Modified = true;
    return symbol;
}

void PeImage::AddRelocation(Rva address, RelocationType type) {
    RelocationDirectory().Add(address, type);
    m_Modified = true;
}

ResourceEntry& PeImage::AddResource(ResourceType type, std::uint32_t name, std::uint32_t language,
                                    Bytes data) {
    ResourceEntry& entry = ResourceDirectory().Set(type, name, language, std::move(data));
    m_Modified = true;
    return entry;
}

ResourceEntry& PeImage::AddResource(const ResourceIdentifier& type, const ResourceIdentifier& name,
                                    std::uint32_t language, Bytes data) {
    ResourceEntry& entry = ResourceDirectory().Set(type, name, language, std::move(data));
    m_Modified = true;
    return entry;
}

void PeImage::AddTlsCallback(Rva callback) {
    TlsDirectory& tls = Tls();
    if (!tls.Present()) {
        Section& section = AcquireDataSection(".wefetls");
        const Rva indexRva = section.AppendData(Bytes(4, 0), 4);
        tls.SetIndexAddress(ImageBase() + indexRva);
    }
    tls.AddCallback(callback);
    m_Modified = true;
}

void PeImage::PatchBytes(Rva rva, ByteView bytes) {
    Section* section = FindSectionByRva(rva);
    if (section == nullptr) {
        throw Error(ErrorCode::RvaOutOfRange, "rva 0x" + Hex(rva) + " is not inside a section", rva);
    }
    section->Patch(rva, bytes);
    m_Modified = true;
}

bool PeImage::Dirty() const noexcept {
    if (m_Modified) {
        return true;
    }
    for (const Section& section : m_Sections) {
        if (section.Dirty()) {
            return true;
        }
    }
    const auto modified = [](const auto& holder) {
        return holder != nullptr && holder->Status().Modified;
    };
    return modified(m_Exports) || modified(m_Imports) || modified(m_Resources) ||
           modified(m_Relocations) || modified(m_Tls) || modified(m_Exceptions) ||
           modified(m_LoadConfig) || modified(m_Debug) || modified(m_Certificates) ||
           modified(m_DelayImports) || modified(m_BoundImports);
}

std::uint32_t PeImage::ComputeChecksum() const {
    return ComputeImageChecksum(AsBytes(m_Bytes), OptionalHeaderOffset() + 64);
}

Bytes PeImage::Serialize(const WriteOptions& options) const { return Build(options).Data; }

Bytes PeImage::MappedImage(const WriteOptions& options) const {
    const WriteResult written = Build(options);
    const PeImage file = PeImage::FromBytes(written.Data);
    Bytes mapped(file.SizeOfImage(), 0);
    const std::size_t headerLength =
        std::min<std::size_t>({file.SizeOfHeaders(), written.Data.size(), mapped.size()});
    if (headerLength != 0) {
        std::memcpy(mapped.data(), written.Data.data(), headerLength);
    }
    for (const Section& section : file.Sections()) {
        if (section.VirtualAddress() >= mapped.size()) {
            continue;
        }
        const std::size_t available = mapped.size() - section.VirtualAddress();
        const std::size_t length = std::min<std::size_t>({section.Data().size(), available});
        if (length != 0) {
            std::memcpy(mapped.data() + section.VirtualAddress(), section.Data().data(), length);
        }
    }
    return mapped;
}

WriteResult PeImage::Build(const WriteOptions& options) const { return ImageWriter(*this).Build(options); }

void PeImage::SaveToFile(const std::filesystem::path& path, const WriteOptions& options) const {
    ImageWriter(*this).SaveToFile(path, options);
}

ValidationReport PeImage::Validate(const ValidationOptions& options) const {
    return wefe::Validate(*this, options);
}

ValidationReport PeImage::ValidateRebuild(const WriteOptions& options) const {
    return wefe::ValidateReconstruction(*this, options);
}

SignatureState PeImage::SignatureStateOf() const {
    if (!CertificatesTable().Signed()) {
        return SignatureState::Unsigned;
    }
    if (Dirty()) {
        return SignatureState::InvalidatedByModification;
    }
    std::string reason;
    return VerifyAuthenticodeDigest(*this, &reason) ? SignatureState::DigestMatches
                                                    : SignatureState::DigestMismatch;
}

PeImage PeImage::Clone() const {
    PeImage copy;
    copy.m_Bytes = m_Bytes;
    copy.m_ImageLayout = m_ImageLayout;
    copy.m_Valid = m_Valid;
    copy.m_Modified = m_Modified;
    copy.m_TruncatedSections = m_TruncatedSections;
    copy.m_OverlappingSections = m_OverlappingSections;
    copy.m_Kind = m_Kind;
    copy.m_Warnings = m_Warnings;
    copy.m_PeOffset = m_PeOffset;
    copy.m_DosHeader = m_DosHeader;
    copy.m_CoffHeader = m_CoffHeader;
    copy.m_OptionalHeader = m_OptionalHeader;
    copy.m_RichHeader = m_RichHeader;
    copy.m_DosStub = m_DosStub;
    copy.m_Sections = m_Sections;
    copy.m_RemovedRanges = m_RemovedRanges;
    copy.m_Overlay = m_Overlay;
    copy.m_OverlayOffset = m_OverlayOffset;
    if (m_Exports) copy.m_Exports = std::make_unique<Exports>(*m_Exports);
    if (m_Imports) copy.m_Imports = std::make_unique<Imports>(*m_Imports);
    if (m_Resources) copy.m_Resources = std::make_unique<Resources>(*m_Resources);
    if (m_Relocations) copy.m_Relocations = std::make_unique<Relocations>(*m_Relocations);
    if (m_Tls) copy.m_Tls = std::make_unique<TlsDirectory>(*m_Tls);
    if (m_Exceptions) copy.m_Exceptions = std::make_unique<ExceptionDirectory>(*m_Exceptions);
    if (m_LoadConfig) copy.m_LoadConfig = std::make_unique<LoadConfigDirectory>(*m_LoadConfig);
    if (m_Debug) copy.m_Debug = std::make_unique<DebugDirectory>(*m_Debug);
    if (m_Certificates) copy.m_Certificates = std::make_unique<Certificates>(*m_Certificates);
    if (m_Clr) copy.m_Clr = std::make_unique<ClrRuntime>(*m_Clr);
    if (m_DelayImports) copy.m_DelayImports = std::make_unique<DelayImports>(*m_DelayImports);
    if (m_BoundImports) copy.m_BoundImports = std::make_unique<BoundImports>(*m_BoundImports);
    if (m_CoffSymbols) copy.m_CoffSymbols = std::make_unique<CoffSymbolTable>(*m_CoffSymbols);
    return copy;
}

ImageTransaction PeImage::Transaction() { return ImageTransaction(*this); }

std::string PeImage::Summary() const {
    std::string text;
    text += std::string(ToString(m_CoffHeader.MachineType)) + " " +
            std::string(ToString(m_Kind)) + " image";
    if (IsDll()) {
        text += " (dll)";
    }
    text += ", " + std::to_string(m_Sections.size()) + " sections";
    text += ", image base 0x" + Hex(ImageBase());
    text += ", entry point " + (EntryPoint() == 0 ? std::string("none") : "0x" + Hex(EntryPoint()));
    text += ", subsystem " + std::string(ToString(m_OptionalHeader.SubsystemType));
    return text;
}

} // namespace wefe

namespace wefe {

ImageTransaction::ImageTransaction(PeImage& image)
    : m_Image(&image), m_Snapshot(std::make_unique<PeImage>(image.Clone())) {}

ImageTransaction::~ImageTransaction() {
    if (m_Snapshot && m_Image != nullptr) {
        Rollback();
    }
}

ImageTransaction::ImageTransaction(ImageTransaction&& other) noexcept
    : m_Image(other.m_Image), m_Snapshot(std::move(other.m_Snapshot)) {
    other.m_Image = nullptr;
}

void ImageTransaction::Commit() noexcept { m_Snapshot.reset(); }

void ImageTransaction::Rollback() {
    if (m_Snapshot && m_Image != nullptr) {
        *m_Image = std::move(*m_Snapshot);
        m_Snapshot.reset();
    }
}

} // namespace wefe
