#pragma once

#include <array>
#include <cstdint>
#include <string>
#include <vector>

#include "wefe/byteio.hpp"
#include "wefe/error.hpp"
#include "wefe/types.hpp"

namespace wefe {

inline constexpr std::uint16_t DosMagic = 0x5A4D;
inline constexpr std::uint32_t PeSignature = 0x00004550;
inline constexpr std::uint16_t OptionalHeader32Magic = 0x010B;
inline constexpr std::uint16_t OptionalHeader32PlusMagic = 0x020B;
inline constexpr std::size_t DosHeaderSize = 0x40;
inline constexpr std::size_t CoffHeaderSize = 20;
inline constexpr std::size_t OptionalHeader32Size = 96;
inline constexpr std::size_t OptionalHeader32PlusSize = 112;
inline constexpr std::size_t SectionHeaderSize = 40;
inline constexpr std::size_t DataDirectoryEntrySize = 8;
inline constexpr std::size_t MaxSectionNameLength = 8;

struct DosHeader {
    std::uint16_t Magic = DosMagic;
    std::uint16_t BytesOnLastPage = 0x90;
    std::uint16_t PagesInFile = 0x03;
    std::uint16_t RelocationCount = 0;
    std::uint16_t HeaderParagraphs = 0x04;
    std::uint16_t MinAlloc = 0;
    std::uint16_t MaxAlloc = 0xFFFF;
    std::uint16_t InitialSs = 0;
    std::uint16_t InitialSp = 0xB8;
    std::uint16_t Checksum = 0;
    std::uint16_t InitialIp = 0;
    std::uint16_t InitialCs = 0;
    std::uint16_t RelocationTableOffset = 0x40;
    std::uint16_t OverlayNumber = 0;
    std::array<std::uint16_t, 4> Reserved1{};
    std::uint16_t OemId = 0;
    std::uint16_t OemInfo = 0;
    std::array<std::uint16_t, 10> Reserved2{};
    std::uint32_t PeOffset = DosHeaderSize;

    [[nodiscard]] static DosHeader Parse(const Reader& reader, std::uint64_t offset = 0);

    [[nodiscard]] Bytes Serialize() const;

    void WriteTo(Writer& writer, std::uint64_t offset) const;
};

struct DataDirectory {
    Rva Address = 0;
    std::uint32_t Size = 0;

    [[nodiscard]] bool Present() const noexcept { return Address != 0 && Size != 0; }

    [[nodiscard]] bool Empty() const noexcept { return Address == 0 && Size == 0; }

    [[nodiscard]] Rva End() const noexcept {
        return static_cast<Rva>(static_cast<std::uint64_t>(Address) + Size);
    }

    friend bool operator==(const DataDirectory&, const DataDirectory&) = default;
};

struct CoffHeader {
    Machine MachineType = Machine::Amd64;
    std::uint16_t NumberOfSections = 0;
    std::uint32_t TimeDateStamp = 0;
    std::uint32_t PointerToSymbolTable = 0;
    std::uint32_t NumberOfSymbols = 0;
    std::uint16_t SizeOfOptionalHeader = static_cast<std::uint16_t>(OptionalHeader32PlusSize +
                                                                   DirectoryCount * DataDirectoryEntrySize);
    FileCharacteristics Characteristics = FileCharacteristics::ExecutableImage |
                                          FileCharacteristics::LargeAddressAware;

    [[nodiscard]] static CoffHeader Parse(const Reader& reader, std::uint64_t offset);

    [[nodiscard]] Bytes Serialize() const;

    void WriteTo(Writer& writer, std::uint64_t offset) const;
};

struct OptionalHeader {
    std::uint16_t Magic = OptionalHeader32PlusMagic;
    std::uint8_t MajorLinkerVersion = 0;
    std::uint8_t MinorLinkerVersion = 0;
    std::uint32_t SizeOfCode = 0;
    std::uint32_t SizeOfInitializedData = 0;
    std::uint32_t SizeOfUninitializedData = 0;
    Rva AddressOfEntryPoint = 0;
    Rva BaseOfCode = 0;
    std::uint64_t ImageBase = 0x140000000ull;
    std::uint32_t SectionAlignment = 0x1000;
    std::uint32_t FileAlignment = 0x200;
    std::uint16_t MajorOperatingSystemVersion = 6;
    std::uint16_t MinorOperatingSystemVersion = 0;
    std::uint16_t MajorImageVersion = 0;
    std::uint16_t MinorImageVersion = 0;
    std::uint16_t MajorSubsystemVersion = 6;
    std::uint16_t MinorSubsystemVersion = 0;
    std::uint32_t Win32VersionValue = 0;
    std::uint32_t SizeOfImage = 0;
    std::uint32_t SizeOfHeaders = 0;
    std::uint32_t CheckSum = 0;
    Subsystem SubsystemType = Subsystem::WindowsCui;
    DllCharacteristics DllCharacteristicsValue = DllCharacteristics::DynamicBase |
                                                 DllCharacteristics::NxCompat |
                                                 DllCharacteristics::HighEntropyVa;
    std::uint64_t SizeOfStackReserve = 0x100000;
    std::uint64_t SizeOfStackCommit = 0x1000;
    std::uint64_t SizeOfHeapReserve = 0x100000;
    std::uint64_t SizeOfHeapCommit = 0x1000;
    std::uint32_t LoaderFlags = 0;
    std::uint32_t NumberOfRvaAndSizes = DirectoryCount;
    std::array<DataDirectory, DirectoryCount> Directories{};

    [[nodiscard]] static OptionalHeader Parse(const Reader& reader, std::uint64_t offset,
                                             std::uint32_t directoryCount);

    [[nodiscard]] Bytes Serialize() const;

    void WriteTo(Writer& writer, std::uint64_t offset) const;

    [[nodiscard]] const DataDirectory& Directory(DirectoryIndex index) const {
        return Directories[DirectoryOrdinal(index)];
    }

    [[nodiscard]] DataDirectory& Directory(DirectoryIndex index) {
        return Directories[DirectoryOrdinal(index)];
    }

    [[nodiscard]] bool IsPe32Plus() const noexcept { return Magic == OptionalHeader32PlusMagic; }

    // Size of the fixed part of the optional header, before the data directories.
    [[nodiscard]] std::size_t FixedSize() const noexcept {
        return IsPe32Plus() ? OptionalHeader32PlusSize : OptionalHeader32Size;
    }

    [[nodiscard]] Va EntryPointVa() const noexcept {
        return ImageBase + AddressOfEntryPoint;
    }
};

struct SectionHeader {
    std::string Name;
    std::uint32_t VirtualSize = 0;
    Rva VirtualAddress = 0;
    std::uint32_t SizeOfRawData = 0;
    std::uint32_t PointerToRawData = 0;
    std::uint32_t PointerToRelocations = 0;
    std::uint32_t PointerToLinenumbers = 0;
    std::uint16_t NumberOfRelocations = 0;
    std::uint16_t NumberOfLinenumbers = 0;
    SectionCharacteristics Characteristics = SectionCharacteristics::None;
    std::array<std::uint8_t, MaxSectionNameLength> RawName{};

    [[nodiscard]] static SectionHeader Parse(const Reader& reader, std::uint64_t offset);

    [[nodiscard]] Bytes Serialize() const;

    void WriteTo(Writer& writer, std::uint64_t offset) const;

    [[nodiscard]] std::uint32_t Span() const noexcept {
        return SizeOfRawData > VirtualSize ? SizeOfRawData : VirtualSize;
    }
};

// Rich header (the undocumented pre-PE metadata block written by the Microsoft linker).
struct RichEntry {
    std::uint16_t ProductId = 0;
    std::uint16_t BuildNumber = 0;
    std::uint32_t UseCount = 0;

    friend bool operator==(const RichEntry&, const RichEntry&) = default;
};

class RichHeader {
public:
    [[nodiscard]] static RichHeader Parse(const Reader& reader, std::uint32_t peOffset);

    [[nodiscard]] bool Present() const noexcept { return m_Present; }

    [[nodiscard]] std::uint32_t Key() const noexcept { return m_Key; }

    [[nodiscard]] const std::vector<RichEntry>& Entries() const noexcept { return m_Entries; }

    [[nodiscard]] std::uint32_t StartOffset() const noexcept { return m_Start; }

    [[nodiscard]] std::uint32_t EndOffset() const noexcept { return m_End; }

    // Serializes the decoded rich block back to its obfuscated on-disk form.
    [[nodiscard]] Bytes Serialize() const;

    [[nodiscard]] std::string Describe() const;

private:
    bool m_Present = false;
    std::uint32_t m_Key = 0;
    std::uint32_t m_Start = 0;
    std::uint32_t m_End = 0;
    std::vector<RichEntry> m_Entries;
};

} // namespace wefe
