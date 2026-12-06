#include "wefe/headers.hpp"

#include "wefe/text.hpp"

namespace wefe {

namespace {

std::array<std::uint8_t, 8> EncodeSectionName(const std::string& name) {
    std::array<std::uint8_t, 8> raw{};
    const std::size_t count = name.size() < 8 ? name.size() : 8;
    for (std::size_t index = 0; index < count; ++index) {
        raw[index] = static_cast<std::uint8_t>(name[index]);
    }
    return raw;
}

std::string DecodeSectionName(const std::uint8_t* raw) {
    std::size_t length = 0;
    while (length < 8 && raw[length] != 0) {
        ++length;
    }
    return std::string(reinterpret_cast<const char*>(raw), length);
}

} // namespace

DosHeader DosHeader::Parse(const Reader& reader, std::uint64_t offset) {
    reader.RequireRange(offset, DosHeaderSize);
    DosHeader header;
    header.Magic = reader.U16(offset);
    if (header.Magic != DosMagic) {
        throw Error(ErrorCode::InvalidDosHeader,
                    "missing MZ signature (found 0x" + Hex(header.Magic, 4) + ")", offset);
    }
    header.BytesOnLastPage = reader.U16(offset + 0x02);
    header.PagesInFile = reader.U16(offset + 0x04);
    header.RelocationCount = reader.U16(offset + 0x06);
    header.HeaderParagraphs = reader.U16(offset + 0x08);
    header.MinAlloc = reader.U16(offset + 0x0A);
    header.MaxAlloc = reader.U16(offset + 0x0C);
    header.InitialSs = reader.U16(offset + 0x0E);
    header.InitialSp = reader.U16(offset + 0x10);
    header.Checksum = reader.U16(offset + 0x12);
    header.InitialIp = reader.U16(offset + 0x14);
    header.InitialCs = reader.U16(offset + 0x16);
    header.RelocationTableOffset = reader.U16(offset + 0x18);
    header.OverlayNumber = reader.U16(offset + 0x1A);
    for (std::size_t index = 0; index < header.Reserved1.size(); ++index) {
        header.Reserved1[index] = reader.U16(offset + 0x1C + index * 2);
    }
    header.OemId = reader.U16(offset + 0x24);
    header.OemInfo = reader.U16(offset + 0x26);
    for (std::size_t index = 0; index < header.Reserved2.size(); ++index) {
        header.Reserved2[index] = reader.U16(offset + 0x28 + index * 2);
    }
    header.PeOffset = reader.U32(offset + 0x3C);
    return header;
}

Bytes DosHeader::Serialize() const {
    Bytes buffer(DosHeaderSize, 0);
    Writer writer(buffer);
    WriteTo(writer, 0);
    return buffer;
}

void DosHeader::WriteTo(Writer& writer, std::uint64_t offset) const {
    writer.EnsureRegion(offset, DosHeaderSize);
    writer.PutU16(offset + 0x00, Magic);
    writer.PutU16(offset + 0x02, BytesOnLastPage);
    writer.PutU16(offset + 0x04, PagesInFile);
    writer.PutU16(offset + 0x06, RelocationCount);
    writer.PutU16(offset + 0x08, HeaderParagraphs);
    writer.PutU16(offset + 0x0A, MinAlloc);
    writer.PutU16(offset + 0x0C, MaxAlloc);
    writer.PutU16(offset + 0x0E, InitialSs);
    writer.PutU16(offset + 0x10, InitialSp);
    writer.PutU16(offset + 0x12, Checksum);
    writer.PutU16(offset + 0x14, InitialIp);
    writer.PutU16(offset + 0x16, InitialCs);
    writer.PutU16(offset + 0x18, RelocationTableOffset);
    writer.PutU16(offset + 0x1A, OverlayNumber);
    for (std::size_t index = 0; index < Reserved1.size(); ++index) {
        writer.PutU16(offset + 0x1C + index * 2, Reserved1[index]);
    }
    writer.PutU16(offset + 0x24, OemId);
    writer.PutU16(offset + 0x26, OemInfo);
    for (std::size_t index = 0; index < Reserved2.size(); ++index) {
        writer.PutU16(offset + 0x28 + index * 2, Reserved2[index]);
    }
    writer.PutU32(offset + 0x3C, PeOffset);
}

CoffHeader CoffHeader::Parse(const Reader& reader, std::uint64_t offset) {
    reader.RequireRange(offset, CoffHeaderSize);
    CoffHeader header;
    header.MachineType = static_cast<Machine>(reader.U16(offset));
    header.NumberOfSections = reader.U16(offset + 2);
    header.TimeDateStamp = reader.U32(offset + 4);
    header.PointerToSymbolTable = reader.U32(offset + 8);
    header.NumberOfSymbols = reader.U32(offset + 12);
    header.SizeOfOptionalHeader = reader.U16(offset + 16);
    header.Characteristics = static_cast<FileCharacteristics>(reader.U16(offset + 18));
    return header;
}

Bytes CoffHeader::Serialize() const {
    Bytes buffer(CoffHeaderSize, 0);
    Writer writer(buffer);
    WriteTo(writer, 0);
    return buffer;
}

void CoffHeader::WriteTo(Writer& writer, std::uint64_t offset) const {
    writer.EnsureRegion(offset, CoffHeaderSize);
    writer.PutU16(offset + 0, static_cast<std::uint16_t>(MachineType));
    writer.PutU16(offset + 2, NumberOfSections);
    writer.PutU32(offset + 4, TimeDateStamp);
    writer.PutU32(offset + 8, PointerToSymbolTable);
    writer.PutU32(offset + 12, NumberOfSymbols);
    writer.PutU16(offset + 16, SizeOfOptionalHeader);
    writer.PutU16(offset + 18, static_cast<std::uint16_t>(Characteristics));
}

OptionalHeader OptionalHeader::Parse(const Reader& reader, std::uint64_t offset,
                                     std::uint32_t directoryCount) {
    reader.RequireRange(offset, 2);
    OptionalHeader header;
    header.Magic = reader.U16(offset);
    std::size_t fixedSize = 0;
    if (header.Magic == OptionalHeader32PlusMagic) {
        fixedSize = OptionalHeader32PlusSize;
    } else if (header.Magic == OptionalHeader32Magic) {
        fixedSize = OptionalHeader32Size;
    } else {
        throw Error(ErrorCode::InvalidOptionalHeader,
                    "unexpected optional header magic 0x" + Hex(header.Magic, 4), offset);
    }
    reader.RequireRange(offset, fixedSize);
    header.MajorLinkerVersion = reader.U8(offset + 2);
    header.MinorLinkerVersion = reader.U8(offset + 3);
    header.SizeOfCode = reader.U32(offset + 4);
    header.SizeOfInitializedData = reader.U32(offset + 8);
    header.SizeOfUninitializedData = reader.U32(offset + 12);
    header.AddressOfEntryPoint = reader.U32(offset + 16);
    header.BaseOfCode = reader.U32(offset + 20);
    if (header.IsPe32Plus()) {
        header.ImageBase = reader.U64(offset + 24);
    } else {
        // PE32 has BaseOfData at +24 and a 32-bit ImageBase at +28.
        header.ImageBase = reader.U32(offset + 28);
    }
    header.SectionAlignment = reader.U32(offset + 32);
    header.FileAlignment = reader.U32(offset + 36);
    header.MajorOperatingSystemVersion = reader.U16(offset + 40);
    header.MinorOperatingSystemVersion = reader.U16(offset + 42);
    header.MajorImageVersion = reader.U16(offset + 44);
    header.MinorImageVersion = reader.U16(offset + 46);
    header.MajorSubsystemVersion = reader.U16(offset + 48);
    header.MinorSubsystemVersion = reader.U16(offset + 50);
    header.Win32VersionValue = reader.U32(offset + 52);
    header.SizeOfImage = reader.U32(offset + 56);
    header.SizeOfHeaders = reader.U32(offset + 60);
    header.CheckSum = reader.U32(offset + 64);
    header.SubsystemType = static_cast<Subsystem>(reader.U16(offset + 68));
    header.DllCharacteristicsValue = static_cast<DllCharacteristics>(reader.U16(offset + 70));
    if (header.IsPe32Plus()) {
        header.SizeOfStackReserve = reader.U64(offset + 72);
        header.SizeOfStackCommit = reader.U64(offset + 80);
        header.SizeOfHeapReserve = reader.U64(offset + 88);
        header.SizeOfHeapCommit = reader.U64(offset + 96);
        header.LoaderFlags = reader.U32(offset + 104);
        header.NumberOfRvaAndSizes = reader.U32(offset + 108);
    } else {
        header.SizeOfStackReserve = reader.U32(offset + 72);
        header.SizeOfStackCommit = reader.U32(offset + 76);
        header.SizeOfHeapReserve = reader.U32(offset + 80);
        header.SizeOfHeapCommit = reader.U32(offset + 84);
        header.LoaderFlags = reader.U32(offset + 88);
        header.NumberOfRvaAndSizes = reader.U32(offset + 92);
    }

    header.Directories.fill({});
    const std::uint32_t available = directoryCount < DirectoryCount ? directoryCount : DirectoryCount;
    const std::uint64_t directoryBase = offset + fixedSize;
    for (std::uint32_t index = 0; index < available; ++index) {
        if (!reader.InRange(directoryBase + index * DataDirectoryEntrySize, DataDirectoryEntrySize)) {
            break;
        }
        header.Directories[index].Address = reader.U32(directoryBase + index * DataDirectoryEntrySize);
        header.Directories[index].Size = reader.U32(directoryBase + index * DataDirectoryEntrySize + 4);
    }
    header.NumberOfRvaAndSizes = available;
    return header;
}

Bytes OptionalHeader::Serialize() const {
    const std::size_t size = OptionalHeader32PlusSize + DirectoryCount * DataDirectoryEntrySize;
    Bytes buffer(size, 0);
    Writer writer(buffer);
    WriteTo(writer, 0);
    return buffer;
}

void OptionalHeader::WriteTo(Writer& writer, std::uint64_t offset) const {
    if (!IsPe32Plus()) {
        throw Error(ErrorCode::UnsupportedFormat,
                    "WEFE writes PE32+ optional headers only");
    }
    const std::size_t size = OptionalHeader32PlusSize + DirectoryCount * DataDirectoryEntrySize;
    writer.EnsureRegion(offset, size);
    writer.PutU16(offset, Magic);
    writer.PutU8(offset + 2, MajorLinkerVersion);
    writer.PutU8(offset + 3, MinorLinkerVersion);
    writer.PutU32(offset + 4, SizeOfCode);
    writer.PutU32(offset + 8, SizeOfInitializedData);
    writer.PutU32(offset + 12, SizeOfUninitializedData);
    writer.PutU32(offset + 16, AddressOfEntryPoint);
    writer.PutU32(offset + 20, BaseOfCode);
    writer.PutU64(offset + 24, ImageBase);
    writer.PutU32(offset + 32, SectionAlignment);
    writer.PutU32(offset + 36, FileAlignment);
    writer.PutU16(offset + 40, MajorOperatingSystemVersion);
    writer.PutU16(offset + 42, MinorOperatingSystemVersion);
    writer.PutU16(offset + 44, MajorImageVersion);
    writer.PutU16(offset + 46, MinorImageVersion);
    writer.PutU16(offset + 48, MajorSubsystemVersion);
    writer.PutU16(offset + 50, MinorSubsystemVersion);
    writer.PutU32(offset + 52, Win32VersionValue);
    writer.PutU32(offset + 56, SizeOfImage);
    writer.PutU32(offset + 60, SizeOfHeaders);
    writer.PutU32(offset + 64, CheckSum);
    writer.PutU16(offset + 68, static_cast<std::uint16_t>(SubsystemType));
    writer.PutU16(offset + 70, static_cast<std::uint16_t>(DllCharacteristicsValue));
    writer.PutU64(offset + 72, SizeOfStackReserve);
    writer.PutU64(offset + 80, SizeOfStackCommit);
    writer.PutU64(offset + 88, SizeOfHeapReserve);
    writer.PutU64(offset + 96, SizeOfHeapCommit);
    writer.PutU32(offset + 104, LoaderFlags);
    writer.PutU32(offset + 108, NumberOfRvaAndSizes);

    const std::uint64_t directoryBase = offset + OptionalHeader32PlusSize;
    for (std::size_t index = 0; index < Directories.size(); ++index) {
        writer.PutU32(directoryBase + index * DataDirectoryEntrySize, Directories[index].Address);
        writer.PutU32(directoryBase + index * DataDirectoryEntrySize + 4, Directories[index].Size);
    }
}

SectionHeader SectionHeader::Parse(const Reader& reader, std::uint64_t offset) {
    reader.RequireRange(offset, SectionHeaderSize);
    SectionHeader header;
    for (std::size_t index = 0; index < MaxSectionNameLength; ++index) {
        header.RawName[index] = reader.U8(offset + index);
    }
    header.Name = DecodeSectionName(header.RawName.data());
    header.VirtualSize = reader.U32(offset + 8);
    header.VirtualAddress = reader.U32(offset + 12);
    header.SizeOfRawData = reader.U32(offset + 16);
    header.PointerToRawData = reader.U32(offset + 20);
    header.PointerToRelocations = reader.U32(offset + 24);
    header.PointerToLinenumbers = reader.U32(offset + 28);
    header.NumberOfRelocations = reader.U16(offset + 32);
    header.NumberOfLinenumbers = reader.U16(offset + 34);
    header.Characteristics = static_cast<SectionCharacteristics>(reader.U32(offset + 36));
    return header;
}

Bytes SectionHeader::Serialize() const {
    Bytes buffer(SectionHeaderSize, 0);
    Writer writer(buffer);
    WriteTo(writer, 0);
    return buffer;
}

void SectionHeader::WriteTo(Writer& writer, std::uint64_t offset) const {
    writer.EnsureRegion(offset, SectionHeaderSize);

    std::array<std::uint8_t, MaxSectionNameLength> raw{};
    if (Name.size() > MaxSectionNameLength) {
        // Long section names are stored as "/<offset into string table>" in object files; PE images
        // truncate instead. WEFE never writes object files, so truncation matches the PE loader.
        for (std::size_t index = 0; index < MaxSectionNameLength; ++index) {
            raw[index] = static_cast<std::uint8_t>(Name[index]);
        }
    } else {
        raw = EncodeSectionName(Name);
    }
    for (std::size_t index = 0; index < raw.size(); ++index) {
        writer.PutU8(offset + index, raw[index]);
    }
    writer.PutU32(offset + 8, VirtualSize);
    writer.PutU32(offset + 12, VirtualAddress);
    writer.PutU32(offset + 16, SizeOfRawData);
    writer.PutU32(offset + 20, PointerToRawData);
    writer.PutU32(offset + 24, PointerToRelocations);
    writer.PutU32(offset + 28, PointerToLinenumbers);
    writer.PutU16(offset + 32, NumberOfRelocations);
    writer.PutU16(offset + 34, NumberOfLinenumbers);
    writer.PutU32(offset + 36, Raw(Characteristics));
}

RichHeader RichHeader::Parse(const Reader& reader, std::uint32_t peOffset) {
    RichHeader header;
    if (peOffset < 0x80 || peOffset > reader.Size()) {
        return header;
    }

    // The block is XOR-obfuscated with a key stored in the "Rich" marker.
    std::uint32_t richOffset = 0;
    bool found = false;
    for (std::uint32_t offset = 0x40; offset + 8 <= peOffset; offset += 4) {
        if (reader.U32(offset) == 0x68636952u) { // "Rich"
            richOffset = offset;
            found = true;
            break;
        }
    }
    if (!found) {
        return header;
    }

    const std::uint32_t key = reader.U32(richOffset + 4);
    std::uint32_t danSOffset = 0;
    bool foundDanS = false;
    for (std::uint32_t offset = richOffset; offset >= 8; offset -= 4) {
        const std::uint32_t probe = offset - 8;
        if ((reader.U32(probe) ^ key) == 0x536E6144u) { // "DanS"
            danSOffset = probe;
            foundDanS = true;
            break;
        }
        if (probe < 8) {
            break;
        }
    }
    if (!foundDanS || danSOffset + 16 > richOffset) {
        return header;
    }

    header.m_Present = true;
    header.m_Key = key;
    header.m_Start = danSOffset;
    header.m_End = richOffset + 8;

    const std::uint32_t count = (richOffset - (danSOffset + 16)) / 8;
    if (count > limits::MaxDirectoryEntries) {
        throw Error(ErrorCode::LimitExceeded, "rich header entry count exceeds limit");
    }
    header.m_Entries.reserve(count);
    for (std::uint32_t index = 0; index < count; ++index) {
        const std::uint32_t offset = danSOffset + 16 + index * 8;
        const std::uint32_t id = reader.U32(offset) ^ key;
        const std::uint32_t useCount = reader.U32(offset + 4) ^ key;
        RichEntry entry;
        entry.ProductId = static_cast<std::uint16_t>(id >> 16);
        entry.BuildNumber = static_cast<std::uint16_t>(id & 0xFFFF);
        entry.UseCount = useCount;
        header.m_Entries.push_back(entry);
    }
    return header;
}

Bytes RichHeader::Serialize() const {
    if (!m_Present) {
        return {};
    }
    Bytes buffer(16, 0);
    Writer writer(buffer);
    writer.PutU32(0, 0x536E6144u ^ m_Key); // "DanS" padded with zeros, obfuscated
    writer.PutU32(4, m_Key);
    writer.PutU32(8, m_Key);
    writer.PutU32(12, m_Key);
    for (const RichEntry& entry : m_Entries) {
        const std::uint32_t id = (static_cast<std::uint32_t>(entry.ProductId) << 16) | entry.BuildNumber;
        writer.AppendU32(id ^ m_Key);
        writer.AppendU32(entry.UseCount ^ m_Key);
    }
    writer.AppendU32(0x68636952u); // "Rich"
    writer.AppendU32(m_Key);
    return buffer;
}

std::string RichHeader::Describe() const {
    if (!m_Present) {
        return "no rich header";
    }
    std::string text = "rich header key 0x" + Hex(m_Key, 8) + ", " +
                       std::to_string(m_Entries.size()) + " entries";
    return text;
}

} // namespace wefe
