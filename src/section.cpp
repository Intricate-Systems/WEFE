#include "wefe/section.hpp"

#include "wefe/text.hpp"

namespace wefe {

void Section::SetName(std::string name) {
    if (name.size() > MaxSectionNameLength) {
        throw Error(ErrorCode::InvalidArgument,
                    "section name '" + name + "' exceeds " + std::to_string(MaxSectionNameLength) +
                        " characters");
    }
    m_Header.Name = std::move(name);
    m_Dirty = true;
}

void Section::SetData(Bytes data) {
    m_Data = std::move(data);
    m_Header.SizeOfRawData = static_cast<std::uint32_t>(m_Data.size());
    if (m_Header.VirtualSize < m_Header.SizeOfRawData) {
        m_Header.VirtualSize = m_Header.SizeOfRawData;
    }
    m_Dirty = true;
}

void Section::ResizeRaw(std::uint32_t size) {
    if (size > limits::MaxImageSize) {
        throw Error(ErrorCode::LimitExceeded, "section size exceeds supported image size", size);
    }
    m_Data.resize(size, 0);
    m_Header.SizeOfRawData = size;
    if (m_Header.VirtualSize < size) {
        m_Header.VirtualSize = size;
    }
    m_Dirty = true;
}

Rva Section::AppendData(ByteView data, std::uint32_t alignment, std::uint8_t fill) {
    if (alignment > 1) {
        const std::size_t aligned = static_cast<std::size_t>(AlignUp<std::uint64_t>(m_Data.size(), alignment));
        m_Data.resize(aligned, fill);
    }
    const std::uint64_t rva = static_cast<std::uint64_t>(m_Header.VirtualAddress) + m_Data.size();
    m_Data.insert(m_Data.end(), data.begin(), data.end());
    if (rva + data.size() > 0xFFFFFFFFull) {
        throw Error(ErrorCode::LimitExceeded, "appended data crosses the 4 GiB RVA boundary");
    }
    m_Header.SizeOfRawData = static_cast<std::uint32_t>(m_Data.size());
    if (m_Header.VirtualSize < m_Header.SizeOfRawData) {
        m_Header.VirtualSize = m_Header.SizeOfRawData;
    }
    m_Dirty = true;
    return static_cast<Rva>(rva);
}

void Section::RequireContains(Rva rva, std::size_t length) const {
    if (rva < m_Header.VirtualAddress) {
        throw Error(ErrorCode::RvaOutOfRange,
                    "rva 0x" + Hex(rva) + " is below section " + m_Header.Name + " at 0x" +
                        Hex(m_Header.VirtualAddress));
    }
    const std::uint64_t offset = static_cast<std::uint64_t>(rva) - m_Header.VirtualAddress;
    if (offset > m_Data.size() || length > m_Data.size() - offset) {
        throw Error(ErrorCode::RvaOutOfRange,
                    "rva 0x" + Hex(rva) + " (length " + std::to_string(length) + ") is outside section " +
                        m_Header.Name + " raw data (" + std::to_string(m_Data.size()) + " bytes)",
                    rva);
    }
}

void Section::Patch(Rva rva, ByteView data) {
    RequireContains(rva, data.size());
    const std::size_t offset = static_cast<std::size_t>(static_cast<std::uint64_t>(rva) - m_Header.VirtualAddress);
    std::memcpy(m_Data.data() + offset, data.data(), data.size());
    m_Dirty = true;
}

void Section::PatchU64(Rva rva, std::uint64_t value) {
    std::uint8_t raw[8];
    for (int index = 0; index < 8; ++index) {
        raw[index] = static_cast<std::uint8_t>((value >> (index * 8)) & 0xFF);
    }
    Patch(rva, ByteView(raw, 8));
}

void Section::PatchU32(Rva rva, std::uint32_t value) {
    std::uint8_t raw[4];
    for (int index = 0; index < 4; ++index) {
        raw[index] = static_cast<std::uint8_t>((value >> (index * 8)) & 0xFF);
    }
    Patch(rva, ByteView(raw, 4));
}

std::uint64_t Section::ReadU64(Rva rva) const {
    RequireContains(rva, 8);
    return MakeReader().U64(static_cast<std::uint64_t>(rva) - m_Header.VirtualAddress);
}

std::uint32_t Section::ReadU32(Rva rva) const {
    RequireContains(rva, 4);
    return MakeReader().U32(static_cast<std::uint64_t>(rva) - m_Header.VirtualAddress);
}

std::uint16_t Section::ReadU16(Rva rva) const {
    RequireContains(rva, 2);
    return MakeReader().U16(static_cast<std::uint64_t>(rva) - m_Header.VirtualAddress);
}

std::uint8_t Section::ReadU8(Rva rva) const {
    RequireContains(rva, 1);
    return MakeReader().U8(static_cast<std::uint64_t>(rva) - m_Header.VirtualAddress);
}

std::string Section::Describe() const {
    std::string text = m_Header.Name;
    text += " rva=0x" + Hex(m_Header.VirtualAddress);
    text += " vsize=0x" + Hex(m_Header.VirtualSize);
    text += " raw=0x" + Hex(m_Header.PointerToRawData) + "+0x" + Hex(m_Header.SizeOfRawData);
    text += " [" + wefe::ToString(m_Header.Characteristics) + "]";
    return text;
}

} // namespace wefe
