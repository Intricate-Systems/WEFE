#pragma once

#include <cstdint>
#include <cstring>

#include "wefe/byteio.hpp"
#include "wefe/headers.hpp"
#include "wefe/types.hpp"

namespace wefe::test {

inline std::uint16_t ReadU16(const Bytes& file, std::size_t offset) {
    if (offset + 2 > file.size()) {
        return 0;
    }
    return static_cast<std::uint16_t>(file[offset] | (file[offset + 1] << 8));
}

inline std::uint32_t ReadU32(const Bytes& file, std::size_t offset) {
    if (offset + 4 > file.size()) {
        return 0;
    }
    return static_cast<std::uint32_t>(file[offset]) |
           (static_cast<std::uint32_t>(file[offset + 1]) << 8) |
           (static_cast<std::uint32_t>(file[offset + 2]) << 16) |
           (static_cast<std::uint32_t>(file[offset + 3]) << 24);
}

inline void WriteU16(Bytes& file, std::size_t offset, std::uint16_t value) {
    if (offset + 2 > file.size()) {
        return;
    }
    file[offset] = static_cast<std::uint8_t>(value & 0xFF);
    file[offset + 1] = static_cast<std::uint8_t>((value >> 8) & 0xFF);
}

inline void WriteU32(Bytes& file, std::size_t offset, std::uint32_t value) {
    if (offset + 4 > file.size()) {
        return;
    }
    for (int index = 0; index < 4; ++index) {
        file[offset + static_cast<std::size_t>(index)] =
            static_cast<std::uint8_t>((value >> (index * 8)) & 0xFF);
    }
}

struct ImageOffsets {
    std::size_t Pe = 0;
    std::size_t Coff = 0;
    std::size_t Optional = 0;
    std::size_t Directories = 0;
    std::size_t Sections = 0;
    std::uint16_t SectionCount = 0;
};

inline ImageOffsets Locate(const Bytes& file) {
    ImageOffsets offsets;
    if (file.size() < DosHeaderSize) {
        return offsets;
    }
    offsets.Pe = ReadU32(file, 0x3C);
    offsets.Coff = offsets.Pe + 4;
    offsets.Optional = offsets.Coff + CoffHeaderSize;
    offsets.Directories = offsets.Optional + OptionalHeader32PlusSize;
    offsets.SectionCount = ReadU16(file, offsets.Coff + 2);
    offsets.Sections = offsets.Optional + ReadU16(file, offsets.Coff + 16);
    return offsets;
}

} // namespace wefe::test
