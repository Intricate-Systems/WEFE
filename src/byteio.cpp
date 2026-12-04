#include "wefe/byteio.hpp"

namespace wefe {

std::uint64_t Fnv1a64(ByteView data) noexcept {
    std::uint64_t hash = 0xCBF29CE484222325ull;
    for (const std::uint8_t byte : data) {
        hash ^= byte;
        hash *= 0x100000001B3ull;
    }
    return hash;
}

std::uint32_t ComputeImageChecksum(ByteView file, std::uint64_t checksumOffset) noexcept {
    std::uint64_t sum = 0;
    const std::size_t count = file.size();
    const std::uint8_t* data = file.data();

    for (std::size_t index = 0; index + 1 < count; index += 2) {
        if (index >= checksumOffset && index < checksumOffset + 4) {
            continue;
        }
        const std::uint16_t word = static_cast<std::uint16_t>(
            static_cast<std::uint16_t>(data[index]) | (static_cast<std::uint16_t>(data[index + 1]) << 8));
        sum += word;
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    if ((count & 1) != 0) {
        if (count - 1 < checksumOffset || count - 1 >= checksumOffset + 4) {
            sum += data[count - 1];
            sum = (sum & 0xFFFF) + (sum >> 16);
        }
    }
    while (sum >> 16) {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    return static_cast<std::uint32_t>((sum & 0xFFFF) + count);
}

} // namespace wefe
