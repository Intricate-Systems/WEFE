#pragma once

#include <array>
#include <cstddef>
#include <cstdint>

#include "wefe/byteio.hpp"

namespace wefe {

// SHA-256 and SHA-1 as specified by FIPS 180-4. Both are used by Authenticode and by the
// certificate code, so they live in one place instead of being duplicated per directory parser.
class Sha256 {
public:
    Sha256() { Reset(); }

    void Reset();

    void Update(ByteView data);

    [[nodiscard]] Bytes Final();

private:
    static std::uint32_t RotateRight(std::uint32_t value, std::uint32_t count) {
        return (value >> count) | (value << (32 - count));
    }

    void Transform(const std::uint8_t* block);

    std::array<std::uint32_t, 8> m_State{};
    std::array<std::uint8_t, 64> m_Buffer{};
    std::size_t m_BufferSize = 0;
    std::uint64_t m_TotalSize = 0;
};

class Sha1 {
public:
    Sha1() { Reset(); }

    void Reset();

    void Update(ByteView data);

    [[nodiscard]] Bytes Final();

private:
    static std::uint32_t RotateLeft(std::uint32_t value, int count) {
        return (value << count) | (value >> (32 - count));
    }

    void Transform(const std::uint8_t* block);

    std::array<std::uint32_t, 5> m_State{};
    std::array<std::uint8_t, 64> m_Buffer{};
    std::size_t m_BufferSize = 0;
    std::uint64_t m_TotalSize = 0;
};

} // namespace wefe
