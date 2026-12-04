#pragma once

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>
#include <span>
#include <string>
#include <string_view>
#include <type_traits>
#include <vector>

#include "wefe/error.hpp"
#include "wefe/limits.hpp"
#include "wefe/text.hpp"
#include "wefe/types.hpp"

namespace wefe {

using ByteView = std::span<const std::uint8_t>;

[[nodiscard]] inline ByteView AsBytes(const Bytes& buffer) noexcept {
    return ByteView(buffer.data(), buffer.size());
}

[[nodiscard]] inline ByteView AsBytes(std::string_view text) noexcept {
    return ByteView(reinterpret_cast<const std::uint8_t*>(text.data()), text.size());
}

template <typename T>
[[nodiscard]] constexpr T AlignUp(T value, T alignment) noexcept {
    static_assert(std::is_integral_v<T>, "AlignUp requires an integral type");
    if (alignment <= 1) {
        return value;
    }
    const T remainder = static_cast<T>(value % alignment);
    return remainder == 0 ? value : static_cast<T>(value + (alignment - remainder));
}

template <typename T>
[[nodiscard]] constexpr bool IsAligned(T value, T alignment) noexcept {
    return alignment <= 1 || (value % alignment) == 0;
}

[[nodiscard]] constexpr bool IsPowerOfTwo(std::uint64_t value) noexcept {
    return value != 0 && (value & (value - 1)) == 0;
}

// Bounds-checked little-endian reader over an immutable byte range.
class Reader {
public:
    Reader() = default;

    explicit Reader(ByteView data, std::string_view source = {})
        : m_Data(data), m_Source(source) {}

    [[nodiscard]] ByteView Data() const noexcept { return m_Data; }

    [[nodiscard]] std::size_t Size() const noexcept { return m_Data.size(); }

    [[nodiscard]] bool Empty() const noexcept { return m_Data.empty(); }

    [[nodiscard]] std::string_view Source() const noexcept { return m_Source; }

    [[nodiscard]] bool InRange(std::uint64_t offset, std::uint64_t length) const noexcept {
        return offset <= m_Data.size() && length <= m_Data.size() - offset;
    }

    void RequireRange(std::uint64_t offset, std::uint64_t length) const {
        if (!InRange(offset, length)) {
            throw Error(ErrorCode::TruncatedData,
                        Describe("read past end of data",
                                 offset,
                                 length),
                        offset);
        }
    }

    [[nodiscard]] std::uint8_t U8(std::uint64_t offset) const {
        RequireRange(offset, 1);
        return m_Data[static_cast<std::size_t>(offset)];
    }

    [[nodiscard]] std::uint16_t U16(std::uint64_t offset) const {
        RequireRange(offset, 2);
        const auto* pointer = m_Data.data() + offset;
        return static_cast<std::uint16_t>(pointer[0] | (pointer[1] << 8));
    }

    [[nodiscard]] std::uint32_t U32(std::uint64_t offset) const {
        RequireRange(offset, 4);
        const auto* pointer = m_Data.data() + offset;
        return static_cast<std::uint32_t>(pointer[0]) |
               (static_cast<std::uint32_t>(pointer[1]) << 8) |
               (static_cast<std::uint32_t>(pointer[2]) << 16) |
               (static_cast<std::uint32_t>(pointer[3]) << 24);
    }

    [[nodiscard]] std::uint64_t U64(std::uint64_t offset) const {
        const std::uint64_t low = U32(offset);
        const std::uint64_t high = U32(offset + 4);
        return low | (high << 32);
    }

    [[nodiscard]] std::int8_t I8(std::uint64_t offset) const {
        return static_cast<std::int8_t>(U8(offset));
    }

    [[nodiscard]] std::int16_t I16(std::uint64_t offset) const {
        return static_cast<std::int16_t>(U16(offset));
    }

    [[nodiscard]] std::int32_t I32(std::uint64_t offset) const {
        return static_cast<std::int32_t>(U32(offset));
    }

    [[nodiscard]] std::int64_t I64(std::uint64_t offset) const {
        return static_cast<std::int64_t>(U64(offset));
    }

    [[nodiscard]] ByteView Slice(std::uint64_t offset, std::uint64_t length) const {
        RequireRange(offset, length);
        return ByteView(m_Data.data() + offset, static_cast<std::size_t>(length));
    }

    // Reads a NUL-terminated byte string. The terminator must exist inside the buffer.
    [[nodiscard]] std::string_view CStringView(std::uint64_t offset, std::uint64_t limit = limits::MaxStringLength) const {
        RequireRange(offset, 0);
        const std::size_t available = m_Data.size() - static_cast<std::size_t>(offset);
        const std::size_t scan = static_cast<std::size_t>(std::min<std::uint64_t>(available, limit));
        const auto* begin = m_Data.data() + offset;
        for (std::size_t index = 0; index < scan; ++index) {
            if (begin[index] == 0) {
                return std::string_view(reinterpret_cast<const char*>(begin), index);
            }
        }
        throw Error(ErrorCode::UnterminatedString, Describe("unterminated string", offset, scan), offset);
    }

    [[nodiscard]] std::string CString(std::uint64_t offset,
                                      std::uint64_t limit = limits::MaxStringLength) const {
        return std::string(CStringView(offset, limit));
    }

    // Reads up to `capacity` bytes of a NUL-terminated string, returning what is present.
    [[nodiscard]] std::string FixedString(std::uint64_t offset, std::size_t capacity) const {
        RequireRange(offset, capacity);
        const auto* begin = m_Data.data() + offset;
        std::size_t length = 0;
        while (length < capacity && begin[length] != 0) {
            ++length;
        }
        return std::string(reinterpret_cast<const char*>(begin), length);
    }

    [[nodiscard]] Reader SubReader(std::uint64_t offset, std::uint64_t length,
                                   std::string_view source = {}) const {
        const ByteView slice = Slice(offset, length);
        return Reader(source.empty() ? m_Source : source, slice);
    }

private:
    Reader(std::string_view source, ByteView data) : m_Data(data), m_Source(source) {}

    [[nodiscard]] std::string Describe(const char* what, std::uint64_t offset,
                                       std::uint64_t length) const {
        std::string message(what);
        message += " at offset 0x" + Hex(offset) + " (length " + std::to_string(length) +
                   ", size " + std::to_string(m_Data.size()) + ")";
        if (!m_Source.empty()) {
            message += " in ";
            message += m_Source;
        }
        return message;
    }

    ByteView m_Data{};
    std::string m_Source;
};

// Bounds-checked little-endian writer that grows its buffer on demand.
class Writer {
public:
    explicit Writer(Bytes& buffer) : m_Buffer(buffer) {}

    [[nodiscard]] std::size_t Size() const noexcept { return m_Buffer.size(); }

    [[nodiscard]] Bytes& Buffer() noexcept { return m_Buffer; }

    [[nodiscard]] const Bytes& Buffer() const noexcept { return m_Buffer; }

    void Clear() { m_Buffer.clear(); }

    void Reserve(std::size_t capacity) { m_Buffer.reserve(capacity); }

    void Resize(std::size_t size, std::uint8_t fill = 0) { m_Buffer.resize(size, fill); }

    void PutU8(std::uint64_t offset, std::uint8_t value) {
        Ensure(offset, 1);
        m_Buffer[static_cast<std::size_t>(offset)] = value;
    }

    void PutU16(std::uint64_t offset, std::uint16_t value) {
        Ensure(offset, 2);
        auto* pointer = m_Buffer.data() + offset;
        pointer[0] = static_cast<std::uint8_t>(value & 0xFF);
        pointer[1] = static_cast<std::uint8_t>((value >> 8) & 0xFF);
    }

    void PutU32(std::uint64_t offset, std::uint32_t value) {
        Ensure(offset, 4);
        auto* pointer = m_Buffer.data() + offset;
        pointer[0] = static_cast<std::uint8_t>(value & 0xFF);
        pointer[1] = static_cast<std::uint8_t>((value >> 8) & 0xFF);
        pointer[2] = static_cast<std::uint8_t>((value >> 16) & 0xFF);
        pointer[3] = static_cast<std::uint8_t>((value >> 24) & 0xFF);
    }

    void PutU64(std::uint64_t offset, std::uint64_t value) {
        PutU32(offset, static_cast<std::uint32_t>(value & 0xFFFFFFFFu));
        PutU32(offset + 4, static_cast<std::uint32_t>(value >> 32));
    }

    void PutBytes(std::uint64_t offset, ByteView data) {
        if (data.empty()) {
            return;
        }
        Ensure(offset, data.size());
        std::memcpy(m_Buffer.data() + offset, data.data(), data.size());
    }

    void PutString(std::uint64_t offset, std::string_view text, bool terminate = true) {
        PutBytes(offset, AsBytes(text));
        if (terminate) {
            PutU8(offset + text.size(), 0);
        }
    }

    void AppendU8(std::uint8_t value) { m_Buffer.push_back(value); }

    void AppendU16(std::uint16_t value) {
        m_Buffer.push_back(static_cast<std::uint8_t>(value & 0xFF));
        m_Buffer.push_back(static_cast<std::uint8_t>((value >> 8) & 0xFF));
    }

    void AppendU32(std::uint32_t value) {
        for (int shift = 0; shift < 32; shift += 8) {
            m_Buffer.push_back(static_cast<std::uint8_t>((value >> shift) & 0xFF));
        }
    }

    void AppendU64(std::uint64_t value) {
        for (int shift = 0; shift < 64; shift += 8) {
            m_Buffer.push_back(static_cast<std::uint8_t>((value >> shift) & 0xFF));
        }
    }

    void AppendBytes(ByteView data) {
        m_Buffer.insert(m_Buffer.end(), data.begin(), data.end());
    }

    void AppendFill(std::size_t count, std::uint8_t fill = 0) {
        m_Buffer.insert(m_Buffer.end(), count, fill);
    }

    // Zero (or fill) pads to the next multiple of `alignment`.
    void AlignTo(std::size_t alignment, std::uint8_t fill = 0) {
        if (alignment <= 1) {
            return;
        }
        const std::size_t remainder = m_Buffer.size() % alignment;
        if (remainder != 0) {
            AppendFill(alignment - remainder, fill);
        }
    }

    void PadTo(std::size_t targetSize, std::uint8_t fill = 0) {
        if (targetSize > m_Buffer.size()) {
            AppendFill(targetSize - m_Buffer.size(), fill);
        }
    }

    // Guarantees the buffer covers [offset, offset + length) before a raw-memory write.
    void EnsureRegion(std::uint64_t offset, std::uint64_t length) { Ensure(offset, length); }

private:
    void Ensure(std::uint64_t offset, std::uint64_t length) {
        const std::uint64_t end = offset + length;
        if (end > std::numeric_limits<std::size_t>::max()) {
            throw Error(ErrorCode::BufferOverflow, "write offset exceeds addressable size");
        }
        if (m_Buffer.size() < end) {
            m_Buffer.resize(static_cast<std::size_t>(end), 0);
        }
    }

    Bytes& m_Buffer;
};

// FNV-1a 64-bit digest, used for cheap content comparison in tests and diagnostics.
[[nodiscard]] std::uint64_t Fnv1a64(ByteView data) noexcept;

// Standard PE image checksum (the one stored in the optional header).
[[nodiscard]] std::uint32_t ComputeImageChecksum(ByteView file, std::uint64_t checksumOffset) noexcept;

} // namespace wefe
