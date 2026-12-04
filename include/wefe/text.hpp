#pragma once

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace wefe {

[[nodiscard]] std::string Utf16ToUtf8(const std::uint16_t* data, std::size_t count);

[[nodiscard]] std::string Utf16ToUtf8(std::u16string_view text);

[[nodiscard]] std::u16string Utf8ToUtf16(std::string_view text);

[[nodiscard]] std::string Hex(std::uint64_t value);

[[nodiscard]] std::string Hex(std::uint64_t value, int width);

[[nodiscard]] std::string AsciiLower(std::string_view text);

[[nodiscard]] bool IEquals(std::string_view a, std::string_view b) noexcept;

[[nodiscard]] bool ICaseContains(std::string_view haystack, std::string_view needle) noexcept;

[[nodiscard]] std::string Trim(std::string_view text);

[[nodiscard]] std::string PrintableAscii(std::uint8_t value);

} // namespace wefe
