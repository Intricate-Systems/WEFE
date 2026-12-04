#include "wefe/text.hpp"

#include <algorithm>
#include <array>
#include <cctype>

namespace wefe {

std::string Utf16ToUtf8(const std::uint16_t* data, std::size_t count) {
    std::string out;
    out.reserve(count);
    for (std::size_t index = 0; index < count; ++index) {
        const std::uint32_t unit = data[index];
        std::uint32_t codePoint = unit;
        if (unit >= 0xD800 && unit <= 0xDBFF && index + 1 < count) {
            const std::uint32_t low = data[index + 1];
            if (low >= 0xDC00 && low <= 0xDFFF) {
                codePoint = 0x10000 + ((unit - 0xD800) << 10) + (low - 0xDC00);
                ++index;
            }
        }
        if (codePoint < 0x80) {
            out.push_back(static_cast<char>(codePoint));
        } else if (codePoint < 0x800) {
            out.push_back(static_cast<char>(0xC0 | (codePoint >> 6)));
            out.push_back(static_cast<char>(0x80 | (codePoint & 0x3F)));
        } else if (codePoint < 0x10000) {
            out.push_back(static_cast<char>(0xE0 | (codePoint >> 12)));
            out.push_back(static_cast<char>(0x80 | ((codePoint >> 6) & 0x3F)));
            out.push_back(static_cast<char>(0x80 | (codePoint & 0x3F)));
        } else {
            out.push_back(static_cast<char>(0xF0 | (codePoint >> 18)));
            out.push_back(static_cast<char>(0x80 | ((codePoint >> 12) & 0x3F)));
            out.push_back(static_cast<char>(0x80 | ((codePoint >> 6) & 0x3F)));
            out.push_back(static_cast<char>(0x80 | (codePoint & 0x3F)));
        }
    }
    return out;
}

std::string Utf16ToUtf8(std::u16string_view text) {
    return Utf16ToUtf8(reinterpret_cast<const std::uint16_t*>(text.data()), text.size());
}

std::u16string Utf8ToUtf16(std::string_view text) {
    std::u16string out;
    out.reserve(text.size());
    std::size_t index = 0;
    while (index < text.size()) {
        const auto lead = static_cast<std::uint8_t>(text[index]);
        std::uint32_t codePoint = 0;
        std::size_t extra = 0;
        if (lead < 0x80) {
            codePoint = lead;
        } else if ((lead & 0xE0) == 0xC0) {
            codePoint = lead & 0x1F;
            extra = 1;
        } else if ((lead & 0xF0) == 0xE0) {
            codePoint = lead & 0x0F;
            extra = 2;
        } else if ((lead & 0xF8) == 0xF0) {
            codePoint = lead & 0x07;
            extra = 3;
        } else {
            out.push_back(0xFFFD);
            ++index;
            continue;
        }
        if (index + extra >= text.size()) {
            out.push_back(0xFFFD);
            break;
        }
        for (std::size_t follow = 1; follow <= extra; ++follow) {
            codePoint = (codePoint << 6) | (static_cast<std::uint8_t>(text[index + follow]) & 0x3F);
        }
        index += extra + 1;
        if (codePoint >= 0x10000) {
            codePoint -= 0x10000;
            out.push_back(static_cast<char16_t>(0xD800 + (codePoint >> 10)));
            out.push_back(static_cast<char16_t>(0xDC00 + (codePoint & 0x3FF)));
        } else {
            out.push_back(static_cast<char16_t>(codePoint));
        }
    }
    return out;
}

std::string Hex(std::uint64_t value) {
    constexpr std::array<char, 16> digits{'0', '1', '2', '3', '4', '5', '6', '7',
                                          '8', '9', 'a', 'b', 'c', 'd', 'e', 'f'};
    char buffer[16];
    std::size_t count = 0;
    if (value == 0) {
        return "0";
    }
    while (value != 0) {
        buffer[count++] = digits[value & 0xF];
        value >>= 4;
    }
    std::string out;
    out.reserve(count);
    for (std::size_t index = 0; index < count; ++index) {
        out.push_back(buffer[count - 1 - index]);
    }
    return out;
}

std::string Hex(std::uint64_t value, int width) {
    std::string out = Hex(value);
    if (width > 0 && out.size() < static_cast<std::size_t>(width)) {
        out.insert(0, static_cast<std::size_t>(width) - out.size(), '0');
    }
    return out;
}

std::string AsciiLower(std::string_view text) {
    std::string out(text);
    std::transform(out.begin(), out.end(), out.begin(), [](unsigned char character) {
        return static_cast<char>(std::tolower(character));
    });
    return out;
}

bool IEquals(std::string_view a, std::string_view b) noexcept {
    if (a.size() != b.size()) {
        return false;
    }
    for (std::size_t index = 0; index < a.size(); ++index) {
        const auto left = static_cast<unsigned char>(a[index]);
        const auto right = static_cast<unsigned char>(b[index]);
        if (std::tolower(left) != std::tolower(right)) {
            return false;
        }
    }
    return true;
}

bool ICaseContains(std::string_view haystack, std::string_view needle) noexcept {
    if (needle.empty()) {
        return true;
    }
    if (needle.size() > haystack.size()) {
        return false;
    }
    const std::string lowerHaystack = AsciiLower(haystack);
    const std::string lowerNeedle = AsciiLower(needle);
    return lowerHaystack.find(lowerNeedle) != std::string::npos;
}

std::string Trim(std::string_view text) {
    std::size_t begin = 0;
    std::size_t end = text.size();
    while (begin < end && std::isspace(static_cast<unsigned char>(text[begin])) != 0) {
        ++begin;
    }
    while (end > begin && std::isspace(static_cast<unsigned char>(text[end - 1])) != 0) {
        --end;
    }
    return std::string(text.substr(begin, end - begin));
}

std::string PrintableAscii(std::uint8_t value) {
    if (value >= 0x20 && value < 0x7F) {
        return std::string(1, static_cast<char>(value));
    }
    return ".";
}

} // namespace wefe
