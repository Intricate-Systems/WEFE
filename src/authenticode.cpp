#include "wefe/authenticode.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <cstring>
#include <ctime>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "wefe/hash.hpp"
#include "wefe/image.hpp"
#include "wefe/text.hpp"

namespace wefe {

namespace {

// ---- DER ------------------------------------------------------------------------------

struct DerNode {
    std::uint8_t Tag = 0;
    bool Constructed = false;
    Bytes Encoded;
    Bytes Content;
    std::vector<DerNode> Children;
};

bool ReadDerLength(ByteView data, std::size_t& cursor, std::size_t limit, std::size_t& length) {
    if (cursor >= limit) {
        return false;
    }
    const std::uint8_t first = data[cursor++];
    if ((first & 0x80) == 0) {
        length = first;
        return true;
    }
    const std::size_t count = first & 0x7F;
    if (count == 0 || count > 4 || cursor + count > limit) {
        return false;
    }
    length = 0;
    for (std::size_t index = 0; index < count; ++index) {
        length = (length << 8) | data[cursor++];
    }
    return true;
}

bool ParseDerNode(ByteView data, std::size_t& cursor, std::size_t limit, DerNode& node,
                  int depth) {
    // Authenticode blobs nest deeply: a signature can carry a timestamp token whose own signer
    // carries a countersignature, each level adding a SignedData/SignerInfo/attributes chain.
    if (depth > 64 || cursor >= limit) {
        return false;
    }
    const std::size_t begin = cursor;
    node.Tag = data[cursor++];
    node.Constructed = (node.Tag & 0x20) != 0;
    std::size_t length = 0;
    if (!ReadDerLength(data, cursor, limit, length)) {
        return false;
    }
    if (length > limit - cursor) {
        return false;
    }
    const std::size_t contentBegin = cursor;
    const std::size_t contentEnd = cursor + length;
    node.Encoded.assign(data.begin() + static_cast<std::ptrdiff_t>(begin),
                         data.begin() + static_cast<std::ptrdiff_t>(contentEnd));
    node.Content.assign(data.begin() + static_cast<std::ptrdiff_t>(contentBegin),
                        data.begin() + static_cast<std::ptrdiff_t>(contentEnd));
    cursor = contentEnd;

    if (node.Constructed) {
        std::size_t childCursor = contentBegin;
        while (childCursor < contentEnd) {
            DerNode child;
            if (!ParseDerNode(data, childCursor, contentEnd, child, depth + 1)) {
                return false;
            }
            node.Children.push_back(std::move(child));
            if (node.Children.size() > 8192) {
                return false;
            }
        }
    }
    return true;
}

std::optional<DerNode> ParseDer(ByteView data) {
    std::size_t cursor = 0;
    DerNode node;
    if (!ParseDerNode(data, cursor, data.size(), node, 0)) {
        return std::nullopt;
    }
    return node;
}

bool OidIs(const DerNode& node, ByteView oid) {
    return node.Tag == 0x06 && node.Content.size() == oid.size() &&
           std::equal(oid.begin(), oid.end(), node.Content.begin());
}

Bytes EncodeSetOf(ByteView content) {
    Bytes out;
    out.push_back(0x31);
    const std::size_t length = content.size();
    if (length < 0x80) {
        out.push_back(static_cast<std::uint8_t>(length));
    } else if (length < 0x100) {
        out.push_back(0x81);
        out.push_back(static_cast<std::uint8_t>(length));
    } else if (length < 0x10000) {
        out.push_back(0x82);
        out.push_back(static_cast<std::uint8_t>((length >> 8) & 0xFF));
        out.push_back(static_cast<std::uint8_t>(length & 0xFF));
    } else {
        out.push_back(0x83);
        out.push_back(static_cast<std::uint8_t>((length >> 16) & 0xFF));
        out.push_back(static_cast<std::uint8_t>((length >> 8) & 0xFF));
        out.push_back(static_cast<std::uint8_t>(length & 0xFF));
    }
    out.insert(out.end(), content.begin(), content.end());
    return out;
}

// Object identifiers used by Authenticode, PKCS#7 and X.509.
constexpr std::uint8_t OidSignedData[] = {0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02};
constexpr std::uint8_t OidSpcIndirectData[] = {0x2B, 0x06, 0x01, 0x04, 0x01, 0x82,
                                               0x37, 0x02, 0x01, 0x04};
constexpr std::uint8_t OidContentType[] = {0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x03};
constexpr std::uint8_t OidMessageDigest[] = {0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x04};
constexpr std::uint8_t OidCounterSignature[] = {0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x06};
constexpr std::uint8_t OidTimestampToken[] = {0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x03, 0x03, 0x01};
constexpr std::uint8_t OidSha1[] = {0x2B, 0x0E, 0x03, 0x02, 0x1A};
constexpr std::uint8_t OidSha256[] = {0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01};
constexpr std::uint8_t OidRsaEncryption[] = {0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01};
constexpr std::uint8_t OidSha1WithRsa[] = {0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x05};
constexpr std::uint8_t OidSha256WithRsa[] = {0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B};
constexpr std::uint8_t OidSha384WithRsa[] = {0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0C};
constexpr std::uint8_t OidSha512WithRsa[] = {0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0D};
constexpr std::uint8_t OidBasicConstraints[] = {0x55, 0x1D, 0x13};
constexpr std::uint8_t OidKeyUsage[] = {0x55, 0x1D, 0x0F};
constexpr std::uint8_t OidSubjectKeyId[] = {0x55, 0x1D, 0x0E};
constexpr std::uint8_t OidAuthorityKeyId[] = {0x55, 0x1D, 0x23};

// ---- big integers and RSA --------------------------------------------------------------

class BigUint {
public:
    BigUint() = default;

    static BigUint FromBigEndian(ByteView bytes) {
        BigUint value;
        value.m_Limbs.assign((bytes.size() + 3) / 4, 0);
        for (std::size_t index = 0; index < bytes.size(); ++index) {
            const std::size_t position = bytes.size() - 1 - index;
            value.m_Limbs[position / 4] |=
                static_cast<std::uint32_t>(bytes[index]) << ((position % 4) * 8);
        }
        value.Trim();
        return value;
    }

    [[nodiscard]] bool IsZero() const { return m_Limbs.empty(); }

    [[nodiscard]] std::size_t BitCount() const {
        if (m_Limbs.empty()) {
            return 0;
        }
        std::size_t bits = (m_Limbs.size() - 1) * 32;
        std::uint32_t top = m_Limbs.back();
        while (top != 0) {
            ++bits;
            top >>= 1;
        }
        return bits;
    }

    [[nodiscard]] bool Bit(std::size_t index) const {
        const std::size_t limb = index / 32;
        if (limb >= m_Limbs.size()) {
            return false;
        }
        return ((m_Limbs[limb] >> (index % 32)) & 1u) != 0;
    }

    [[nodiscard]] int Compare(const BigUint& other) const {
        if (m_Limbs.size() != other.m_Limbs.size()) {
            return m_Limbs.size() < other.m_Limbs.size() ? -1 : 1;
        }
        for (std::size_t index = m_Limbs.size(); index-- > 0;) {
            if (m_Limbs[index] != other.m_Limbs[index]) {
                return m_Limbs[index] < other.m_Limbs[index] ? -1 : 1;
            }
        }
        return 0;
    }

    static BigUint Multiply(const BigUint& left, const BigUint& right) {
        BigUint out;
        if (left.IsZero() || right.IsZero()) {
            return out;
        }
        out.m_Limbs.assign(left.m_Limbs.size() + right.m_Limbs.size(), 0);
        for (std::size_t i = 0; i < left.m_Limbs.size(); ++i) {
            std::uint64_t carry = 0;
            for (std::size_t j = 0; j < right.m_Limbs.size(); ++j) {
                const std::uint64_t product =
                    static_cast<std::uint64_t>(left.m_Limbs[i]) * right.m_Limbs[j] +
                    out.m_Limbs[i + j] + carry;
                out.m_Limbs[i + j] = static_cast<std::uint32_t>(product & 0xFFFFFFFFu);
                carry = product >> 32;
            }
            std::size_t index = i + right.m_Limbs.size();
            while (carry != 0 && index < out.m_Limbs.size()) {
                const std::uint64_t sum = out.m_Limbs[index] + carry;
                out.m_Limbs[index] = static_cast<std::uint32_t>(sum & 0xFFFFFFFFu);
                carry = sum >> 32;
                ++index;
            }
        }
        out.Trim();
        return out;
    }

    [[nodiscard]] BigUint ShiftLeftOne() const {
        BigUint out;
        if (m_Limbs.empty()) {
            return out;
        }
        out.m_Limbs.assign(m_Limbs.size() + 1, 0);
        std::uint32_t carry = 0;
        for (std::size_t index = 0; index < m_Limbs.size(); ++index) {
            out.m_Limbs[index] = (m_Limbs[index] << 1) | carry;
            carry = m_Limbs[index] >> 31;
        }
        out.m_Limbs.back() = carry;
        out.Trim();
        return out;
    }

    void AddBit() {
        std::size_t index = 0;
        std::uint64_t carry = 1;
        while (carry != 0) {
            if (index >= m_Limbs.size()) {
                m_Limbs.push_back(0);
            }
            const std::uint64_t sum = m_Limbs[index] + carry;
            m_Limbs[index] = static_cast<std::uint32_t>(sum & 0xFFFFFFFFu);
            carry = sum >> 32;
            ++index;
        }
    }

    static BigUint Subtract(const BigUint& left, const BigUint& right) {
        BigUint out;
        out.m_Limbs.assign(left.m_Limbs.size(), 0);
        std::int64_t borrow = 0;
        for (std::size_t index = 0; index < left.m_Limbs.size(); ++index) {
            const std::int64_t value =
                static_cast<std::int64_t>(left.m_Limbs[index]) -
                (index < right.m_Limbs.size() ? static_cast<std::int64_t>(right.m_Limbs[index]) : 0) -
                borrow;
            borrow = value < 0 ? 1 : 0;
            out.m_Limbs[index] = static_cast<std::uint32_t>(value + (borrow != 0 ? 0x100000000ll : 0));
        }
        out.Trim();
        return out;
    }

    static BigUint Mod(const BigUint& value, const BigUint& modulus) {
        if (modulus.IsZero()) {
            return BigUint();
        }
        BigUint remainder;
        const std::size_t bits = value.BitCount();
        for (std::size_t index = bits; index-- > 0;) {
            remainder = remainder.ShiftLeftOne();
            if (value.Bit(index)) {
                remainder.AddBit();
            }
            if (remainder.Compare(modulus) >= 0) {
                remainder = Subtract(remainder, modulus);
            }
        }
        return remainder;
    }

    static BigUint ModMultiply(const BigUint& left, const BigUint& right, const BigUint& modulus) {
        return Mod(Multiply(left, right), modulus);
    }

    static BigUint ModPow(const BigUint& base, const BigUint& exponent, const BigUint& modulus) {
        BigUint result;
        result.m_Limbs.assign(1, 1);
        BigUint value = Mod(base, modulus);
        const std::size_t bits = exponent.BitCount();
        for (std::size_t index = bits; index-- > 0;) {
            result = ModMultiply(result, result, modulus);
            if (exponent.Bit(index)) {
                result = ModMultiply(result, value, modulus);
            }
        }
        return result;
    }

    [[nodiscard]] Bytes ToBigEndian(std::size_t width) const {
        Bytes out(width, 0);
        for (std::size_t index = 0; index < m_Limbs.size(); ++index) {
            for (std::size_t byte = 0; byte < 4; ++byte) {
                const std::size_t position = index * 4 + byte;
                if (position >= width) {
                    break;
                }
                out[width - 1 - position] =
                    static_cast<std::uint8_t>((m_Limbs[index] >> (byte * 8)) & 0xFF);
            }
        }
        return out;
    }

private:
    void Trim() {
        while (!m_Limbs.empty() && m_Limbs.back() == 0) {
            m_Limbs.pop_back();
        }
    }

    std::vector<std::uint32_t> m_Limbs;
};

Bytes DigestInfoPrefix(DigestAlgorithm algorithm) {
    static constexpr std::uint8_t Sha256Prefix[] = {0x30, 0x31, 0x30, 0x0D, 0x06, 0x09, 0x60,
                                                    0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
                                                    0x01, 0x05, 0x00, 0x04, 0x20};
    static constexpr std::uint8_t Sha1Prefix[] = {0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2B, 0x0E,
                                                  0x03, 0x02, 0x1A, 0x05, 0x00, 0x04, 0x14};
    if (algorithm == DigestAlgorithm::Sha256) {
        return Bytes(std::begin(Sha256Prefix), std::end(Sha256Prefix));
    }
    return Bytes(std::begin(Sha1Prefix), std::end(Sha1Prefix));
}

// Recovers the PKCS#1 v1.5 encoded message and compares it with the expected DigestInfo.
bool VerifyRsaSignature(ByteView modulus, ByteView exponent, DigestAlgorithm algorithm,
                        ByteView hash, ByteView signature) {
    // DER INTEGERs may carry a leading zero so the value stays positive; the modulus width used
    // by PKCS#1 is the value width without it.
    while (!modulus.empty() && modulus.front() == 0) {
        modulus = modulus.subspan(1);
    }
    while (!exponent.empty() && exponent.front() == 0) {
        exponent = exponent.subspan(1);
    }
    const BigUint n = BigUint::FromBigEndian(modulus);
    const BigUint e = BigUint::FromBigEndian(exponent);
    const BigUint s = BigUint::FromBigEndian(signature);
    if (n.IsZero() || e.IsZero() || s.Compare(n) >= 0) {
        return false;
    }
    const BigUint message = BigUint::ModPow(s, e, n);
    const Bytes encoded = message.ToBigEndian(modulus.size());
    if (encoded.size() < 11 || encoded[0] != 0x00 || encoded[1] != 0x01) {
        return false;
    }
    std::size_t cursor = 2;
    while (cursor < encoded.size() && encoded[cursor] == 0xFF) {
        ++cursor;
    }
    if (cursor < 10 || cursor >= encoded.size() || encoded[cursor] != 0x00) {
        return false;
    }
    ++cursor;
    const Bytes prefix = DigestInfoPrefix(algorithm);
    if (encoded.size() - cursor != prefix.size() + hash.size()) {
        return false;
    }
    if (!std::equal(prefix.begin(), prefix.end(),
                    encoded.begin() + static_cast<std::ptrdiff_t>(cursor))) {
        return false;
    }
    return std::equal(hash.begin(), hash.end(),
                      encoded.begin() + static_cast<std::ptrdiff_t>(cursor + prefix.size()));
}

// ---- X.509 ---------------------------------------------------------------------------

std::uint64_t DaysFromCivil(std::int64_t year, unsigned month, unsigned day) {
    year -= month <= 2 ? 1 : 0;
    const std::int64_t era = (year >= 0 ? year : year - 399) / 400;
    const unsigned yearOfEra = static_cast<unsigned>(year - era * 400);
    const unsigned dayOfYear =
        (153u * (month + (month > 2 ? static_cast<unsigned>(-3) : 9u)) + 2u) / 5u + day - 1u;
    const unsigned dayOfEra =
        yearOfEra * 365u + yearOfEra / 4u - yearOfEra / 100u + dayOfYear;
    return static_cast<std::uint64_t>((era * 146097 + static_cast<std::int64_t>(dayOfEra) - 719468) *
                                      86400);
}

std::optional<std::uint64_t> ParseCertificateTime(const DerNode& node) {
    if (node.Tag != 0x17 && node.Tag != 0x18) {
        return std::nullopt;
    }
    const std::string text(reinterpret_cast<const char*>(node.Content.data()), node.Content.size());
    auto digits = [&text](std::size_t offset, std::size_t count) -> std::optional<int> {
        if (offset + count > text.size()) {
            return std::nullopt;
        }
        int value = 0;
        for (std::size_t index = 0; index < count; ++index) {
            const char character = text[offset + index];
            if (character < '0' || character > '9') {
                return std::nullopt;
            }
            value = value * 10 + (character - '0');
        }
        return value;
    };
    int year = 0;
    std::size_t cursor = 0;
    if (node.Tag == 0x17) {
        const std::optional<int> shortYear = digits(0, 2);
        if (!shortYear.has_value()) {
            return std::nullopt;
        }
        year = *shortYear >= 50 ? 1900 + *shortYear : 2000 + *shortYear;
        cursor = 2;
    } else {
        const std::optional<int> longYear = digits(0, 4);
        if (!longYear.has_value()) {
            return std::nullopt;
        }
        year = *longYear;
        cursor = 4;
    }
    const std::optional<int> month = digits(cursor, 2);
    const std::optional<int> day = digits(cursor + 2, 2);
    const std::optional<int> hour = digits(cursor + 4, 2);
    const std::optional<int> minute = digits(cursor + 6, 2);
    const std::optional<int> second = digits(cursor + 8, 2);
    if (!month.has_value() || !day.has_value() || !hour.has_value() || !minute.has_value()) {
        return std::nullopt;
    }
    std::uint64_t seconds = DaysFromCivil(year, static_cast<unsigned>(*month),
                                         static_cast<unsigned>(*day));
    seconds += static_cast<std::uint64_t>(*hour) * 3600 + static_cast<std::uint64_t>(*minute) * 60 +
               static_cast<std::uint64_t>(second.value_or(0));
    return seconds;
}

std::string NameString(const DerNode& name) {
    std::string text;
    for (const DerNode& rdn : name.Children) {
        for (const DerNode& attribute : rdn.Children) {
            if (attribute.Children.size() < 2 || attribute.Children[0].Tag != 0x06) {
                continue;
            }
            const Bytes& oid = attribute.Children[0].Content;
            std::string label;
            if (oid.size() == 3 && oid[0] == 0x55 && oid[1] == 0x04) {
                switch (oid[2]) {
                case 0x03: label = "CN"; break;
                case 0x06: label = "C"; break;
                case 0x07: label = "L"; break;
                case 0x08: label = "ST"; break;
                case 0x0A: label = "O"; break;
                case 0x0B: label = "OU"; break;
                default: break;
                }
            }
            if (label.empty()) {
                continue;
            }
            if (!text.empty()) {
                text += ", ";
            }
            text += label;
            text += "=";
            const DerNode& value = attribute.Children[1];
            if (value.Tag == 0x1E) {
                // BMPString is UTF-16 big endian.
                for (std::size_t index = 0; index + 1 < value.Content.size(); index += 2) {
                    const std::uint32_t code = (static_cast<std::uint32_t>(value.Content[index]) << 8) |
                                               value.Content[index + 1];
                    text.push_back(code < 0x80 ? static_cast<char>(code) : '?');
                }
            } else {
                text.append(reinterpret_cast<const char*>(value.Content.data()), value.Content.size());
            }
        }
    }
    return text;
}

std::string CanonicalName(std::string_view name) {
    std::string text(name);
    std::transform(text.begin(), text.end(), text.begin(),
                   [](unsigned char character) { return static_cast<char>(std::tolower(character)); });
    return text;
}

std::string HexUpper(ByteView data) {
    static constexpr char digits[] = "0123456789ABCDEF";
    std::string text;
    text.reserve(data.size() * 2);
    for (const std::uint8_t byte : data) {
        text.push_back(digits[byte >> 4]);
        text.push_back(digits[byte & 0xF]);
    }
    return text;
}

struct ParsedCertificate {
    Bytes Encoded;
    Bytes Tbs;
    Bytes Serial;
    Bytes IssuerEncoded;
    std::string Subject;
    std::string Issuer;
    std::string CanonicalSubject;
    std::string CanonicalIssuer;
    Bytes SignatureAlgorithm;
    Bytes Signature;
    Bytes Modulus;
    Bytes Exponent;
    Bytes SubjectKeyId;
    Bytes AuthorityKeyId;
    std::uint64_t NotBefore = 0;
    std::uint64_t NotAfter = 0;
    bool IsCa = false;
    bool HasKeyUsage = false;
    bool KeyCertSign = false;
    bool SelfSigned = false;
    std::uint32_t KeyBits = 0;
};

std::optional<std::uint32_t> DigestFromSignatureOid(ByteView oid) {
    if (oid.size() == sizeof(OidSha256WithRsa) &&
        std::equal(oid.begin(), oid.end(), OidSha256WithRsa)) {
        return 1; // SHA-256
    }
    if (oid.size() == sizeof(OidSha1WithRsa) && std::equal(oid.begin(), oid.end(), OidSha1WithRsa)) {
        return 0; // SHA-1
    }
    if (oid.size() == sizeof(OidSha384WithRsa) &&
        std::equal(oid.begin(), oid.end(), OidSha384WithRsa)) {
        return 2; // SHA-384, unsupported by the digest module
    }
    if (oid.size() == sizeof(OidSha512WithRsa) &&
        std::equal(oid.begin(), oid.end(), OidSha512WithRsa)) {
        return 3;
    }
    return std::nullopt;
}

bool ParseCertificate(const DerNode& certificate, ParsedCertificate& out) {
    if (certificate.Tag != 0x30 || certificate.Children.size() < 3) {
        return false;
    }
    const DerNode& tbs = certificate.Children[0];
    if (tbs.Tag != 0x30) {
        return false;
    }
    out.Encoded = certificate.Encoded;
    out.Tbs = tbs.Encoded;
    out.SignatureAlgorithm = certificate.Children[1].Children.empty()
                                 ? Bytes{}
                                 : certificate.Children[1].Children[0].Content;
    const DerNode& signatureValue = certificate.Children[2];
    if (signatureValue.Tag == 0x03 && !signatureValue.Content.empty()) {
        out.Signature.assign(signatureValue.Content.begin() + 1, signatureValue.Content.end());
    }

    std::size_t index = 0;
    if (index < tbs.Children.size() && tbs.Children[index].Tag == 0xA0) {
        ++index;
    }
    if (index >= tbs.Children.size() || tbs.Children[index].Tag != 0x02) {
        return false;
    }
    out.Serial = tbs.Children[index].Content;
    ++index;
    // signature algorithm
    if (index >= tbs.Children.size()) {
        return false;
    }
    ++index;
    if (index >= tbs.Children.size()) {
        return false;
    }
    out.IssuerEncoded = tbs.Children[index].Encoded;
    out.Issuer = NameString(tbs.Children[index]);
    out.CanonicalIssuer = CanonicalName(out.Issuer);
    ++index;
    if (index >= tbs.Children.size() || tbs.Children[index].Tag != 0x30) {
        return false;
    }
    const DerNode& validity = tbs.Children[index];
    if (validity.Children.size() >= 2) {
        out.NotBefore = ParseCertificateTime(validity.Children[0]).value_or(0);
        out.NotAfter = ParseCertificateTime(validity.Children[1]).value_or(0);
    }
    ++index;
    if (index >= tbs.Children.size()) {
        return false;
    }
    out.Subject = NameString(tbs.Children[index]);
    out.CanonicalSubject = CanonicalName(out.Subject);
    ++index;
    if (index >= tbs.Children.size() || tbs.Children[index].Tag != 0x30) {
        return false;
    }
    const DerNode& spki = tbs.Children[index];
    if (spki.Children.size() >= 2 && spki.Children[1].Tag == 0x03 &&
        spki.Children[1].Content.size() > 1) {
        const Bytes key(spki.Children[1].Content.begin() + 1, spki.Children[1].Content.end());
        const std::optional<DerNode> keyNode = ParseDer(AsBytes(key));
        if (keyNode.has_value() && keyNode->Tag == 0x30 && keyNode->Children.size() >= 2) {
            out.Modulus = keyNode->Children[0].Content;
            out.Exponent = keyNode->Children[1].Content;
            const std::size_t bytes = out.Modulus.size() > 0 && out.Modulus[0] == 0
                                          ? out.Modulus.size() - 1
                                          : out.Modulus.size();
            out.KeyBits = static_cast<std::uint32_t>(bytes * 8);
        }
    }
    ++index;
    while (index < tbs.Children.size()) {
        const DerNode& extra = tbs.Children[index];
        if (extra.Tag != 0xA3 || extra.Children.empty()) {
            ++index;
            continue;
        }
        for (const DerNode& extension : extra.Children[0].Children) {
            if (extension.Children.size() < 2 || extension.Children[0].Tag != 0x06) {
                continue;
            }
            std::size_t valueIndex = 1;
            if (extension.Children[valueIndex].Tag == 0x01) {
                ++valueIndex;
            }
            if (valueIndex >= extension.Children.size() ||
                extension.Children[valueIndex].Tag != 0x04) {
                continue;
            }
            const Bytes& oid = extension.Children[0].Content;
            const Bytes& value = extension.Children[valueIndex].Content;
            const std::optional<DerNode> decoded = ParseDer(AsBytes(value));
            if (oid.size() == sizeof(OidBasicConstraints) &&
                std::equal(oid.begin(), oid.end(), OidBasicConstraints)) {
                if (decoded.has_value()) {
                    for (const DerNode& field : decoded->Children) {
                        if (field.Tag == 0x01) {
                            out.IsCa = !field.Content.empty() && field.Content[0] != 0;
                        }
                    }
                }
            } else if (oid.size() == sizeof(OidKeyUsage) &&
                       std::equal(oid.begin(), oid.end(), OidKeyUsage)) {
                out.HasKeyUsage = true;
                if (decoded.has_value() && decoded->Tag == 0x03 && decoded->Content.size() >= 2) {
                    // Bits 0-7 of the first content byte after the unused-bit count.
                    out.KeyCertSign = (decoded->Content[1] & 0x04) != 0;
                }
            } else if (oid.size() == sizeof(OidSubjectKeyId) &&
                       std::equal(oid.begin(), oid.end(), OidSubjectKeyId)) {
                if (decoded.has_value() && decoded->Tag == 0x04) {
                    out.SubjectKeyId = decoded->Content;
                }
            } else if (oid.size() == sizeof(OidAuthorityKeyId) &&
                       std::equal(oid.begin(), oid.end(), OidAuthorityKeyId)) {
                if (decoded.has_value()) {
                    for (const DerNode& field : decoded->Children) {
                        if (field.Tag == 0x80) {
                            out.AuthorityKeyId = field.Content;
                        }
                    }
                }
            }
        }
        ++index;
    }
    return true;
}

bool VerifyCertificateSignature(const ParsedCertificate& child, const ParsedCertificate& issuer,
                                std::string& reason) {
    const std::optional<std::uint32_t> digest = DigestFromSignatureOid(child.SignatureAlgorithm);
    if (!digest.has_value()) {
        reason = "certificate uses an unsupported signature algorithm";
        return false;
    }
    DigestAlgorithm algorithm = DigestAlgorithm::Sha256;
    if (*digest == 0) {
        algorithm = DigestAlgorithm::Sha1;
    } else if (*digest != 1) {
        reason = "certificate uses SHA-384 or SHA-512, which WEFE does not implement";
        return false;
    }
    Sha256 sha256;
    Sha1 sha1;
    if (algorithm == DigestAlgorithm::Sha256) {
        sha256.Update(AsBytes(child.Tbs));
    } else {
        sha1.Update(AsBytes(child.Tbs));
    }
    const Bytes hash = algorithm == DigestAlgorithm::Sha256 ? sha256.Final() : sha1.Final();
    if (!VerifyRsaSignature(AsBytes(issuer.Modulus), AsBytes(issuer.Exponent), algorithm,
                            AsBytes(hash), AsBytes(child.Signature))) {
        reason = "certificate signature does not verify with its issuer key";
        return false;
    }
    return true;
}

AuthenticodeCertificateInfo DescribeCertificate(const ParsedCertificate& certificate) {
    AuthenticodeCertificateInfo info;
    info.Subject = certificate.Subject;
    info.Issuer = certificate.Issuer;
    info.SerialNumber = HexUpper(AsBytes(certificate.Serial));
    info.NotBefore = certificate.NotBefore;
    info.NotAfter = certificate.NotAfter;
    info.IsCertificateAuthority = certificate.IsCa;
    info.SelfSigned = certificate.SelfSigned;
    info.PublicKeyBits = certificate.KeyBits;
    Sha256 sha256;
    sha256.Update(AsBytes(certificate.Encoded));
    info.Sha256Thumbprint = sha256.Final();
    return info;
}

// ---- PKCS#7 --------------------------------------------------------------------------

struct ParsedSigner {
    Bytes DigestOid;
    bool HasSignedAttributes = false;
    Bytes SignedAttributes;      // DER of the SET OF, as used for the signature
    Bytes Signature;
    Bytes IssuerName;
    Bytes Serial;
    Bytes SubjectKeyId;
    bool HasSubjectKeyId = false;
    bool TimestampPresent = false;
    bool CounterSignaturePresent = false;
};

const DerNode* FindAttribute(const DerNode& set, ByteView oid) {
    for (const DerNode& attribute : set.Children) {
        if (attribute.Children.size() >= 2 && OidIs(attribute.Children[0], oid)) {
            return &attribute.Children[1];
        }
    }
    return nullptr;
}

bool ParseSignerInfo(const DerNode& signer, ParsedSigner& out) {
    if (signer.Tag != 0x30 || signer.Children.size() < 5) {
        return false;
    }
    std::size_t index = 0;
    // version
    if (signer.Children[index].Tag != 0x02) {
        return false;
    }
    ++index;
    const DerNode& sid = signer.Children[index];
    if (sid.Tag == 0x30 && sid.Children.size() >= 2) {
        out.IssuerName = sid.Children[0].Encoded;
        out.Serial = sid.Children[1].Content;
    } else if (sid.Tag == 0x80) {
        out.HasSubjectKeyId = true;
        out.SubjectKeyId = sid.Content;
    }
    ++index;
    if (index >= signer.Children.size() || signer.Children[index].Tag != 0x30 ||
        signer.Children[index].Children.empty()) {
        return false;
    }
    out.DigestOid = signer.Children[index].Children[0].Content;
    ++index;
    if (index < signer.Children.size() && signer.Children[index].Tag == 0xA0) {
        out.HasSignedAttributes = true;
        out.SignedAttributes = EncodeSetOf(AsBytes(signer.Children[index].Content));
        ++index;
    }
    // signature algorithm
    if (index >= signer.Children.size()) {
        return false;
    }
    ++index;
    if (index >= signer.Children.size() || signer.Children[index].Tag != 0x04) {
        return false;
    }
    out.Signature = signer.Children[index].Content;
    ++index;
    if (index < signer.Children.size() && signer.Children[index].Tag == 0xA1) {
        const DerNode& unsignedAttributes = signer.Children[index];
        if (FindAttribute(unsignedAttributes, OidCounterSignature) != nullptr) {
            out.CounterSignaturePresent = true;
            out.TimestampPresent = true;
        }
        if (FindAttribute(unsignedAttributes, OidTimestampToken) != nullptr) {
            out.TimestampPresent = true;
        }
    }
    return true;
}

struct SignedDataSet {
    DerNode content;             // SpcIndirectDataContent SEQUENCE
    std::vector<DerNode> certificates;
    std::vector<DerNode> signers;
};

std::optional<SignedDataSet> ParseSignedData(const DerNode& root) {
    if (root.Tag != 0x30 || root.Children.size() < 2) {
        return std::nullopt;
    }
    if (!OidIs(root.Children[0], ByteView(OidSignedData, sizeof(OidSignedData)))) {
        return std::nullopt;
    }
    const DerNode& wrapper = root.Children[1];
    if (wrapper.Tag != 0xA0 || wrapper.Children.empty() || wrapper.Children[0].Tag != 0x30) {
        return std::nullopt;
    }
    const DerNode& signedData = wrapper.Children[0];

    SignedDataSet set;
    const DerNode* encap = nullptr;
    for (const DerNode& child : signedData.Children) {
        if (child.Tag == 0x30 && child.Children.size() >= 2 &&
            OidIs(child.Children[0], ByteView(OidSpcIndirectData, sizeof(OidSpcIndirectData)))) {
            encap = &child;
        } else if (child.Tag == 0xA0) {
            for (const DerNode& certificate : child.Children) {
                set.certificates.push_back(certificate);
            }
        }
    }
    if (encap == nullptr) {
        return std::nullopt;
    }
    const DerNode& contentWrapper = encap->Children[1];
    if (contentWrapper.Tag != 0xA0 || contentWrapper.Children.empty()) {
        return std::nullopt;
    }
    set.content = contentWrapper.Children[0];
    if (set.content.Tag != 0x30) {
        return std::nullopt;
    }
    // The signerInfos SET is the last child with tag 0x31.
    const DerNode* signerInfos = nullptr;
    for (const DerNode& child : signedData.Children) {
        if (child.Tag == 0x31) {
            signerInfos = &child;
        }
    }
    if (signerInfos == nullptr) {
        return std::nullopt;
    }
    for (const DerNode& signer : signerInfos->Children) {
        set.signers.push_back(signer);
    }
    return set;
}

} // namespace

AuthenticodeVerification VerifyAuthenticode(const PeImage& image,
                                            const AuthenticodeVerifyOptions& options) {
    AuthenticodeVerification result;
    const Certificates& table = image.CertificatesTable();
    if (!table.Signed()) {
        result.Reason = "image has no signature";
        return result;
    }
    result.Signed = true;

    const std::uint64_t now =
        options.VerificationTime != 0 ? options.VerificationTime
                                      : static_cast<std::uint64_t>(std::time(nullptr));

    std::optional<DerNode> tree;
    for (const CertificateEntry& candidate : table.Entries()) {
        if (candidate.Type != static_cast<std::uint16_t>(CertificateType::PkcsSignedData)) {
            continue;
        }
        std::optional<DerNode> parsed = ParseDer(AsBytes(candidate.Data));
        if (parsed.has_value()) {
            tree = std::move(parsed);
            break;
        }
    }
    if (!tree.has_value()) {
        result.Reason = "certificate table does not contain a readable PKCS#7 signature";
        return result;
    }
    const std::optional<SignedDataSet> signedData = ParseSignedData(*tree);
    if (!signedData.has_value() || signedData->signers.empty()) {
        result.Reason = "PKCS#7 signed data could not be decoded";
        return result;
    }

    // SpcIndirectDataContent: [0] the signed attributes, [1] the DigestInfo.
    if (signedData->content.Children.size() < 2 ||
        signedData->content.Children[1].Children.size() < 2) {
        result.Reason = "SpcIndirectDataContent is malformed";
        return result;
    }
    const DerNode& digestInfo = signedData->content.Children[1];
    const DerNode& algorithmId = digestInfo.Children[0];
    if (algorithmId.Children.empty() || !OidIs(algorithmId.Children[0], ByteView(OidSha256, sizeof(OidSha256))) ) {
        if (algorithmId.Children.empty() ||
            !OidIs(algorithmId.Children[0], ByteView(OidSha1, sizeof(OidSha1)))) {
            result.Reason = "signature uses an unsupported digest algorithm";
            return result;
        }
        result.Algorithm = DigestAlgorithm::Sha1;
    }
    const Bytes& storedDigest = digestInfo.Children[1].Content;

    const Bytes actualDigest = ComputeAuthenticodeDigest(image, result.Algorithm);
    result.DigestMatches = actualDigest == storedDigest;
    if (!result.DigestMatches) {
        result.Reason = "signature digest does not match the image contents";
    }

    const ParsedSigner* signer = nullptr;
    ParsedSigner parsedSigner;
    for (const DerNode& candidate : signedData->signers) {
        if (ParseSignerInfo(candidate, parsedSigner)) {
            signer = &parsedSigner;
            break;
        }
    }
    if (signer == nullptr) {
        result.Reason = result.DigestMatches ? "signer information could not be decoded"
                                            : result.Reason;
        return result;
    }
    result.TimestampPresent = signer->TimestampPresent;

    // Locate the signer certificate.
    std::vector<ParsedCertificate> certificates;
    certificates.reserve(signedData->certificates.size());
    for (const DerNode& node : signedData->certificates) {
        ParsedCertificate certificate;
        if (ParseCertificate(node, certificate)) {
            certificates.push_back(std::move(certificate));
        }
    }
    int signerIndex = -1;
    for (std::size_t index = 0; index < certificates.size(); ++index) {
        const ParsedCertificate& certificate = certificates[index];
        if (signer->HasSubjectKeyId) {
            if (certificate.SubjectKeyId == signer->SubjectKeyId) {
                signerIndex = static_cast<int>(index);
                break;
            }
        } else if (certificate.Serial == signer->Serial &&
                   certificate.IssuerEncoded == signer->IssuerName) {
            signerIndex = static_cast<int>(index);
            break;
        }
    }
    if (signerIndex < 0 && !signer->HasSubjectKeyId) {
        for (std::size_t index = 0; index < certificates.size(); ++index) {
            if (certificates[index].Serial == signer->Serial) {
                signerIndex = static_cast<int>(index);
                break;
            }
        }
    }
    if (signerIndex < 0 || certificates.empty()) {
        result.Reason = "signer certificate is not present in the signature";
        return result;
    }
    const ParsedCertificate& signerCertificate = certificates[static_cast<std::size_t>(signerIndex)];
    result.SignerSubject = signerCertificate.Subject;
    result.IssuerSubject = signerCertificate.Issuer;

    // RSA signature over the signed attributes (or over the content when there are none).
    Bytes signedBytes;
    if (signer->HasSignedAttributes) {
        signedBytes = signer->SignedAttributes;
        const std::optional<DerNode> attributes = ParseDer(AsBytes(signedBytes));
        if (!attributes.has_value()) {
            result.Reason = "signed attributes could not be decoded";
            return result;
        }
        const DerNode* contentType = FindAttribute(*attributes, ByteView(OidContentType, sizeof(OidContentType)));
        if (contentType == nullptr || contentType->Children.empty() ||
            !OidIs(contentType->Children[0], ByteView(OidSpcIndirectData, sizeof(OidSpcIndirectData)))) {
            result.Reason = "signed attributes do not declare SpcIndirectDataContent";
            return result;
        }
        const DerNode* messageDigest =
            FindAttribute(*attributes, ByteView(OidMessageDigest, sizeof(OidMessageDigest)));
        if (messageDigest == nullptr || messageDigest->Children.empty()) {
            result.Reason = "signed attributes have no message digest";
            return result;
        }
        Sha256 sha256;
        Sha1 sha1;
        if (signer->DigestOid == Bytes(OidSha256, OidSha256 + sizeof(OidSha256))) {
            sha256.Update(AsBytes(signedData->content.Content));
        } else if (signer->DigestOid == Bytes(OidSha1, OidSha1 + sizeof(OidSha1))) {
            sha1.Update(AsBytes(signedData->content.Content));
        } else {
            result.Reason = "signer uses an unsupported digest algorithm";
            return result;
        }
        const Bytes contentHash = signer->DigestOid == Bytes(OidSha256, OidSha256 + sizeof(OidSha256))
                                      ? sha256.Final()
                                      : sha1.Final();
        if (messageDigest->Children[0].Content != contentHash) {
            result.Reason = "signed attribute message digest does not cover SpcIndirectDataContent";
            return result;
        }
    } else {
        signedBytes = signedData->content.Content;
    }

    DigestAlgorithm signatureDigest = DigestAlgorithm::Sha256;
    if (signer->DigestOid == Bytes(OidSha1, OidSha1 + sizeof(OidSha1))) {
        signatureDigest = DigestAlgorithm::Sha1;
    } else if (signer->DigestOid != Bytes(OidSha256, OidSha256 + sizeof(OidSha256))) {
        result.Reason = "signer uses an unsupported digest algorithm";
        return result;
    }
    Sha256 sha256;
    Sha1 sha1;
    if (signatureDigest == DigestAlgorithm::Sha256) {
        sha256.Update(AsBytes(signedBytes));
    } else {
        sha1.Update(AsBytes(signedBytes));
    }
    const Bytes signatureHash =
        signatureDigest == DigestAlgorithm::Sha256 ? sha256.Final() : sha1.Final();
    result.SignatureVerified =
        VerifyRsaSignature(AsBytes(signerCertificate.Modulus), AsBytes(signerCertificate.Exponent),
                           signatureDigest, AsBytes(signatureHash), AsBytes(signer->Signature));
    if (!result.SignatureVerified) {
        if (result.Reason.empty()) {
            result.Reason = "signer RSA signature does not verify";
        }
        return result;
    }

    // Caller supplied trust anchors, used when the signature does not embed the root.
    std::vector<ParsedCertificate> trustAnchors;
    for (const Bytes& encoded : options.TrustedRoots) {
        const std::optional<DerNode> node = ParseDer(AsBytes(encoded));
        ParsedCertificate anchor;
        if (node.has_value() && ParseCertificate(*node, anchor)) {
            trustAnchors.push_back(std::move(anchor));
        }
    }

    // Build and check the chain, leaf first.
    bool chainValid = true;
    int current = signerIndex;
    std::vector<int> visited;
    for (int depth = 0; depth < 32 && current >= 0; ++depth) {
        const ParsedCertificate& certificate = certificates[static_cast<std::size_t>(current)];
        result.Chain.push_back(DescribeCertificate(certificate));
        if (certificate.NotBefore != 0 && now < certificate.NotBefore) {
            chainValid = false;
            result.Reason = "a certificate in the chain is not yet valid";
            break;
        }
        if (certificate.NotAfter != 0 && now > certificate.NotAfter) {
            chainValid = false;
            result.Reason = "a certificate in the chain has expired";
            break;
        }
        const bool selfSigned = certificate.CanonicalSubject == certificate.CanonicalIssuer;
        if (depth == 0) {
            // The leaf is never a CA in a valid chain, but self-signed leaves do occur in tests.
        }
        if (selfSigned) {
            std::string reason;
            ParsedCertificate copy = certificate;
            copy.SelfSigned = true;
            if (!VerifyCertificateSignature(copy, copy, reason)) {
                chainValid = false;
                result.Reason = "self-signed root signature does not verify";
                break;
            }
            result.RootSelfSigned = true;
            Sha256 thumbprint;
            thumbprint.Update(AsBytes(certificate.Encoded));
            const Bytes digest = thumbprint.Final();
            for (const Bytes& trusted : options.TrustedRootThumbprints) {
                if (trusted == digest) {
                    result.RootTrusted = true;
                }
            }
            break;
        }
        int issuer = -1;
        for (std::size_t index = 0; index < certificates.size(); ++index) {
            if (index == static_cast<std::size_t>(current) ||
                std::find(visited.begin(), visited.end(), static_cast<int>(index)) != visited.end()) {
                continue;
            }
            if (certificates[index].CanonicalSubject != certificate.CanonicalIssuer) {
                continue;
            }
            if (!certificate.AuthorityKeyId.empty() &&
                !certificates[index].SubjectKeyId.empty() &&
                certificate.AuthorityKeyId != certificates[index].SubjectKeyId) {
                continue;
            }
            issuer = static_cast<int>(index);
            break;
        }
        if (issuer < 0) {
            int anchor = -1;
            for (std::size_t index = 0; index < trustAnchors.size(); ++index) {
                if (trustAnchors[index].CanonicalSubject == certificate.CanonicalIssuer) {
                    anchor = static_cast<int>(index);
                    break;
                }
            }
            if (anchor >= 0) {
                const ParsedCertificate& root = trustAnchors[static_cast<std::size_t>(anchor)];
                if ((root.NotBefore != 0 && now < root.NotBefore) ||
                    (root.NotAfter != 0 && now > root.NotAfter)) {
                    chainValid = false;
                    result.Reason = "the trusted root is outside its validity window";
                    break;
                }
                std::string reason;
                if (!root.IsCa || !VerifyCertificateSignature(certificate, root, reason)) {
                    chainValid = false;
                    result.Reason = reason.empty() ? "the trusted root cannot sign certificates"
                                                  : reason;
                    break;
                }
                result.Chain.push_back(DescribeCertificate(root));
                result.RootTrusted = true;
                result.RootSelfSigned = root.CanonicalSubject == root.CanonicalIssuer;
                current = -1;
                break;
            }
            chainValid = false;
            result.Reason = "certificate chain does not reach a self-signed root";
            break;
        }
        const ParsedCertificate& issuerCertificate = certificates[static_cast<std::size_t>(issuer)];
        if (!issuerCertificate.IsCa || (issuerCertificate.HasKeyUsage && !issuerCertificate.KeyCertSign)) {
            chainValid = false;
            result.Reason = "a certificate in the chain is not authorized to sign certificates";
            break;
        }
        std::string reason;
        if (!VerifyCertificateSignature(certificate, issuerCertificate, reason)) {
            chainValid = false;
            result.Reason = reason;
            break;
        }
        visited.push_back(current);
        current = issuer;
    }
    if (chainValid && !result.RootSelfSigned && !result.RootTrusted) {
        chainValid = false;
        if (result.Reason.empty()) {
            result.Reason = "certificate chain does not reach a self-signed root";
        }
    }
    result.ChainVerified = chainValid && (result.RootSelfSigned || result.RootTrusted);

    if (result.TimestampPresent) {
        result.Notes.push_back(
            "a timestamp countersignature is present; WEFE reports it but does not validate the "
            "timestamp authority signature");
    }
    if (result.ChainVerified && !result.RootTrusted) {
        result.Notes.push_back(
            "the chain ends in a self-signed root that is not in the caller supplied trust list");
    }
    if (!result.ChainVerified && result.RootSelfSigned && !result.RootTrusted) {
        result.Notes.push_back(
            "the embedded root verifies but is not trusted; pass it as a trust anchor to accept it");
    }
    if (result.Reason.empty()) {
        result.Reason = result.ChainVerified ? "signature is cryptographically valid"
                                             : "signature verification failed";
    }
    return result;
}

} // namespace wefe
