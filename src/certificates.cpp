#include "wefe/certificates.hpp"

#include <algorithm>
#include <array>
#include <cstring>

#include "wefe/byteio.hpp"
#include "wefe/headers.hpp"
#include "wefe/image.hpp"
#include "wefe/limits.hpp"
#include "wefe/text.hpp"

namespace wefe {

namespace {

inline constexpr std::size_t CertificateHeaderSize = 8;

class Sha256 {
public:
    Sha256() { Reset(); }

    void Reset() {
        m_State = {0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
                   0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u};
        m_Buffer.fill(0);
        m_BufferSize = 0;
        m_TotalSize = 0;
    }

    void Update(ByteView data) {
        std::size_t offset = 0;
        m_TotalSize += data.size();
        while (offset < data.size()) {
            const std::size_t space = 64 - m_BufferSize;
            const std::size_t take = std::min(space, data.size() - offset);
            std::memcpy(m_Buffer.data() + m_BufferSize, data.data() + offset, take);
            m_BufferSize += take;
            offset += take;
            if (m_BufferSize == 64) {
                Transform(m_Buffer.data());
                m_BufferSize = 0;
            }
        }
    }

    [[nodiscard]] Bytes Final() {
        const std::uint64_t bitLength = m_TotalSize * 8;
        const std::uint8_t pad = 0x80;
        Update(ByteView(&pad, 1));
        const std::uint8_t zero = 0;
        while (m_BufferSize != 56) {
            Update(ByteView(&zero, 1));
        }
        std::uint8_t lengthBytes[8];
        for (int index = 0; index < 8; ++index) {
            lengthBytes[index] = static_cast<std::uint8_t>((bitLength >> (56 - index * 8)) & 0xFF);
        }
        Update(ByteView(lengthBytes, 8));

        Bytes digest(32);
        for (std::size_t index = 0; index < m_State.size(); ++index) {
            digest[index * 4 + 0] = static_cast<std::uint8_t>((m_State[index] >> 24) & 0xFF);
            digest[index * 4 + 1] = static_cast<std::uint8_t>((m_State[index] >> 16) & 0xFF);
            digest[index * 4 + 2] = static_cast<std::uint8_t>((m_State[index] >> 8) & 0xFF);
            digest[index * 4 + 3] = static_cast<std::uint8_t>(m_State[index] & 0xFF);
        }
        return digest;
    }

private:
    static std::uint32_t RotateRight(std::uint32_t value, std::uint32_t count) {
        return (value >> count) | (value << (32 - count));
    }

    void Transform(const std::uint8_t* block) {
        static constexpr std::array<std::uint32_t, 64> k{
            0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u,
            0x923f82a4u, 0xab1c5ed5u, 0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
            0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u, 0xe49b69c1u, 0xefbe4786u,
            0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
            0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u,
            0x06ca6351u, 0x14292967u, 0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
            0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u, 0xa2bfe8a1u, 0xa81a664bu,
            0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
            0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au,
            0x5b9cca4fu, 0x682e6ff3u, 0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
            0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u};

        std::uint32_t words[64];
        for (int index = 0; index < 16; ++index) {
            words[index] = (static_cast<std::uint32_t>(block[index * 4]) << 24) |
                           (static_cast<std::uint32_t>(block[index * 4 + 1]) << 16) |
                           (static_cast<std::uint32_t>(block[index * 4 + 2]) << 8) |
                           static_cast<std::uint32_t>(block[index * 4 + 3]);
        }
        for (int index = 16; index < 64; ++index) {
            const std::uint32_t s0 = RotateRight(words[index - 15], 7) ^
                                     RotateRight(words[index - 15], 18) ^ (words[index - 15] >> 3);
            const std::uint32_t s1 = RotateRight(words[index - 2], 17) ^
                                     RotateRight(words[index - 2], 19) ^ (words[index - 2] >> 10);
            words[index] = words[index - 16] + s0 + words[index - 7] + s1;
        }

        std::uint32_t a = m_State[0];
        std::uint32_t b = m_State[1];
        std::uint32_t c = m_State[2];
        std::uint32_t d = m_State[3];
        std::uint32_t e = m_State[4];
        std::uint32_t f = m_State[5];
        std::uint32_t g = m_State[6];
        std::uint32_t h = m_State[7];

        for (int index = 0; index < 64; ++index) {
            const std::uint32_t s1 = RotateRight(e, 6) ^ RotateRight(e, 11) ^ RotateRight(e, 25);
            const std::uint32_t choice = (e & f) ^ (~e & g);
            const std::uint32_t temp1 = h + s1 + choice + k[index] + words[index];
            const std::uint32_t s0 = RotateRight(a, 2) ^ RotateRight(a, 13) ^ RotateRight(a, 22);
            const std::uint32_t majority = (a & b) ^ (a & c) ^ (b & c);
            const std::uint32_t temp2 = s0 + majority;
            h = g;
            g = f;
            f = e;
            e = d + temp1;
            d = c;
            c = b;
            b = a;
            a = temp1 + temp2;
        }

        m_State[0] += a;
        m_State[1] += b;
        m_State[2] += c;
        m_State[3] += d;
        m_State[4] += e;
        m_State[5] += f;
        m_State[6] += g;
        m_State[7] += h;
    }

    std::array<std::uint32_t, 8> m_State{};
    std::array<std::uint8_t, 64> m_Buffer{};
    std::size_t m_BufferSize = 0;
    std::uint64_t m_TotalSize = 0;
};

class Sha1 {
public:
    Sha1() { Reset(); }

    void Update(ByteView data) {
        std::size_t offset = 0;
        m_TotalSize += data.size();
        while (offset < data.size()) {
            const std::size_t space = 64 - m_BufferSize;
            const std::size_t take = std::min(space, data.size() - offset);
            std::memcpy(m_Buffer.data() + m_BufferSize, data.data() + offset, take);
            m_BufferSize += take;
            offset += take;
            if (m_BufferSize == 64) {
                Transform(m_Buffer.data());
                m_BufferSize = 0;
            }
        }
    }

    [[nodiscard]] Bytes Final() {
        const std::uint64_t bitLength = m_TotalSize * 8;
        const std::uint8_t pad = 0x80;
        Update(ByteView(&pad, 1));
        const std::uint8_t zero = 0;
        while (m_BufferSize != 56) {
            Update(ByteView(&zero, 1));
        }
        std::uint8_t lengthBytes[8];
        for (int index = 0; index < 8; ++index) {
            lengthBytes[index] = static_cast<std::uint8_t>((bitLength >> (56 - index * 8)) & 0xFF);
        }
        Update(ByteView(lengthBytes, 8));

        Bytes digest(20);
        for (std::size_t index = 0; index < m_State.size(); ++index) {
            digest[index * 4 + 0] = static_cast<std::uint8_t>((m_State[index] >> 24) & 0xFF);
            digest[index * 4 + 1] = static_cast<std::uint8_t>((m_State[index] >> 16) & 0xFF);
            digest[index * 4 + 2] = static_cast<std::uint8_t>((m_State[index] >> 8) & 0xFF);
            digest[index * 4 + 3] = static_cast<std::uint8_t>(m_State[index] & 0xFF);
        }
        return digest;
    }

private:
    void Reset() {
        m_State = {0x67452301u, 0xEFCDAB89u, 0x98BADCFEu, 0x10325476u, 0xC3D2E1F0u};
        m_Buffer.fill(0);
        m_BufferSize = 0;
        m_TotalSize = 0;
    }

    static std::uint32_t RotateLeft(std::uint32_t value, int count) {
        return (value << count) | (value >> (32 - count));
    }

    void Transform(const std::uint8_t* block) {
        std::uint32_t words[80];
        for (int index = 0; index < 16; ++index) {
            words[index] = (static_cast<std::uint32_t>(block[index * 4]) << 24) |
                           (static_cast<std::uint32_t>(block[index * 4 + 1]) << 16) |
                           (static_cast<std::uint32_t>(block[index * 4 + 2]) << 8) |
                           static_cast<std::uint32_t>(block[index * 4 + 3]);
        }
        for (int index = 16; index < 80; ++index) {
            words[index] = RotateLeft(words[index - 3] ^ words[index - 8] ^ words[index - 14] ^
                                          words[index - 16],
                                      1);
        }

        std::uint32_t a = m_State[0];
        std::uint32_t b = m_State[1];
        std::uint32_t c = m_State[2];
        std::uint32_t d = m_State[3];
        std::uint32_t e = m_State[4];

        for (int index = 0; index < 80; ++index) {
            std::uint32_t f = 0;
            std::uint32_t k = 0;
            if (index < 20) {
                f = (b & c) | (~b & d);
                k = 0x5A827999u;
            } else if (index < 40) {
                f = b ^ c ^ d;
                k = 0x6ED9EBA1u;
            } else if (index < 60) {
                f = (b & c) | (b & d) | (c & d);
                k = 0x8F1BBCDCu;
            } else {
                f = b ^ c ^ d;
                k = 0xCA62C1D6u;
            }
            const std::uint32_t temp = RotateLeft(a, 5) + f + e + k + words[index];
            e = d;
            d = c;
            c = RotateLeft(b, 30);
            b = a;
            a = temp;
        }

        m_State[0] += a;
        m_State[1] += b;
        m_State[2] += c;
        m_State[3] += d;
        m_State[4] += e;
    }

    std::array<std::uint32_t, 5> m_State{};
    std::array<std::uint8_t, 64> m_Buffer{};
    std::size_t m_BufferSize = 0;
    std::uint64_t m_TotalSize = 0;
};

// Minimal DER walker, enough to reach the digest inside an Authenticode blob.
struct DerElement {
    std::uint8_t Tag = 0;
    ByteView Content;
    std::size_t Next = 0;
};

bool ReadDer(ByteView data, std::size_t offset, DerElement& element) {
    if (offset + 2 > data.size()) {
        return false;
    }
    std::size_t cursor = offset;
    element.Tag = data[cursor++];
    const std::uint8_t first = data[cursor++];
    std::size_t length = 0;
    if ((first & 0x80) == 0) {
        length = first;
    } else {
        const std::size_t count = first & 0x7F;
        if (count == 0 || count > 4 || cursor + count > data.size()) {
            return false;
        }
        for (std::size_t index = 0; index < count; ++index) {
            length = (length << 8) | data[cursor++];
        }
    }
    if (length > data.size() - cursor) {
        return false;
    }
    element.Content = ByteView(data.data() + cursor, length);
    element.Next = cursor + length;
    return true;
}

bool Matches(ByteView data, std::size_t offset, ByteView pattern) {
    return offset + pattern.size() <= data.size() &&
           std::equal(pattern.begin(), pattern.end(), data.begin() + static_cast<std::ptrdiff_t>(offset));
}

// SPC_INDIRECT_DATA_OBJID, 1.3.6.1.4.1.311.2.1.4.
constexpr std::uint8_t SpcIndirectDataOid[] = {0x2B, 0x06, 0x01, 0x04, 0x01, 0x82,
                                               0x37, 0x02, 0x01, 0x04};
// sha256, 2.16.840.1.101.3.4.2.1.
constexpr std::uint8_t Sha256Oid[] = {0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01};
// sha1, 1.3.14.3.2.26.
constexpr std::uint8_t Sha1Oid[] = {0x2B, 0x0E, 0x03, 0x02, 0x1A};

} // namespace

std::optional<AuthenticodeSignature> ExtractAuthenticodeDigest(const CertificateEntry& entry) {
    const ByteView blob = AsBytes(entry.Data);
    for (std::size_t offset = 0; offset + sizeof(SpcIndirectDataOid) <= blob.size(); ++offset) {
        if (!Matches(blob, offset, ByteView(SpcIndirectDataOid, sizeof(SpcIndirectDataOid)))) {
            continue;
        }

        // The OID is followed by an explicit [0] wrapper holding SpcIndirectDataContent.
        std::size_t cursor = offset + sizeof(SpcIndirectDataOid);
        DerElement wrapper;
        DerElement content;
        DerElement attribute;
        DerElement digestInfo;
        DerElement algorithmId;
        DerElement digestValue;
        if (!ReadDer(blob, cursor, wrapper) || wrapper.Tag != 0xA0) {
            continue;
        }
        if (!ReadDer(wrapper.Content, 0, content) || content.Tag != 0x30) {
            continue;
        }
        if (!ReadDer(content.Content, 0, attribute) || attribute.Tag != 0x30) {
            continue;
        }
        if (!ReadDer(content.Content, attribute.Next, digestInfo) || digestInfo.Tag != 0x30) {
            continue;
        }
        if (!ReadDer(digestInfo.Content, 0, algorithmId) || algorithmId.Tag != 0x30) {
            continue;
        }
        if (!ReadDer(digestInfo.Content, algorithmId.Next, digestValue) || digestValue.Tag != 0x04) {
            continue;
        }

        DerElement oid;
        if (!ReadDer(algorithmId.Content, 0, oid) || oid.Tag != 0x06) {
            continue;
        }
        AuthenticodeSignature signature;
        if (Matches(oid.Content, 0, ByteView(Sha256Oid, sizeof(Sha256Oid))) &&
            oid.Content.size() == sizeof(Sha256Oid)) {
            signature.Algorithm = DigestAlgorithm::Sha256;
        } else if (Matches(oid.Content, 0, ByteView(Sha1Oid, sizeof(Sha1Oid))) &&
                   oid.Content.size() == sizeof(Sha1Oid)) {
            signature.Algorithm = DigestAlgorithm::Sha1;
        } else {
            continue;
        }
        signature.Digest.assign(digestValue.Content.begin(), digestValue.Content.end());
        return signature;
    }
    return std::nullopt;
}

bool VerifyAuthenticodeDigest(const PeImage& image, std::string* reason) {
    const Certificates& certificates = image.CertificatesTable();
    if (!certificates.Signed()) {
        if (reason != nullptr) {
            *reason = "image has no signature";
        }
        return false;
    }
    for (const CertificateEntry& entry : certificates.Entries()) {
        if (entry.Type != static_cast<std::uint16_t>(CertificateType::PkcsSignedData)) {
            continue;
        }
        const std::optional<AuthenticodeSignature> signature = ExtractAuthenticodeDigest(entry);
        if (!signature.has_value()) {
            continue;
        }
        const Bytes actual = ComputeAuthenticodeDigest(image, signature->Algorithm);
        if (actual == signature->Digest) {
            return true;
        }
        if (reason != nullptr) {
            *reason = "signature digest does not match the image contents";
        }
        return false;
    }
    if (reason != nullptr) {
        *reason = "no authenticode digest found in the certificate table";
    }
    return false;
}

Certificates Certificates::Parse(const PeImage& image) {
    Certificates certificates;
    const DataDirectory& directory = image.Directory(DirectoryIndex::Security);
    if (!directory.Present()) {
        return certificates;
    }
    certificates.m_Status.Present = true;

    const Bytes& file = image.RawFile();
    std::uint64_t offset = directory.Address;
    const std::uint64_t end = offset + directory.Size;

    if (end > file.size()) {
        certificates.m_Status.MarkUnparsed("certificate table extends beyond the file");
        return certificates;
    }
    if (offset % 8 != 0) {
        certificates.m_Status.Warning = "certificate table is not 8-byte aligned";
    }

    while (offset + CertificateHeaderSize <= end) {
        if (certificates.m_Entries.size() >= limits::MaxCertificates) {
            certificates.m_Status.Warning = "certificate count exceeds limit";
            break;
        }
        const Reader reader(AsBytes(file), "file");
        CertificateEntry entry;
        const std::uint32_t length = reader.U32(offset);
        entry.Revision = reader.U16(offset + 4);
        entry.Type = reader.U16(offset + 6);
        entry.FileOffset = offset;

        if (length < CertificateHeaderSize || offset + length > end) {
            certificates.m_Status.Warning = "certificate entry has an invalid length";
            break;
        }

        entry.Data.assign(file.begin() + static_cast<std::ptrdiff_t>(offset + CertificateHeaderSize),
                          file.begin() + static_cast<std::ptrdiff_t>(offset + length));
        certificates.m_Entries.push_back(std::move(entry));

        const std::uint64_t advance = AlignUp<std::uint64_t>(length, 8);
        if (advance == 0) {
            break;
        }
        offset += advance;
    }

    certificates.m_Status.MarkParsed();
    return certificates;
}

CertificateEntry& Certificates::Add(Bytes data, CertificateType type) {
    CertificateEntry entry;
    entry.Type = static_cast<std::uint16_t>(type);
    entry.Data = std::move(data);
    m_Entries.push_back(std::move(entry));
    MarkModified();
    return m_Entries.back();
}

bool Certificates::Remove(std::size_t index) {
    if (index >= m_Entries.size()) {
        return false;
    }
    m_Entries.erase(m_Entries.begin() + static_cast<std::ptrdiff_t>(index));
    MarkModified();
    return true;
}

void Certificates::Clear() {
    m_Entries.clear();
    MarkModified();
}

void Certificates::MarkModified() {
    m_Status.Present = true;
    m_Status.Parsed = true;
    m_Status.MarkModified();
}

std::vector<std::string> Certificates::ConsistencyIssues() const {
    std::vector<std::string> issues;
    for (const CertificateEntry& entry : m_Entries) {
        if ((entry.Length() % 8) != 0) {
            issues.push_back("certificate entry length is not a multiple of 8");
        }
        if (entry.Revision != 0x0100 && entry.Revision != 0x0200) {
            issues.push_back("certificate entry has an unexpected revision 0x" + Hex(entry.Revision, 4));
        }
        if (entry.Data.empty()) {
            issues.push_back("certificate entry has no data");
        }
    }
    return issues;
}

Bytes Certificates::Serialize() const {
    Bytes table;
    Writer writer(table);
    for (const CertificateEntry& entry : m_Entries) {
        writer.AlignTo(8);
        writer.AppendU32(entry.Length());
        writer.AppendU16(entry.Revision);
        writer.AppendU16(entry.Type);
        writer.AppendBytes(AsBytes(entry.Data));
    }
    writer.AlignTo(8);
    return table;
}

std::string ToHexString(ByteView data) {
    static constexpr char digits[] = "0123456789abcdef";
    std::string text;
    text.reserve(data.size() * 2);
    for (const std::uint8_t byte : data) {
        text.push_back(digits[byte >> 4]);
        text.push_back(digits[byte & 0xF]);
    }
    return text;
}

Bytes ComputeAuthenticodeDigest(const PeImage& image, DigestAlgorithm algorithm) {
    const Bytes& file = image.RawFile();
    if (file.size() < DosHeaderSize) {
        throw Error(ErrorCode::FileTooSmall, "image is too small for an authenticode digest");
    }

    const std::uint64_t checksumOffset = image.OptionalHeaderOffset() + 64;
    const std::uint64_t directoryOffset = image.DataDirectoryOffset() +
                                          static_cast<std::uint64_t>(DirectoryOrdinal(DirectoryIndex::Security)) *
                                              DataDirectoryEntrySize;
    const DataDirectory security = image.Directory(DirectoryIndex::Security);

    Bytes header(file.begin(), file.begin() + static_cast<std::ptrdiff_t>(image.SizeOfHeaders()));
    if (checksumOffset + 4 <= header.size()) {
        std::memset(header.data() + checksumOffset, 0, 4);
    }
    if (directoryOffset + 8 <= header.size()) {
        std::memset(header.data() + directoryOffset, 0, 8);
    }

    std::vector<std::pair<std::uint64_t, std::uint64_t>> ranges;
    ranges.emplace_back(0, header.size());

    std::uint64_t hashed = header.size();
    std::vector<Section> sorted = image.Sections();
    std::sort(sorted.begin(), sorted.end(), [](const Section& left, const Section& right) {
        return left.PointerToRawData() < right.PointerToRawData();
    });
    for (const Section& section : sorted) {
        if (section.SizeOfRawData() == 0) {
            continue;
        }
        const std::uint64_t begin = section.PointerToRawData();
        const std::uint64_t length = section.SizeOfRawData();
        if (length == 0 || begin + length > file.size()) {
            continue;
        }
        ranges.emplace_back(begin, length);
        hashed += length;
    }

    const std::uint64_t overlayBegin = image.OverlayOffset();
    std::uint64_t overlayLength = file.size() > overlayBegin ? file.size() - overlayBegin : 0;
    if (security.Present() && security.Address >= overlayBegin) {
        const std::uint64_t certificateOffset = security.Address - overlayBegin;
        if (certificateOffset < overlayLength) {
            const std::uint64_t trim = overlayLength - certificateOffset;
            overlayLength -= trim;
        }
    }
    if (overlayLength > 0) {
        ranges.emplace_back(overlayBegin, overlayLength);
        hashed += overlayLength;
    }

    const std::uint64_t headerSize = image.SizeOfHeaders();
    if (headerSize > hashed) {
        // The specification hashes zero padding up to the header size when that is larger.
        const std::uint64_t padding = headerSize - hashed;
        ranges.emplace_back(file.size(), padding);
    }

    Sha256 sha256;
    Sha1 sha1;
    std::size_t index = 0;
    for (const auto& [begin, length] : ranges) {
        if (index == 0) {
            const ByteView slice(header.data(), header.size());
            if (algorithm == DigestAlgorithm::Sha256) {
                sha256.Update(slice);
            } else {
                sha1.Update(slice);
            }
        } else if (begin >= file.size()) {
            Bytes zeros(static_cast<std::size_t>(length), 0);
            if (algorithm == DigestAlgorithm::Sha256) {
                sha256.Update(AsBytes(zeros));
            } else {
                sha1.Update(AsBytes(zeros));
            }
        } else {
            const ByteView slice(file.data() + begin, static_cast<std::size_t>(length));
            if (algorithm == DigestAlgorithm::Sha256) {
                sha256.Update(slice);
            } else {
                sha1.Update(slice);
            }
        }
        ++index;
    }

    return algorithm == DigestAlgorithm::Sha256 ? sha256.Final() : sha1.Final();
}

} // namespace wefe
