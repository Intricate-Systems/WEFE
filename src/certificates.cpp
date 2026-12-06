#include "wefe/certificates.hpp"

#include <algorithm>
#include <array>
#include <cstring>

#include "wefe/byteio.hpp"
#include "wefe/hash.hpp"
#include "wefe/headers.hpp"
#include "wefe/image.hpp"
#include "wefe/limits.hpp"
#include "wefe/text.hpp"

namespace wefe {

namespace {

inline constexpr std::size_t CertificateHeaderSize = 8;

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

    // The specification omits the checksum and the certificate directory entry from the stream;
    // it does not hash zeroes in their place. Those twelve bytes change the digest.
    const std::uint64_t fileSize = file.size();
    std::vector<std::pair<std::uint64_t, std::uint64_t>> excluded;
    if (checksumOffset + 4 <= fileSize) {
        excluded.emplace_back(checksumOffset, checksumOffset + 4);
    }
    if (directoryOffset + 8 <= fileSize) {
        excluded.emplace_back(directoryOffset, directoryOffset + 8);
    }
    if (security.Present() && security.Size != 0 && security.Address < fileSize) {
        excluded.emplace_back(security.Address,
                              std::min<std::uint64_t>(fileSize, security.Address + security.Size));
    }
    std::sort(excluded.begin(), excluded.end());

    std::vector<std::pair<std::uint64_t, std::uint64_t>> ranges;
    const auto addRange = [&excluded](std::uint64_t begin, std::uint64_t end,
                                      std::vector<std::pair<std::uint64_t, std::uint64_t>>& out) {
        if (end <= begin) {
            return;
        }
        std::uint64_t cursor = begin;
        for (const auto& [exBegin, exEnd] : excluded) {
            if (exEnd <= cursor) {
                continue;
            }
            if (exBegin >= end) {
                break;
            }
            if (exBegin > cursor) {
                out.emplace_back(cursor, std::min(exBegin, end));
            }
            cursor = std::max(cursor, std::min(exEnd, end));
            if (cursor >= end) {
                break;
            }
        }
        if (cursor < end) {
            out.emplace_back(cursor, end);
        }
    };

    const std::uint64_t headerEnd = std::min<std::uint64_t>(image.SizeOfHeaders(), fileSize);
    addRange(0, headerEnd, ranges);

    std::vector<Section> sorted = image.Sections();
    std::sort(sorted.begin(), sorted.end(), [](const Section& left, const Section& right) {
        return left.PointerToRawData() < right.PointerToRawData();
    });
    std::vector<std::pair<std::uint64_t, std::uint64_t>> covered{{0, headerEnd}};
    for (const Section& section : sorted) {
        const std::uint64_t begin = section.PointerToRawData();
        if (section.SizeOfRawData() == 0 || begin >= fileSize) {
            continue;
        }
        const std::uint64_t end =
            std::min<std::uint64_t>(fileSize, begin + section.SizeOfRawData());
        if (end <= begin) {
            continue;
        }
        addRange(begin, end, ranges);
        covered.emplace_back(begin, end);
    }

    // Gaps, overlay bytes and anything after the certificate table are still hashed.
    std::sort(covered.begin(), covered.end());
    std::uint64_t cursor = headerEnd;
    for (const auto& [begin, end] : covered) {
        if (begin > cursor) {
            addRange(cursor, std::min(begin, fileSize), ranges);
        }
        cursor = std::max(cursor, end);
    }
    if (cursor < fileSize) {
        addRange(cursor, fileSize, ranges);
    }

    Sha256 sha256;
    Sha1 sha1;
    for (const auto& [begin, end] : ranges) {
        const ByteView slice(file.data() + begin, static_cast<std::size_t>(end - begin));
        if (algorithm == DigestAlgorithm::Sha256) {
            sha256.Update(slice);
        } else {
            sha1.Update(slice);
        }
    }

    return algorithm == DigestAlgorithm::Sha256 ? sha256.Final() : sha1.Final();
}

} // namespace wefe
