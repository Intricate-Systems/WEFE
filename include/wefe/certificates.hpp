#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include "wefe/directories.hpp"
#include "wefe/types.hpp"

namespace wefe {

class PeImage;

enum class CertificateType : std::uint16_t {
    X509 = 0x0001,
    PkcsSignedData = 0x0002,
    Reserved1 = 0x0003,
    TsStackSigned = 0x0004,
};

struct CertificateEntry {
    std::uint16_t Revision = 0x0200;
    std::uint16_t Type = 0x0002;
    Bytes Data;
    FileOffset FileOffset = 0;

    [[nodiscard]] std::uint32_t Length() const noexcept {
        return static_cast<std::uint32_t>(Data.size() + 8);
    }

    friend bool operator==(const CertificateEntry&, const CertificateEntry&) = default;
};

class Certificates {
public:
    Certificates() = default;

    [[nodiscard]] static Certificates Parse(const PeImage& image);

    [[nodiscard]] const DirectoryStatus& Status() const noexcept { return m_Status; }

    [[nodiscard]] bool Present() const noexcept { return m_Status.Present; }

    [[nodiscard]] bool Parsed() const noexcept { return m_Status.Parsed; }

    [[nodiscard]] bool Modified() const noexcept { return m_Status.Modified; }

    [[nodiscard]] const std::string& Warning() const noexcept { return m_Status.Warning; }

    [[nodiscard]] const std::vector<CertificateEntry>& Entries() const noexcept { return m_Entries; }

    [[nodiscard]] std::size_t Count() const noexcept { return m_Entries.size(); }

    [[nodiscard]] bool Signed() const noexcept { return !m_Entries.empty(); }

    CertificateEntry& Add(Bytes data, CertificateType type = CertificateType::PkcsSignedData);

    bool Remove(std::size_t index);

    void Clear();

    // Serializes the WIN_CERTIFICATE chain with the 8-byte alignment the loader requires.
    [[nodiscard]] Bytes Serialize() const;

    [[nodiscard]] std::vector<std::string> ConsistencyIssues() const;

    void MarkModified();

private:
    DirectoryStatus m_Status;
    std::vector<CertificateEntry> m_Entries;
};

enum class DigestAlgorithm {
    Sha256,
    Sha1,
};

struct AuthenticodeSignature {
    DigestAlgorithm Algorithm = DigestAlgorithm::Sha256;
    Bytes Digest;
};

// Pulls the image digest out of the SpcIndirectDataContent of a PKCS#7 signed data blob.
[[nodiscard]] std::optional<AuthenticodeSignature> ExtractAuthenticodeDigest(
    const CertificateEntry& entry);

// Recomputes the image digest and compares it with the one stored in the signature. This proves
// that the signature was made over these exact bytes; it does not check the certificate chain or
// the RSA signature itself.
[[nodiscard]] bool VerifyAuthenticodeDigest(const PeImage& image, std::string* reason = nullptr);

// Computes the Authenticode image digest: the checksum field, the security data directory entry and
// the certificate table are excluded, sections are hashed in ascending raw order, and the result
// follows the PE specification's padding rules.
[[nodiscard]] Bytes ComputeAuthenticodeDigest(const PeImage& image, DigestAlgorithm algorithm = DigestAlgorithm::Sha256);

[[nodiscard]] std::string ToHexString(ByteView data);

} // namespace wefe
