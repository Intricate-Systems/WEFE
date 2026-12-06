#pragma once

#include <cstdint>
#include <string>
#include <vector>

#include "wefe/byteio.hpp"
#include "wefe/certificates.hpp"
#include "wefe/types.hpp"

namespace wefe {

class PeImage;

struct AuthenticodeCertificateInfo {
    std::string Subject;
    std::string Issuer;
    std::string SerialNumber;
    std::uint64_t NotBefore = 0;
    std::uint64_t NotAfter = 0;
    bool IsCertificateAuthority = false;
    bool SelfSigned = false;
    std::uint32_t PublicKeyBits = 0;
    Bytes Sha256Thumbprint;
};

struct AuthenticodeVerification {
    bool Signed = false;
    // The digest in SpcIndirectDataContent matches the current image bytes.
    bool DigestMatches = false;
    // The PKCS#1 v1.5 signature over the signed attributes verifies with the signer public key.
    bool SignatureVerified = false;
    // Every certificate in the built chain is signed by its issuer, is a CA where required and is
    // within its validity window at the verification time.
    bool ChainVerified = false;
    bool RootSelfSigned = false;
    // True only when the self-signed root is one of the caller supplied trust anchors.
    bool RootTrusted = false;
    bool TimestampPresent = false;
    bool TimestampVerified = false;
    DigestAlgorithm Algorithm = DigestAlgorithm::Sha256;
    std::string SignerSubject;
    std::string IssuerSubject;
    std::string Reason;
    std::vector<AuthenticodeCertificateInfo> Chain;
    std::vector<std::string> Notes;
};

struct AuthenticodeVerifyOptions {
    // Unix time used for certificate validity. Zero means the current time.
    std::uint64_t VerificationTime = 0;
    // SHA-256 thumbprints of roots the caller trusts. WEFE ships no trust store, so a chain that
    // ends in a self-signed root is only reported as trusted when it is listed here.
    std::vector<Bytes> TrustedRootThumbprints;
    // DER encoded root certificates the caller trusts. These complete a chain whose root is not
    // embedded in the signature, which is how Windows stores most Authenticode chains.
    std::vector<Bytes> TrustedRoots;
};

// Full Authenticode verification: digest binding, RSA signature over the authenticated attributes
// and the certificate chain up to its self-signed root. Trust is reported separately, because the
// library has no operating-system trust store.
[[nodiscard]] AuthenticodeVerification VerifyAuthenticode(
    const PeImage& image, const AuthenticodeVerifyOptions& options = {});

} // namespace wefe
