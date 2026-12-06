#pragma once

#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>
#include <vector>

#include "wefe/byteio.hpp"
#include "wefe/types.hpp"

namespace wefe {

class PeImage;

struct WriteOptions {
    // Recompute the PE checksum after the image is assembled.
    bool RecomputeChecksum = true;
    // Preserve the overlay (and therefore the certificate table) byte for byte.
    bool PreserveOverlay = true;
    // Preserve the DOS stub between the DOS header and the PE signature.
    bool PreserveDosStub = true;
    // Re-pack every section when a section grew in place; otherwise such images are rejected.
    bool AllowRelayout = false;
    // Update the debug directory's PointerToRawData fields for rebuilt payloads.
    bool UpdateDebugFileOffsets = true;
    // Section used to publish rebuilt directories.
    std::string MetadataSectionName = ".wefedata";
    // Optional alignment overrides. Values are validated as powers of two.
    std::optional<std::uint32_t> SectionAlignment;
    std::optional<std::uint32_t> FileAlignment;
    // Timestamp written to the COFF header; 0 keeps the existing value.
    std::uint32_t Timestamp = 0;
    // Zero out the bytes of removed sections instead of leaving them in the file.
    bool ScrubRemovedSections = true;
};

struct WriteResult {
    Bytes Data;
    std::vector<std::string> Notes;
    std::vector<std::string> Discarded;
    bool RelaidOut = false;
    // True when the source carried an Authenticode signature and the output no longer matches it.
    bool SignatureInvalidated = false;
};

class ImageWriter {
public:
    explicit ImageWriter(const PeImage& image);

    [[nodiscard]] WriteResult Build(const WriteOptions& options = {}) const;

    void SaveToFile(const std::filesystem::path& path, const WriteOptions& options = {}) const;

private:
    const PeImage& m_Image;
};

} // namespace wefe
