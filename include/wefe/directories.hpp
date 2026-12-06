#pragma once

#include <cstdint>
#include <functional>
#include <string>
#include <vector>

#include "wefe/byteio.hpp"
#include "wefe/types.hpp"

namespace wefe {

enum class DirectoryState : std::uint8_t {
    Absent,
    Preserved,
    Unparsed,
    Parsed,
    PartiallyParsed,
    Malformed,
    Rebuilt,
};

[[nodiscard]] std::string_view ToString(DirectoryState state) noexcept;

// A data directory that has been parsed. `Present` mirrors the data directory entry, `Parsed`
// reports whether the structure was understood, and `Warning` carries the reason a directory is
// opaque or only partially parsed instead of failing the whole image.
struct DirectoryStatus {
    bool Present = false;
    bool Parsed = false;
    bool Modified = false;
    std::string Warning;

    [[nodiscard]] DirectoryState State() const noexcept {
        if (Modified) {
            return DirectoryState::Rebuilt;
        }
        if (!Present) {
            return DirectoryState::Absent;
        }
        if (Parsed) {
            return Warning.empty() ? DirectoryState::Parsed : DirectoryState::PartiallyParsed;
        }
        return Warning.empty() ? DirectoryState::Unparsed : DirectoryState::Malformed;
    }

    void MarkParsed() {
        // A warning that was recorded while parsing must survive: State() uses it to report
        // PartiallyParsed, and callers rely on it instead of treating damaged metadata as clean.
        Parsed = true;
    }

    void MarkUnparsed(std::string reason) {
        Parsed = false;
        Warning = std::move(reason);
    }

    void MarkModified() { Modified = true; }
};

enum class PatchKind : std::uint8_t {
    Rva,               // 32-bit field holding an RVA relative to the image base
    Va,                // 64-bit field holding an absolute virtual address
    FileOffsetFromRva, // 32-bit field holding the file offset of an RVA
    RvaWithHighBit,    // 32-bit field whose top bit flags a directory/string, low 31 bits are an RVA
    RvaToVa,           // field already holding a final RVA that must become an absolute address
};

struct BlobPatch {
    std::size_t Offset = 0;
    PatchKind Kind = PatchKind::Rva;
};

// Directory contents built for relocation: every internal pointer is stored relative to the blob
// start and recorded as a patch, so the writer can place the blob anywhere in the image.
class DirectoryBlob {
public:
    Bytes Data;
    std::vector<BlobPatch> Patches;
    // Size the data directory entry should advertise. Zero means the whole blob. Some directories
    // (the exception directory) carry payloads after their table that are not part of the
    // directory itself.
    std::size_t DirectorySize = 0;

    [[nodiscard]] std::size_t Size() const noexcept { return Data.size(); }

    [[nodiscard]] std::size_t DeclaredSize() const noexcept {
        return DirectorySize == 0 ? Data.size() : DirectorySize;
    }

    void PutU8(std::uint64_t offset, std::uint8_t value);
    void PutU16(std::uint64_t offset, std::uint16_t value);
    void PutU32(std::uint64_t offset, std::uint32_t value);
    void PutU64(std::uint64_t offset, std::uint64_t value);
    void PutBytes(std::uint64_t offset, ByteView bytes);
    void PutCString(std::uint64_t offset, std::string_view text);

    std::uint64_t AppendU8(std::uint8_t value);
    std::uint64_t AppendU16(std::uint16_t value);
    std::uint64_t AppendU32(std::uint32_t value);
    std::uint64_t AppendU64(std::uint64_t value);
    std::uint64_t AppendBytes(ByteView bytes);
    std::uint64_t AppendCString(std::string_view text);
    void AlignTo(std::size_t alignment);

    [[nodiscard]] std::uint64_t Size64() const noexcept { return Data.size(); }

    // Records that a pointer field written at `offset` must be rebased.
    void AddRvaPatch(std::size_t offset) { Patches.push_back({offset, PatchKind::Rva}); }
    void AddVaPatch(std::size_t offset) { Patches.push_back({offset, PatchKind::Va}); }
    void AddFileOffsetPatch(std::size_t offset) { Patches.push_back({offset, PatchKind::FileOffsetFromRva}); }
    void AddHighBitRvaPatch(std::size_t offset) { Patches.push_back({offset, PatchKind::RvaWithHighBit}); }
    void AddRvaToVaPatch(std::size_t offset) { Patches.push_back({offset, PatchKind::RvaToVa}); }

    // Writes a table of RVAs and records one patch per entry.
    void AppendRvaTable(const std::vector<Rva>& values);

    // Produces the final bytes with every recorded pointer resolved for `newBase`.
    [[nodiscard]] Bytes Rebase(Rva newBase, Va imageBase,
                               const std::function<std::uint64_t(Rva)>& fileOffsetOf) const;
};

} // namespace wefe
