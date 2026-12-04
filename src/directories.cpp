#include "wefe/directories.hpp"

#include <cstring>

#include "wefe/error.hpp"

namespace wefe {

std::string_view ToString(DirectoryState state) noexcept {
    switch (state) {
    case DirectoryState::Absent: return "absent";
    case DirectoryState::Preserved: return "preserved";
    case DirectoryState::Unparsed: return "unparsed";
    case DirectoryState::Parsed: return "parsed";
    case DirectoryState::PartiallyParsed: return "partially parsed";
    case DirectoryState::Malformed: return "malformed";
    case DirectoryState::Rebuilt: return "rebuilt";
    }
    return "unknown";
}

void DirectoryBlob::PutU8(std::uint64_t offset, std::uint8_t value) {
    if (offset + 1 > Data.size()) {
        Data.resize(static_cast<std::size_t>(offset) + 1, 0);
    }
    Data[static_cast<std::size_t>(offset)] = value;
}

void DirectoryBlob::PutU16(std::uint64_t offset, std::uint16_t value) {
    PutU8(offset, static_cast<std::uint8_t>(value & 0xFF));
    PutU8(offset + 1, static_cast<std::uint8_t>((value >> 8) & 0xFF));
}

void DirectoryBlob::PutU32(std::uint64_t offset, std::uint32_t value) {
    PutU16(offset, static_cast<std::uint16_t>(value & 0xFFFF));
    PutU16(offset + 2, static_cast<std::uint16_t>((value >> 16) & 0xFFFF));
}

void DirectoryBlob::PutU64(std::uint64_t offset, std::uint64_t value) {
    PutU32(offset, static_cast<std::uint32_t>(value & 0xFFFFFFFFu));
    PutU32(offset + 4, static_cast<std::uint32_t>(value >> 32));
}

void DirectoryBlob::PutBytes(std::uint64_t offset, ByteView bytes) {
    if (bytes.empty()) {
        return;
    }
    if (offset + bytes.size() > Data.size()) {
        Data.resize(static_cast<std::size_t>(offset + bytes.size()), 0);
    }
    std::memcpy(Data.data() + offset, bytes.data(), bytes.size());
}

void DirectoryBlob::PutCString(std::uint64_t offset, std::string_view text) {
    PutBytes(offset, AsBytes(text));
    PutU8(offset + text.size(), 0);
}

std::uint64_t DirectoryBlob::AppendU8(std::uint8_t value) {
    const std::uint64_t offset = Data.size();
    Data.push_back(value);
    return offset;
}

std::uint64_t DirectoryBlob::AppendU16(std::uint16_t value) {
    const std::uint64_t offset = Data.size();
    Data.push_back(static_cast<std::uint8_t>(value & 0xFF));
    Data.push_back(static_cast<std::uint8_t>((value >> 8) & 0xFF));
    return offset;
}

std::uint64_t DirectoryBlob::AppendU32(std::uint32_t value) {
    const std::uint64_t offset = Data.size();
    Data.push_back(static_cast<std::uint8_t>(value & 0xFF));
    Data.push_back(static_cast<std::uint8_t>((value >> 8) & 0xFF));
    Data.push_back(static_cast<std::uint8_t>((value >> 16) & 0xFF));
    Data.push_back(static_cast<std::uint8_t>((value >> 24) & 0xFF));
    return offset;
}

std::uint64_t DirectoryBlob::AppendU64(std::uint64_t value) {
    const std::uint64_t offset = AppendU32(static_cast<std::uint32_t>(value & 0xFFFFFFFFu));
    AppendU32(static_cast<std::uint32_t>(value >> 32));
    return offset;
}

std::uint64_t DirectoryBlob::AppendBytes(ByteView bytes) {
    const std::uint64_t offset = Data.size();
    Data.insert(Data.end(), bytes.begin(), bytes.end());
    return offset;
}

std::uint64_t DirectoryBlob::AppendCString(std::string_view text) {
    const std::uint64_t offset = AppendBytes(AsBytes(text));
    Data.push_back(0);
    return offset;
}

void DirectoryBlob::AlignTo(std::size_t alignment) {
    if (alignment <= 1) {
        return;
    }
    const std::size_t remainder = Data.size() % alignment;
    if (remainder != 0) {
        Data.insert(Data.end(), alignment - remainder, 0);
    }
}

void DirectoryBlob::AppendRvaTable(const std::vector<Rva>& values) {
    for (const Rva value : values) {
        const std::uint64_t offset = AppendU32(value);
        AddRvaPatch(static_cast<std::size_t>(offset));
    }
}

Bytes DirectoryBlob::Rebase(Rva newBase, Va imageBase,
                            const std::function<std::uint64_t(Rva)>& fileOffsetOf) const {
    Bytes output = Data;
    Writer writer(output);
    const auto readU32 = [this](std::size_t offset) {
        if (offset + 4 > Data.size()) {
            throw Error(ErrorCode::InternalFailure, "blob patch offset is outside the blob");
        }
        return static_cast<std::uint32_t>(Data[offset]) |
               (static_cast<std::uint32_t>(Data[offset + 1]) << 8) |
               (static_cast<std::uint32_t>(Data[offset + 2]) << 16) |
               (static_cast<std::uint32_t>(Data[offset + 3]) << 24);
    };
    for (const BlobPatch& patch : Patches) {
        switch (patch.Kind) {
        case PatchKind::Rva: {
            const std::uint32_t relative = readU32(patch.Offset);
            writer.PutU32(patch.Offset, static_cast<std::uint32_t>(newBase + relative));
            break;
        }
        case PatchKind::Va: {
            const std::uint32_t relative = readU32(patch.Offset);
            writer.PutU64(patch.Offset, imageBase + newBase + relative);
            break;
        }
        case PatchKind::FileOffsetFromRva: {
            const std::uint32_t relative = readU32(patch.Offset);
            const std::uint64_t offset = fileOffsetOf(static_cast<Rva>(newBase + relative));
            writer.PutU32(patch.Offset, static_cast<std::uint32_t>(offset));
            break;
        }
        case PatchKind::RvaWithHighBit: {
            const std::uint32_t relative = readU32(patch.Offset) & 0x7FFFFFFFu;
            writer.PutU32(patch.Offset, 0x80000000u | static_cast<std::uint32_t>(newBase + relative));
            break;
        }
        case PatchKind::RvaToVa: {
            const std::uint32_t rva = readU32(patch.Offset);
            writer.PutU64(patch.Offset, imageBase + rva);
            break;
        }
        }
    }
    return output;
}

} // namespace wefe
