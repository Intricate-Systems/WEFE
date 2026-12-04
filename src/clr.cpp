#include "wefe/clr.hpp"

#include <optional>
#include <string>
#include <utility>

#include "wefe/image.hpp"
#include "wefe/limits.hpp"
#include "wefe/text.hpp"

namespace wefe {

namespace {

inline constexpr std::size_t ClrHeaderSize = 72;
inline constexpr std::uint32_t MetadataSignature = 0x424A5342u; // "BSJB"

// Compact length prefix used by the blob and user string heaps.
std::optional<std::pair<std::uint32_t, std::size_t>> ReadCompressedLength(ByteView data,
                                                                         std::size_t offset) {
    if (offset >= data.size()) {
        return std::nullopt;
    }
    const std::uint8_t first = data[offset];
    if ((first & 0x80) == 0) {
        return std::make_pair(static_cast<std::uint32_t>(first), std::size_t{1});
    }
    if ((first & 0xC0) == 0x80) {
        if (offset + 1 >= data.size()) {
            return std::nullopt;
        }
        const std::uint32_t value = (static_cast<std::uint32_t>(first & 0x3F) << 8) | data[offset + 1];
        return std::make_pair(value, std::size_t{2});
    }
    if ((first & 0xE0) == 0xC0) {
        if (offset + 3 >= data.size()) {
            return std::nullopt;
        }
        const std::uint32_t value = (static_cast<std::uint32_t>(first & 0x1F) << 24) |
                                    (static_cast<std::uint32_t>(data[offset + 1]) << 16) |
                                    (static_cast<std::uint32_t>(data[offset + 2]) << 8) |
                                    data[offset + 3];
        return std::make_pair(value, std::size_t{4});
    }
    return std::nullopt;
}

std::string Utf16ToUtf8(ByteView data) {
    std::string text;
    text.reserve(data.size() / 2);
    for (std::size_t index = 0; index + 1 < data.size(); index += 2) {
        std::uint32_t code = static_cast<std::uint32_t>(data[index]) |
                             (static_cast<std::uint32_t>(data[index + 1]) << 8);
        if (code >= 0xD800 && code <= 0xDBFF && index + 3 < data.size()) {
            const std::uint32_t low = static_cast<std::uint32_t>(data[index + 2]) |
                                      (static_cast<std::uint32_t>(data[index + 3]) << 8);
            if (low >= 0xDC00 && low <= 0xDFFF) {
                code = 0x10000 + ((code - 0xD800) << 10) + (low - 0xDC00);
                index += 2;
            }
        }
        if (code < 0x80) {
            text.push_back(static_cast<char>(code));
        } else if (code < 0x800) {
            text.push_back(static_cast<char>(0xC0 | (code >> 6)));
            text.push_back(static_cast<char>(0x80 | (code & 0x3F)));
        } else if (code < 0x10000) {
            text.push_back(static_cast<char>(0xE0 | (code >> 12)));
            text.push_back(static_cast<char>(0x80 | ((code >> 6) & 0x3F)));
            text.push_back(static_cast<char>(0x80 | (code & 0x3F)));
        } else {
            text.push_back(static_cast<char>(0xF0 | (code >> 18)));
            text.push_back(static_cast<char>(0x80 | ((code >> 12) & 0x3F)));
            text.push_back(static_cast<char>(0x80 | ((code >> 6) & 0x3F)));
            text.push_back(static_cast<char>(0x80 | (code & 0x3F)));
        }
    }
    return text;
}

} // namespace

ClrRuntime ClrRuntime::Parse(const PeImage& image) {
    ClrRuntime clr;
    const DataDirectory& directory = image.Directory(DirectoryIndex::ClrRuntime);
    if (!directory.Present()) {
        return clr;
    }
    clr.m_Status.Present = true;

    if (directory.Size < ClrHeaderSize) {
        clr.m_Status.MarkUnparsed("clr header is too small");
        return clr;
    }

    const std::optional<ByteView> bytes = image.TryReadRva(directory.Address, ClrHeaderSize);
    if (!bytes.has_value()) {
        clr.m_Status.MarkUnparsed("clr header lies outside the image");
        return clr;
    }
    const Reader reader(*bytes, "clr header");
    clr.m_Header.Size = reader.U32(0);
    clr.m_Header.MajorRuntimeVersion = reader.U16(4);
    clr.m_Header.MinorRuntimeVersion = reader.U16(6);
    clr.m_Header.Metadata.Address = reader.U32(8);
    clr.m_Header.Metadata.Size = reader.U32(12);
    clr.m_Header.Flags = reader.U32(16);
    clr.m_Header.EntryPointToken = reader.U32(20);
    clr.m_Header.Resources.Address = reader.U32(24);
    clr.m_Header.Resources.Size = reader.U32(28);
    clr.m_Header.StrongNameSignature.Address = reader.U32(32);
    clr.m_Header.StrongNameSignature.Size = reader.U32(36);
    clr.m_Header.CodeManagerTable.Address = reader.U32(40);
    clr.m_Header.CodeManagerTable.Size = reader.U32(44);
    clr.m_Header.VTableFixups.Address = reader.U32(48);
    clr.m_Header.VTableFixups.Size = reader.U32(52);
    clr.m_Header.ExportAddressTableJumps.Address = reader.U32(56);
    clr.m_Header.ExportAddressTableJumps.Size = reader.U32(60);
    clr.m_Header.ManagedNativeHeader.Address = reader.U32(64);
    clr.m_Header.ManagedNativeHeader.Size = reader.U32(68);

    if (clr.m_Header.Metadata.Size == 0) {
        clr.m_Status.Warning = "clr header has no metadata directory";
        clr.m_Status.MarkParsed();
        return clr;
    }

    const std::optional<ByteView> metadata =
        image.TryReadRva(clr.m_Header.Metadata.Address, clr.m_Header.Metadata.Size);
    if (!metadata.has_value()) {
        clr.m_Status.MarkUnparsed("clr metadata lies outside the image");
        return clr;
    }
    clr.m_Metadata.assign(metadata->begin(), metadata->end());

    const Reader root(AsBytes(clr.m_Metadata), "clr metadata root");
    if (root.Size() < 16 || root.U32(0) != MetadataSignature) {
        clr.m_Status.Warning = "clr metadata root signature is missing";
        clr.m_Status.MarkParsed();
        return clr;
    }

    const std::uint32_t versionLength = root.U32(12);
    if (versionLength > root.Size() - 16 || versionLength > 256) {
        clr.m_Status.Warning = "clr metadata version string has an invalid length";
        clr.m_Status.MarkParsed();
        return clr;
    }
    clr.m_MetadataVersion = std::string(reinterpret_cast<const char*>(root.Data().data() + 16),
                                        versionLength > 0 ? versionLength - 1 : 0);
    // The version string is padded to a four byte boundary before the flags and stream count.
    const std::uint64_t versionEnd = 16 + static_cast<std::uint64_t>(versionLength);
    const std::uint64_t streamHeaderBase = AlignUp<std::uint64_t>(versionEnd, 4) + 4;
    if (streamHeaderBase + 4 > root.Size()) {
        clr.m_Status.Warning = "clr metadata stream table is truncated";
        clr.m_Status.MarkParsed();
        return clr;
    }
    const std::uint16_t streamCount = root.U16(streamHeaderBase - 2);
    if (streamCount > 32) {
        clr.m_Status.Warning = "clr metadata stream count is unusual";
    }

    std::uint64_t cursor = streamHeaderBase;
    for (std::uint16_t index = 0; index < streamCount; ++index) {
        if (cursor + 8 > root.Size()) {
            clr.m_Status.Warning = "clr stream header is truncated";
            break;
        }
        ClrStream stream;
        stream.Offset = root.U32(cursor);
        stream.Size = root.U32(cursor + 4);
        cursor += 8;

        std::string name;
        while (cursor < root.Size()) {
            const char character = static_cast<char>(root.U8(cursor));
            ++cursor;
            if (character == '\0') {
                break;
            }
            if (name.size() < 32) {
                name.push_back(character);
            }
        }
        cursor = AlignUp<std::uint64_t>(cursor, 4);
        stream.Name = name;

        if (stream.Offset <= root.Size() && stream.Size <= root.Size() - stream.Offset) {
            clr.m_StreamPayloads.emplace_back(root.Data().begin() + stream.Offset,
                                              root.Data().begin() + stream.Offset + stream.Size);
        } else {
            clr.m_StreamPayloads.emplace_back();
            clr.m_Status.Warning = "clr stream '" + name + "' lies outside the metadata";
        }
        clr.m_Streams.push_back(std::move(stream));
    }

    for (std::size_t index = 0; index < clr.m_Streams.size(); ++index) {
        const std::string& name = clr.m_Streams[index].Name;
        if (name == "#~" || name == "#-") {
            clr.ReadTableStream(clr.m_StreamPayloads[index]);
            break;
        }
    }

    clr.m_Status.MarkParsed();
    return clr;
}

void ClrRuntime::ReadTableStream(const Bytes& stream) {
    if (stream.size() < 24) {
        return;
    }
    const Reader reader(AsBytes(stream), "clr table stream");
    const std::uint8_t heapSizes = reader.U8(6);
    m_Heaps.String = (heapSizes & 0x01) != 0 ? 4 : 2;
    m_Heaps.Guid = (heapSizes & 0x02) != 0 ? 4 : 2;
    m_Heaps.Blob = (heapSizes & 0x04) != 0 ? 4 : 2;

    const std::uint64_t valid = reader.U64(8);
    std::size_t cursor = 24;
    std::vector<std::uint32_t> counts(64, 0);
    for (std::uint8_t table = 0; table < 64; ++table) {
        if (((valid >> table) & 1) == 0) {
            continue;
        }
        if (cursor + 4 > stream.size()) {
            return;
        }
        counts[table] = reader.U32(cursor);
        cursor += 4;
    }
    m_TableRowCounts = std::move(counts);

    // Table rows start right after the row count array, aligned to four bytes. Module is table 0
    // and starts with a two byte generation field followed by its name index.
    const std::size_t tableBase = static_cast<std::size_t>(AlignUp<std::uint64_t>(cursor, 4));
    if (m_TableRowCounts[0] == 0 || tableBase + 2 + m_Heaps.String > stream.size()) {
        return;
    }
    const std::uint32_t nameIndex =
        m_Heaps.String == 4 ? reader.U32(tableBase + 2) : reader.U16(tableBase + 2);
    m_ModuleName = String(nameIndex);
}

std::uint32_t ClrRuntime::RowCount(std::uint8_t table) const noexcept {
    return table < m_TableRowCounts.size() ? m_TableRowCounts[table] : 0;
}

std::string ClrRuntime::String(std::uint32_t offset) const {
    const Bytes& heap = StreamData("#Strings");
    if (offset >= heap.size()) {
        return {};
    }
    const char* begin = reinterpret_cast<const char*>(heap.data() + offset);
    const std::size_t available = heap.size() - offset;
    std::size_t length = 0;
    while (length < available && begin[length] != '\0') {
        ++length;
    }
    if (length == available) {
        return {};
    }
    return std::string(begin, length);
}

ByteView ClrRuntime::Blob(std::uint32_t offset) const {
    const Bytes& heap = StreamData("#Blob");
    const std::optional<std::pair<std::uint32_t, std::size_t>> length =
        ReadCompressedLength(AsBytes(heap), offset);
    if (!length.has_value()) {
        return {};
    }
    const std::size_t begin = offset + length->second;
    if (begin > heap.size() || length->first > heap.size() - begin) {
        return {};
    }
    return ByteView(heap.data() + begin, length->first);
}

std::string ClrRuntime::UserString(std::uint32_t offset) const {
    const Bytes& heap = StreamData("#US");
    const std::optional<std::pair<std::uint32_t, std::size_t>> length =
        ReadCompressedLength(AsBytes(heap), offset);
    if (!length.has_value() || length->first == 0) {
        return {};
    }
    const std::size_t begin = offset + length->second;
    // The stored length covers the UTF-16 payload plus its trailing terminal byte.
    const std::uint32_t payload = length->first - 1;
    if (begin > heap.size() || payload > heap.size() - begin) {
        return {};
    }
    return Utf16ToUtf8(ByteView(heap.data() + begin, payload));
}

Bytes ClrRuntime::Guid(std::uint32_t index) const {
    const Bytes& heap = StreamData("#GUID");
    if (index == 0) {
        return {};
    }
    const std::uint64_t offset = static_cast<std::uint64_t>(index) * 16;
    if (offset + 16 > heap.size()) {
        return {};
    }
    return Bytes(heap.begin() + static_cast<std::ptrdiff_t>(offset),
                 heap.begin() + static_cast<std::ptrdiff_t>(offset) + 16);
}

const ClrStream* ClrRuntime::FindStream(std::string_view name) const {
    for (const ClrStream& stream : m_Streams) {
        if (stream.Name == name) {
            return &stream;
        }
    }
    return nullptr;
}

const Bytes& ClrRuntime::StreamData(std::string_view name) const {
    static const Bytes empty;
    for (std::size_t index = 0; index < m_Streams.size(); ++index) {
        if (m_Streams[index].Name == name) {
            return m_StreamPayloads[index];
        }
    }
    return empty;
}

std::vector<std::string> ClrRuntime::ConsistencyIssues() const {
    std::vector<std::string> issues;
    if (m_Header.Size < ClrHeaderSize) {
        issues.push_back("clr header size is smaller than the PE32+ structure");
    }
    if (m_Metadata.empty()) {
        issues.push_back("clr image has no metadata");
    }
    if (IsStrongNameSigned() && m_Header.StrongNameSignature.Size < 32) {
        issues.push_back("strong name signature is too small");
    }
    if (FindStream("#~") == nullptr && FindStream("#-") == nullptr) {
        issues.push_back("clr metadata has no table stream");
    }
    return issues;
}

} // namespace wefe
