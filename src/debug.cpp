#include "wefe/debug.hpp"

#include <algorithm>
#include <cstring>

#include "wefe/image.hpp"
#include "wefe/limits.hpp"
#include "wefe/text.hpp"

namespace wefe {

namespace {

inline constexpr std::size_t DebugEntrySize = 28;

std::string FormatGuid(const Bytes& guid) {
    if (guid.size() < 16) {
        return {};
    }
    const auto* bytes = guid.data();
    // GUID layout: Data1 (4 bytes LE), Data2 (2 LE), Data3 (2 LE), Data4 (8 bytes).
    return "{" + Hex(Reader(ByteView(bytes, 4), "guid").U32(0), 8) + "-" +
           Hex(Reader(ByteView(bytes + 4, 2), "guid").U16(0), 4) + "-" +
           Hex(Reader(ByteView(bytes + 6, 2), "guid").U16(0), 4) + "-" +
           Hex(bytes[8], 2) + Hex(bytes[9], 2) + "-" + Hex(bytes[10], 2) + Hex(bytes[11], 2) +
           Hex(bytes[12], 2) + Hex(bytes[13], 2) + Hex(bytes[14], 2) + Hex(bytes[15], 2) + "}";
}

void ParseCodeView(DebugEntry& entry, const Reader& reader) {
    if (reader.Size() < 4) {
        return;
    }
    const std::string signature = reader.FixedString(0, 4);
    entry.CodeViewSignature = signature;
    if (signature == "RSDS") {
        if (reader.Size() < 24) {
            return;
        }
        entry.Guid.assign(reader.Data().begin() + 4, reader.Data().begin() + 20);
        entry.Age = reader.U32(20);
        entry.PdbPath = reader.CString(24, limits::MaxStringLength);
    } else if (signature == "NB10") {
        if (reader.Size() < 16) {
            return;
        }
        entry.PdbSignature = reader.U32(8);
        entry.Age = reader.U32(12);
        entry.PdbPath = reader.CString(16, limits::MaxStringLength);
    }
}

void ParsePogo(DebugEntry& entry, const Reader& reader) {
    if (reader.Size() < 4 || reader.FixedString(0, 4) != "LTCG") {
        return;
    }
    std::uint64_t offset = 4;
    while (offset + 8 <= reader.Size()) {
        PogoEntry pogo;
        pogo.Rva = reader.U32(offset);
        pogo.Size = reader.U32(offset + 4);
        offset += 8;
        if (offset >= reader.Size()) {
            break;
        }
        const std::uint8_t nameLength = reader.U8(offset);
        ++offset;
        if (nameLength == 0 || offset + nameLength > reader.Size()) {
            break;
        }
        pogo.Name = reader.FixedString(offset, nameLength);
        offset += nameLength;
        offset = static_cast<std::uint64_t>(AlignUp<std::uint64_t>(offset, 4));
        entry.PogoEntries.push_back(std::move(pogo));
        if (entry.PogoEntries.size() > limits::MaxGenericElements) {
            break;
        }
    }
}

void ParsePdbChecksum(DebugEntry& entry, const Reader& reader) {
    if (reader.Size() < 4) {
        return;
    }
    const std::string algorithm = reader.CString(0, 32);
    const std::size_t nameLength = algorithm.size() + 1;
    if (nameLength < reader.Size()) {
        entry.ChecksumAlgorithm = algorithm;
        entry.Checksum.assign(reader.Data().begin() + static_cast<std::ptrdiff_t>(nameLength),
                              reader.Data().end());
    }
}

} // namespace

std::string DebugEntry::GuidString() const { return FormatGuid(Guid); }

DebugDirectory DebugDirectory::Parse(const PeImage& image) {
    DebugDirectory directory;
    const DataDirectory& entry = image.Directory(DirectoryIndex::Debug);
    if (!entry.Present()) {
        return directory;
    }
    directory.m_Status.Present = true;

    const std::size_t count = entry.Size / DebugEntrySize;
    if (count > limits::MaxDebugEntries) {
        directory.m_Status.MarkUnparsed("debug entry count exceeds limit");
        return directory;
    }
    if (count == 0) {
        directory.m_Status.MarkParsed();
        return directory;
    }

    const std::optional<ByteView> table =
        image.TryReadRva(entry.Address, static_cast<std::uint64_t>(count) * DebugEntrySize);
    if (!table.has_value()) {
        directory.m_Status.MarkUnparsed("debug directory lies outside the image");
        return directory;
    }

    const Reader reader(*table, "debug directory");
    directory.m_Entries.reserve(count);
    for (std::size_t index = 0; index < count; ++index) {
        const std::size_t offset = index * DebugEntrySize;
        DebugEntry debug;
        debug.Characteristics = reader.U32(offset);
        debug.TimeDateStamp = reader.U32(offset + 4);
        debug.MajorVersion = reader.U16(offset + 8);
        debug.MinorVersion = reader.U16(offset + 10);
        debug.Type = static_cast<DebugType>(reader.U32(offset + 12));
        debug.SizeOfData = reader.U32(offset + 16);
        debug.AddressOfRawData = reader.U32(offset + 20);
        debug.PointerToRawData = reader.U32(offset + 24);

        if (debug.SizeOfData > 0 && debug.AddressOfRawData != 0) {
            const std::optional<ByteView> payload =
                image.TryReadRva(debug.AddressOfRawData, debug.SizeOfData);
            if (payload.has_value()) {
                debug.RawData.assign(payload->begin(), payload->end());
                const Reader payloadReader(AsBytes(debug.RawData), "debug payload");
                switch (debug.Type) {
                case DebugType::CodeView:
                    ParseCodeView(debug, payloadReader);
                    break;
                case DebugType::Pogo:
                case DebugType::Spgo:
                    ParsePogo(debug, payloadReader);
                    break;
                case DebugType::PdbChecksum:
                    ParsePdbChecksum(debug, payloadReader);
                    break;
                default:
                    break;
                }
            } else {
                directory.m_Status.Warning = "debug payload lies outside the image";
            }
        }

        directory.m_Entries.push_back(std::move(debug));
    }

    directory.m_Status.MarkParsed();
    return directory;
}

const DebugEntry* DebugDirectory::FindCodeView() const { return FindType(DebugType::CodeView); }

const DebugEntry* DebugDirectory::FindType(DebugType type) const {
    for (const DebugEntry& entry : m_Entries) {
        if (entry.Type == type) {
            return &entry;
        }
    }
    return nullptr;
}

bool DebugDirectory::SetPdbPath(std::size_t index, std::string path) {
    if (index >= m_Entries.size()) {
        return false;
    }
    DebugEntry& entry = m_Entries[index];
    if (!entry.IsCodeView()) {
        return false;
    }
    entry.PdbPath = std::move(path);
    MarkModified();
    return true;
}

DebugEntry& DebugDirectory::SetPdbPath(std::string path, Bytes guid, std::uint32_t age) {
    for (DebugEntry& entry : m_Entries) {
        if (entry.IsCodeView()) {
            entry.PdbPath = std::move(path);
            if (!guid.empty()) {
                entry.Guid = std::move(guid);
            }
            entry.Age = age;
            entry.CodeViewSignature = "RSDS";
            MarkModified();
            return entry;
        }
    }

    DebugEntry entry;
    entry.Type = DebugType::CodeView;
    entry.CodeViewSignature = "RSDS";
    entry.PdbPath = std::move(path);
    entry.Guid = std::move(guid);
    entry.Age = age;
    m_Entries.push_back(std::move(entry));
    MarkModified();
    return m_Entries.back();
}

DebugEntry& DebugDirectory::Add(DebugEntry entry) {
    m_Entries.push_back(std::move(entry));
    MarkModified();
    return m_Entries.back();
}

bool DebugDirectory::Remove(std::size_t index) {
    if (index >= m_Entries.size()) {
        return false;
    }
    m_Entries.erase(m_Entries.begin() + static_cast<std::ptrdiff_t>(index));
    MarkModified();
    return true;
}

void DebugDirectory::MarkModified() {
    m_Status.Present = true;
    m_Status.Parsed = true;
    m_Status.MarkModified();
}

std::vector<std::string> DebugDirectory::ConsistencyIssues() const {
    std::vector<std::string> issues;
    std::size_t codeViewCount = 0;
    for (const DebugEntry& entry : m_Entries) {
        if (entry.Type == DebugType::CodeView) {
            ++codeViewCount;
            if (entry.PdbPath.empty()) {
                issues.push_back("codeview entry has no pdb path");
            }
            if (entry.CodeViewSignature == "RSDS" && entry.Guid.size() != 16) {
                issues.push_back("rsds entry has a malformed guid");
            }
        }
        if (entry.SizeOfData > 0 && entry.AddressOfRawData == 0) {
            issues.push_back("debug entry has payload size but no rva");
        }
    }
    if (codeViewCount > 1) {
        issues.push_back("multiple codeview entries present");
    }
    return issues;
}

DirectoryBlob DebugDirectory::Serialize() const {
    DirectoryBlob blob;
    blob.Data.resize(m_Entries.size() * DebugEntrySize, 0);

    for (std::size_t index = 0; index < m_Entries.size(); ++index) {
        const DebugEntry& entry = m_Entries[index];
        Bytes payload = entry.RawData;

        if (entry.Type == DebugType::CodeView) {
            payload.clear();
            if (entry.CodeViewSignature == "NB10") {
                payload.resize(16, 0);
                std::memcpy(payload.data(), "NB10", 4);
                Writer writer(payload);
                writer.PutU32(8, entry.PdbSignature);
                writer.PutU32(12, entry.Age);
            } else {
                payload.resize(24, 0);
                std::memcpy(payload.data(), "RSDS", 4);
                if (entry.Guid.size() == 16) {
                    std::memcpy(payload.data() + 4, entry.Guid.data(), 16);
                }
                Writer writer(payload);
                writer.PutU32(20, entry.Age);
            }
            payload.insert(payload.end(), entry.PdbPath.begin(), entry.PdbPath.end());
            payload.push_back(0);
        }

        const std::size_t offset = index * DebugEntrySize;
        blob.PutU32(offset + 0, entry.Characteristics);
        blob.PutU32(offset + 4, entry.TimeDateStamp);
        blob.PutU16(offset + 8, entry.MajorVersion);
        blob.PutU16(offset + 10, entry.MinorVersion);
        blob.PutU32(offset + 12, static_cast<std::uint32_t>(entry.Type));
        blob.PutU32(offset + 16, static_cast<std::uint32_t>(payload.size()));
        if (!payload.empty()) {
            const std::uint64_t payloadOffset = blob.AppendBytes(AsBytes(payload));
            blob.PutU32(offset + 20, static_cast<std::uint32_t>(payloadOffset));
            blob.AddRvaPatch(offset + 20);
            blob.PutU32(offset + 24, static_cast<std::uint32_t>(payloadOffset));
            blob.AddFileOffsetPatch(offset + 24);
        }
    }

    return blob;
}

} // namespace wefe
