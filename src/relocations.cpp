#include "wefe/relocations.hpp"

#include <algorithm>
#include <unordered_map>

#include "wefe/image.hpp"
#include "wefe/limits.hpp"
#include "wefe/text.hpp"

namespace wefe {

namespace {

inline constexpr std::size_t BlockHeaderSize = 8;

} // namespace

Relocations Relocations::Parse(const PeImage& image) {
    Relocations relocations;
    const DataDirectory& directory = image.Directory(DirectoryIndex::BaseRelocation);
    if (!directory.Present()) {
        return relocations;
    }
    relocations.m_Status.Present = true;

    std::uint64_t offset = 0;
    std::size_t blocks = 0;
    while (offset + BlockHeaderSize <= directory.Size) {
        if (++blocks > limits::MaxRelocationBlocks) {
            relocations.m_Status.Warning = "base relocation block count exceeds limit";
            break;
        }
        const Rva rva = static_cast<Rva>(directory.Address + offset);
        const std::optional<ByteView> header = image.TryReadRva(rva, BlockHeaderSize);
        if (!header.has_value()) {
            relocations.m_Status.Warning = "base relocation block header lies outside the image";
            break;
        }
        const Reader reader(*header, "base relocation block");
        const Rva pageRva = reader.U32(0);
        const std::uint32_t blockSize = reader.U32(4);
        if (blockSize < BlockHeaderSize) {
            relocations.m_Status.Warning = "base relocation block has an invalid size";
            break;
        }
        if (offset + blockSize > directory.Size) {
            relocations.m_Status.Warning = "base relocation block extends past the directory";
        }

        const std::uint32_t entryCount = (blockSize - BlockHeaderSize) / 2;
        const std::optional<ByteView> entries =
            image.TryReadRva(static_cast<Rva>(rva + BlockHeaderSize),
                             static_cast<std::uint64_t>(entryCount) * 2);
        if (!entries.has_value()) {
            relocations.m_Status.Warning = "base relocation entries lie outside the image";
            break;
        }
        const Reader entryReader(*entries, "base relocation entries");
        for (std::uint32_t index = 0; index < entryCount; ++index) {
            const std::uint16_t raw = entryReader.U16(index * 2);
            if (raw == 0) {
                continue; // padding entry used to keep blocks 32-bit aligned
            }
            RelocationEntry entry;
            entry.RawType = static_cast<std::uint16_t>(raw >> 12);
            entry.Type = static_cast<RelocationType>(entry.RawType);
            entry.Address = static_cast<Rva>(pageRva + (raw & 0x0FFF));
            relocations.m_Entries.push_back(entry);
        }

        if (relocations.m_Entries.size() > limits::MaxRelocationEntries) {
            relocations.m_Status.Warning = "base relocation entry count exceeds limit";
            break;
        }
        offset += blockSize;
        if (blockSize == BlockHeaderSize) {
            // Empty blocks are legal but must not stall the walk.
            continue;
        }
    }

    relocations.m_Status.MarkParsed();
    return relocations;
}

std::size_t Relocations::BlockCount() const noexcept {
    std::size_t blocks = 0;
    Rva current = 0xFFFFFFFF;
    for (const RelocationEntry& entry : m_Entries) {
        const Rva page = entry.Address & 0xFFFFF000u;
        if (page != current) {
            current = page;
            ++blocks;
        }
    }
    return blocks;
}

const RelocationEntry* Relocations::Find(Rva address) const {
    for (const RelocationEntry& entry : m_Entries) {
        if (entry.Address == address) {
            return &entry;
        }
    }
    return nullptr;
}

void Relocations::SortEntries() {
    std::stable_sort(m_Entries.begin(), m_Entries.end(), [](const RelocationEntry& left,
                                                           const RelocationEntry& right) {
        if ((left.Address & 0xFFFFF000u) != (right.Address & 0xFFFFF000u)) {
            return (left.Address & 0xFFFFF000u) < (right.Address & 0xFFFFF000u);
        }
        return left.Address < right.Address;
    });
}

void Relocations::Add(Rva address, RelocationType type) {
    for (RelocationEntry& entry : m_Entries) {
        if (entry.Address == address) {
            entry.Type = type;
            entry.RawType = static_cast<std::uint16_t>(type);
            m_Status.Present = true;
            m_Status.Parsed = true;
            m_Status.MarkModified();
            return;
        }
    }
    RelocationEntry entry;
    entry.Address = address;
    entry.Type = type;
    entry.RawType = static_cast<std::uint16_t>(type);
    m_Entries.push_back(entry);
    SortEntries();
    m_Status.Present = true;
    m_Status.Parsed = true;
    m_Status.MarkModified();
}

bool Relocations::Remove(Rva address) {
    const auto iterator = std::find_if(m_Entries.begin(), m_Entries.end(),
                                       [address](const RelocationEntry& entry) {
                                           return entry.Address == address;
                                       });
    if (iterator == m_Entries.end()) {
        return false;
    }
    m_Entries.erase(iterator);
    m_Status.Present = true;
    m_Status.Parsed = true;
    m_Status.MarkModified();
    return true;
}

void Relocations::RemoveAll() { m_Entries.clear(); }

void Relocations::Clear() {
    m_Entries.clear();
    m_Status.Present = true;
    m_Status.Parsed = true;
    m_Status.MarkModified();
}

std::vector<std::string> Relocations::Apply(Bytes& image, Va imageBase, Va newBase) const {
    std::vector<std::string> notes;
    const Va delta = newBase - imageBase;
    if (delta == 0) {
        return notes;
    }

    const Reader reader(AsBytes(image), "image buffer");
    Writer writer(image);
    for (const RelocationEntry& entry : m_Entries) {
        const std::uint64_t offset = entry.Address;
        switch (entry.Type) {
        case RelocationType::Absolute:
            break;
        case RelocationType::High: {
            if (!reader.InRange(offset, 2)) {
                notes.push_back("relocation at rva 0x" + Hex(entry.Address) + " is outside the buffer");
                break;
            }
            writer.PutU16(offset, static_cast<std::uint16_t>(reader.U16(offset) + (delta >> 16)));
            break;
        }
        case RelocationType::Low: {
            if (!reader.InRange(offset, 2)) {
                notes.push_back("relocation at rva 0x" + Hex(entry.Address) + " is outside the buffer");
                break;
            }
            writer.PutU16(offset, static_cast<std::uint16_t>(reader.U16(offset) + delta));
            break;
        }
        case RelocationType::HighAdj: {
            if (!reader.InRange(offset, 2)) {
                notes.push_back("relocation at rva 0x" + Hex(entry.Address) + " is outside the buffer");
                break;
            }
            const std::int64_t value = static_cast<std::int64_t>(reader.U16(offset) << 16);
            const std::int64_t adjusted = value + static_cast<std::int64_t>(delta) + 0x8000;
            writer.PutU16(offset, static_cast<std::uint16_t>(adjusted >> 16));
            break;
        }
        case RelocationType::HighLow: {
            if (!reader.InRange(offset, 4)) {
                notes.push_back("relocation at rva 0x" + Hex(entry.Address) + " is outside the buffer");
                break;
            }
            writer.PutU32(offset, static_cast<std::uint32_t>(reader.U32(offset) + delta));
            break;
        }
        case RelocationType::Dir64: {
            if (!reader.InRange(offset, 8)) {
                notes.push_back("relocation at rva 0x" + Hex(entry.Address) + " is outside the buffer");
                break;
            }
            writer.PutU64(offset, reader.U64(offset) + delta);
            break;
        }
        default:
            notes.push_back("relocation type " + std::to_string(entry.RawType) + " at rva 0x" +
                            Hex(entry.Address) + " is not applied");
            break;
        }
    }
    return notes;
}

std::vector<std::string> Relocations::ConsistencyIssues() const {
    std::vector<std::string> issues;
    std::unordered_map<Rva, std::size_t> seen;
    Rva lastPage = 0;
    bool firstEntry = true;
    for (const RelocationEntry& entry : m_Entries) {
        const Rva page = entry.Address & 0xFFFFF000u;
        if (!firstEntry && page < lastPage) {
            issues.push_back("relocation entries are not sorted by page");
        }
        lastPage = page;
        firstEntry = false;
        if (++seen[entry.Address] == 2) {
            issues.push_back("duplicate relocation at rva 0x" + Hex(entry.Address));
        }
        if (entry.Type == RelocationType::HighAdj && entry.RawType != 4) {
            issues.push_back("highadj relocation with unexpected raw type");
        }
    }
    return issues;
}

DirectoryBlob Relocations::Serialize() const {
    DirectoryBlob blob;

    struct Block {
        Rva Page = 0;
        std::vector<std::uint16_t> Entries;
    };
    std::vector<Block> blocks;
    for (const RelocationEntry& entry : m_Entries) {
        if (entry.Type == RelocationType::Absolute) {
            continue;
        }
        const Rva page = entry.Address & 0xFFFFF000u;
        if (blocks.empty() || blocks.back().Page != page) {
            blocks.push_back(Block{page, {}});
        }
        const std::uint16_t offset = static_cast<std::uint16_t>(entry.Address & 0x0FFF);
        const std::uint16_t value = static_cast<std::uint16_t>(
            (static_cast<std::uint16_t>(entry.Type) << 12) | offset);
        blocks.back().Entries.push_back(value);
    }

    for (const Block& block : blocks) {
        if (block.Entries.empty()) {
            continue;
        }
        // Blocks are 4-byte aligned; a trailing ABSOLUTE entry pads odd counts.
        std::size_t index = 0;
        while (index < block.Entries.size()) {
            const std::size_t remaining = block.Entries.size() - index;
            const std::size_t count = remaining > 0x1FFE ? 0x1FFE : remaining;
            const std::size_t size = BlockHeaderSize + count * 2 + (count % 2 != 0 ? 2 : 0);
            blob.AppendU32(block.Page);
            blob.AppendU32(static_cast<std::uint32_t>(size));
            for (std::size_t entryIndex = 0; entryIndex < count; ++entryIndex) {
                blob.AppendU16(block.Entries[index + entryIndex]);
            }
            if (count % 2 != 0) {
                blob.AppendU16(0);
            }
            index += count;
        }
    }

    return blob;
}

} // namespace wefe
