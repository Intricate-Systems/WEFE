#include "wefe/resources.hpp"

#include <algorithm>
#include <map>
#include <unordered_map>

#include "wefe/image.hpp"
#include "wefe/limits.hpp"
#include "wefe/text.hpp"

namespace wefe {

namespace {

inline constexpr std::size_t DirectoryHeaderSize = 16;
inline constexpr std::size_t DirectoryEntrySize = 8;
inline constexpr std::size_t DataEntrySize = 16;
inline constexpr std::uint32_t HighBit = 0x80000000u;

struct ParseContext {
    const PeImage& Image;
    Rva Base = 0;
    std::size_t Budget = limits::MaxResourceEntries;
    std::uint32_t Depth = 0;
};

void ParseDirectory(ParseContext& context, Rva directoryRva, ResourceEntry& node) {
    if (context.Budget == 0) {
        throw Error(ErrorCode::LimitExceeded, "resource entry count exceeds limit");
    }
    if (context.Depth > limits::MaxResourceDepth) {
        throw Error(ErrorCode::MalformedDirectory, "resource tree is nested too deeply");
    }

    const std::optional<ByteView> headerBytes = context.Image.TryReadRva(directoryRva, DirectoryHeaderSize);
    if (!headerBytes.has_value()) {
        throw Error(ErrorCode::MalformedDirectory, "resource directory header lies outside the image");
    }
    const Reader header(*headerBytes, "resource directory");
    const std::uint16_t namedCount = header.U16(12);
    const std::uint16_t idCount = header.U16(14);
    const std::uint32_t entryCount = static_cast<std::uint32_t>(namedCount) + idCount;
    if (entryCount > context.Budget) {
        throw Error(ErrorCode::LimitExceeded, "resource directory entry count exceeds limit");
    }

    const std::optional<ByteView> table =
        context.Image.TryReadRva(static_cast<Rva>(directoryRva + DirectoryHeaderSize),
                                 static_cast<std::uint64_t>(entryCount) * DirectoryEntrySize);
    if (!table.has_value()) {
        throw Error(ErrorCode::MalformedDirectory, "resource directory entries lie outside the image");
    }
    const Reader reader(*table, "resource directory entries");

    node.IsDirectory = true;
    node.Children.reserve(entryCount);

    for (std::uint32_t index = 0; index < entryCount; ++index) {
        ResourceEntry entry;
        const std::uint32_t nameField = reader.U32(index * DirectoryEntrySize);
        const std::uint32_t offsetField = reader.U32(index * DirectoryEntrySize + 4);

        if ((nameField & HighBit) != 0) {
            const Rva stringRva = static_cast<Rva>(context.Base + (nameField & 0x7FFFFFFF));
            const std::uint16_t length = context.Image.ReadU16Rva(stringRva);
            if (length == 0 || length > limits::MaxStringLength / 2) {
                throw Error(ErrorCode::MalformedDirectory, "resource name has an invalid length");
            }
            const std::optional<ByteView> text = context.Image.TryReadRva(
                static_cast<Rva>(stringRva + 2), static_cast<std::uint64_t>(length) * 2);
            if (!text.has_value()) {
                throw Error(ErrorCode::MalformedDirectory, "resource name lies outside the image");
            }
            const auto* units = reinterpret_cast<const std::uint16_t*>(text->data());
            entry.Id.Named = true;
            entry.Id.Name = Utf16ToUtf8(units, length);
        } else {
            entry.Id.Id = nameField;
        }

        const Rva target = static_cast<Rva>(context.Base + (offsetField & 0x7FFFFFFF));
        --context.Budget;

        if ((offsetField & HighBit) != 0) {
            ++context.Depth;
            ParseDirectory(context, target, entry);
            --context.Depth;
        } else {
            const std::optional<ByteView> dataEntry = context.Image.TryReadRva(target, DataEntrySize);
            if (!dataEntry.has_value()) {
                throw Error(ErrorCode::MalformedDirectory, "resource data entry lies outside the image");
            }
            const Reader data(*dataEntry, "resource data entry");
            entry.Data.DataRva = data.U32(0);
            entry.Data.Size = data.U32(4);
            entry.Data.CodePage = data.U32(8);
            entry.Data.Reserved = data.U32(12);
            if (entry.Data.Size > 0) {
                const std::optional<ByteView> payload =
                    context.Image.TryReadRva(entry.Data.DataRva, entry.Data.Size);
                if (payload.has_value()) {
                    entry.Data.Data.assign(payload->begin(), payload->end());
                } else {
                    // Keep the data entry metadata even when the payload is unreadable.
                    entry.Data.Data.clear();
                }
            }
        }

        node.Children.push_back(std::move(entry));
    }

    std::stable_sort(node.Children.begin(), node.Children.end(),
                     [](const ResourceEntry& left, const ResourceEntry& right) {
                         if (left.Id.Named != right.Id.Named) {
                             return left.Id.Named;
                         }
                         if (left.Id.Named) {
                             return left.Id.Name < right.Id.Name;
                         }
                         return left.Id.Id < right.Id.Id;
                     });
}

std::vector<std::uint16_t> ToUtf16Units(std::string_view text) {
    const std::u16string units = Utf8ToUtf16(text);
    std::vector<std::uint16_t> output;
    output.reserve(units.size());
    for (const char16_t unit : units) {
        output.push_back(static_cast<std::uint16_t>(unit));
    }
    return output;
}

} // namespace

std::string ResourceIdentifier::ToString() const {
    if (Named) {
        return Name;
    }
    return "#" + std::to_string(Id);
}

const ResourceEntry* ResourceEntry::Find(const ResourceIdentifier& id) const {
    for (const ResourceEntry& child : Children) {
        if (child.Id == id) {
            return &child;
        }
    }
    return nullptr;
}

ResourceEntry* ResourceEntry::Find(const ResourceIdentifier& id) {
    for (ResourceEntry& child : Children) {
        if (child.Id == id) {
            return &child;
        }
    }
    return nullptr;
}

Resources Resources::Parse(const PeImage& image) {
    Resources resources;
    const DataDirectory& directory = image.Directory(DirectoryIndex::Resource);
    if (!directory.Present()) {
        return resources;
    }
    resources.m_Status.Present = true;

    try {
        ParseContext context{image, directory.Address};
        ParseDirectory(context, directory.Address, resources.m_Root);
    } catch (const Error& error) {
        resources.m_Status.MarkUnparsed(std::string("resource tree: ") + error.what());
        return resources;
    }

    resources.m_Status.MarkParsed();
    return resources;
}

const ResourceEntry* Resources::Find(const ResourceIdentifier& type, const ResourceIdentifier& name,
                                     std::optional<std::uint32_t> language) const {
    const ResourceEntry* typeEntry = m_Root.Find(type);
    if (typeEntry == nullptr) {
        return nullptr;
    }
    const ResourceEntry* nameEntry = typeEntry->Find(name);
    if (nameEntry == nullptr) {
        return nullptr;
    }
    if (language.has_value()) {
        const ResourceEntry* languageEntry = nameEntry->Find(ResourceIdentifier::FromId(*language));
        if (languageEntry == nullptr) {
            return nullptr;
        }
        return languageEntry->IsDirectory ? nullptr : languageEntry;
    }
    for (const ResourceEntry& candidate : nameEntry->Children) {
        if (!candidate.IsDirectory) {
            return &candidate;
        }
    }
    return nullptr;
}

const ResourceEntry* Resources::Find(ResourceType type, ResourceIdentifier name,
                                     std::optional<std::uint32_t> language) const {
    return Find(ResourceIdentifier::FromId(static_cast<std::uint32_t>(type)), name, language);
}

ResourceEntry& Resources::Set(const ResourceIdentifier& type, const ResourceIdentifier& name,
                              std::uint32_t language, Bytes data) {
    m_Status.Present = true;
    m_Status.Parsed = true;
    m_Status.MarkModified();

    if (!m_Root.IsDirectory) {
        m_Root.IsDirectory = true;
    }

    const auto ensureChild = [](ResourceEntry& parent, const ResourceIdentifier& id) -> ResourceEntry& {
        if (ResourceEntry* existing = parent.Find(id)) {
            existing->IsDirectory = true;
            return *existing;
        }
        ResourceEntry child;
        child.Id = id;
        child.IsDirectory = true;
        parent.Children.push_back(std::move(child));
        std::stable_sort(parent.Children.begin(), parent.Children.end(),
                         [](const ResourceEntry& left, const ResourceEntry& right) {
                             if (left.Id.Named != right.Id.Named) {
                                 return left.Id.Named;
                             }
                             if (left.Id.Named) {
                                 return left.Id.Name < right.Id.Name;
                             }
                             return left.Id.Id < right.Id.Id;
                         });
        return *parent.Find(id);
    };

    ResourceEntry& typeEntry = ensureChild(m_Root, type);
    ResourceEntry& nameEntry = ensureChild(typeEntry, name);
    ResourceEntry& leaf = ensureChild(nameEntry, ResourceIdentifier::FromId(language));
    leaf.IsDirectory = false;
    leaf.Data.Data = std::move(data);
    leaf.Data.Size = static_cast<std::uint32_t>(leaf.Data.Data.size());
    leaf.Data.CodePage = 0;
    leaf.Data.Modified = true;
    return leaf;
}

ResourceEntry& Resources::Set(ResourceType type, std::uint32_t nameId, std::uint32_t language, Bytes data) {
    return Set(ResourceIdentifier::FromId(static_cast<std::uint32_t>(type)),
               ResourceIdentifier::FromId(nameId), language, std::move(data));
}

bool Resources::Remove(const ResourceIdentifier& type, const ResourceIdentifier& name,
                       std::optional<std::uint32_t> language) {
    ResourceEntry* typeEntry = m_Root.Find(type);
    if (typeEntry == nullptr) {
        return false;
    }
    ResourceEntry* nameEntry = typeEntry->Find(name);
    if (nameEntry == nullptr) {
        return false;
    }

    const auto eraseFrom = [](ResourceEntry& parent, const ResourceIdentifier& id) {
        const auto iterator = std::find_if(parent.Children.begin(), parent.Children.end(),
                                           [&id](const ResourceEntry& child) { return child.Id == id; });
        if (iterator == parent.Children.end()) {
            return false;
        }
        parent.Children.erase(iterator);
        return true;
    };

    bool removed = false;
    if (language.has_value()) {
        removed = eraseFrom(*nameEntry, ResourceIdentifier::FromId(*language));
        if (nameEntry->Children.empty()) {
            eraseFrom(*typeEntry, name);
        }
    } else {
        removed = !nameEntry->Children.empty();
        eraseFrom(*typeEntry, name);
    }

    if (removed) {
        m_Status.Present = true;
        m_Status.Parsed = true;
        m_Status.MarkModified();
    }
    return removed;
}

void Resources::Enumerate(const std::function<void(const std::vector<ResourceIdentifier>&,
                                                   const ResourceDataEntry&)>& visitor) const {
    std::vector<ResourceIdentifier> path;
    const std::function<void(const ResourceEntry&)> walk = [&](const ResourceEntry& node) {
        for (const ResourceEntry& child : node.Children) {
            path.push_back(child.Id);
            if (child.IsDirectory) {
                walk(child);
            } else {
                visitor(path, child.Data);
            }
            path.pop_back();
        }
    };
    if (m_Root.IsDirectory) {
        walk(m_Root);
    }
}

std::vector<std::string> Resources::ConsistencyIssues() const {
    std::vector<std::string> issues;
    std::size_t leaves = 0;
    const std::function<void(const ResourceEntry&, int)> walk = [&](const ResourceEntry& node, int depth) {
        if (depth > static_cast<int>(limits::MaxResourceDepth)) {
            issues.push_back("resource tree is nested too deeply");
            return;
        }
        if (node.Children.empty()) {
            issues.push_back("resource directory with no children");
        }
        for (const ResourceEntry& child : node.Children) {
            if (child.IsDirectory) {
                walk(child, depth + 1);
            } else {
                ++leaves;
                if (child.Data.Size != child.Data.Data.size() && !child.Data.Modified) {
                    issues.push_back("resource payload size does not match its data entry");
                }
            }
        }
    };
    if (m_Root.IsDirectory) {
        walk(m_Root, 0);
    }
    if (leaves == 0 && m_Status.Present) {
        issues.push_back("resource directory contains no leaves");
    }
    return issues;
}

DirectoryBlob Resources::Serialize() const {
    DirectoryBlob blob;

    struct DirectoryLayout {
        const ResourceEntry* Node = nullptr;
        std::size_t TableOffset = 0;
    };

    std::vector<DirectoryLayout> directories;
    std::vector<std::pair<const ResourceEntry*, std::size_t>> dataEntries;

    std::function<void(const ResourceEntry&)> assignDirectories = [&](const ResourceEntry& node) {
        DirectoryLayout layout;
        layout.Node = &node;
        layout.TableOffset = blob.Data.size();
        directories.push_back(layout);
        blob.Data.resize(blob.Data.size() + DirectoryHeaderSize + node.Children.size() * DirectoryEntrySize, 0);
        for (const ResourceEntry& child : node.Children) {
            if (child.IsDirectory) {
                assignDirectories(child);
            }
        }
    };
    assignDirectories(m_Root);

    // Allocate one data entry record per leaf, after all directory tables.
    std::function<void(const ResourceEntry&)> assignData = [&](const ResourceEntry& node) {
        for (const ResourceEntry& child : node.Children) {
            if (child.IsDirectory) {
                assignData(child);
            } else {
                dataEntries.emplace_back(&child, blob.Data.size());
                blob.Data.resize(blob.Data.size() + DataEntrySize, 0);
            }
        }
    };
    assignData(m_Root);

    // Named identifiers are stored as UTF-16 strings; record their offsets.
    std::unordered_map<const ResourceEntry*, std::uint32_t> stringOffsets;
    std::function<void(const ResourceEntry&)> assignStrings = [&](const ResourceEntry& node) {
        for (const ResourceEntry& child : node.Children) {
            if (child.Id.Named) {
                const std::vector<std::uint16_t> units = ToUtf16Units(child.Id.Name);
                const std::size_t offset = blob.Data.size();
                blob.AppendU16(static_cast<std::uint16_t>(units.size()));
                for (const std::uint16_t unit : units) {
                    blob.AppendU16(unit);
                }
                blob.AppendU16(0);
                stringOffsets[&child] = static_cast<std::uint32_t>(offset);
            }
            if (child.IsDirectory) {
                assignStrings(child);
            }
        }
    };
    assignStrings(m_Root);
    blob.AlignTo(4);

    std::unordered_map<const ResourceEntry*, std::uint32_t> dataOffsets;
    for (const auto& [node, recordOffset] : dataEntries) {
        blob.AlignTo(4);
        const std::size_t payloadOffset = blob.Data.size();
        blob.AppendBytes(AsBytes(node->Data.Data));
        dataOffsets[node] = static_cast<std::uint32_t>(payloadOffset);
        blob.PutU32(recordOffset + 0, static_cast<std::uint32_t>(payloadOffset));
        blob.AddRvaPatch(recordOffset + 0);
        blob.PutU32(recordOffset + 4, static_cast<std::uint32_t>(node->Data.Data.size()));
        blob.PutU32(recordOffset + 8, node->Data.CodePage);
        blob.PutU32(recordOffset + 12, node->Data.Reserved);
    }

    // Emit each directory table.
    for (const DirectoryLayout& layout : directories) {
        const ResourceEntry& node = *layout.Node;
        const std::size_t offset = layout.TableOffset;
        blob.PutU32(offset + 0, 0);
        blob.PutU32(offset + 4, 0);
        blob.PutU16(offset + 8, 0);
        blob.PutU16(offset + 10, 0);
        std::uint16_t named = 0;
        std::uint16_t ids = 0;
        for (const ResourceEntry& child : node.Children) {
            if (child.Id.Named) {
                ++named;
            } else {
                ++ids;
            }
        }
        blob.PutU16(offset + 12, named);
        blob.PutU16(offset + 14, ids);

        for (std::size_t index = 0; index < node.Children.size(); ++index) {
            const ResourceEntry& child = node.Children[index];
            const std::size_t entryOffset = offset + DirectoryHeaderSize + index * DirectoryEntrySize;
            // Resource identifiers and targets are offsets from the resource directory base, which
            // is exactly the blob start, so they are already final after Rebase.
            if (child.Id.Named) {
                const auto stringOffset = stringOffsets.find(&child);
                const std::uint32_t value =
                    stringOffset == stringOffsets.end() ? 0 : stringOffset->second;
                blob.PutU32(entryOffset, value | HighBit);
            } else {
                blob.PutU32(entryOffset, child.Id.Id);
            }

            if (child.IsDirectory) {
                const auto childLayout = std::find_if(directories.begin(), directories.end(),
                                                      [&child](const DirectoryLayout& candidate) {
                                                          return candidate.Node == &child;
                                                      });
                if (childLayout == directories.end()) {
                    throw Error(ErrorCode::InternalFailure, "resource directory layout is inconsistent");
                }
                blob.PutU32(entryOffset + 4,
                            static_cast<std::uint32_t>(childLayout->TableOffset) | HighBit);
            } else {
                const auto record = std::find_if(dataEntries.begin(), dataEntries.end(),
                                                 [&child](const auto& candidate) {
                                                     return candidate.first == &child;
                                                 });
                if (record == dataEntries.end()) {
                    throw Error(ErrorCode::InternalFailure, "resource data layout is inconsistent");
                }
                blob.PutU32(entryOffset + 4, static_cast<std::uint32_t>(record->second));
            }
        }
    }
    (void)dataOffsets;

    return blob;
}

} // namespace wefe
