#pragma once

#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "wefe/directories.hpp"
#include "wefe/types.hpp"

namespace wefe {

class PeImage;

struct ResourceIdentifier {
    bool Named = false;
    std::string Name;
    std::uint32_t Id = 0;

    [[nodiscard]] static ResourceIdentifier FromId(std::uint32_t id) {
        ResourceIdentifier identifier;
        identifier.Id = id;
        return identifier;
    }

    [[nodiscard]] static ResourceIdentifier FromName(std::string name) {
        ResourceIdentifier identifier;
        identifier.Named = true;
        identifier.Name = std::move(name);
        return identifier;
    }

    [[nodiscard]] std::string ToString() const;

    friend bool operator==(const ResourceIdentifier&, const ResourceIdentifier&) = default;
};

struct ResourceDataEntry {
    Rva DataRva = 0;
    std::uint32_t Size = 0;
    std::uint32_t CodePage = 0;
    std::uint32_t Reserved = 0;

    // Parsed payload. Always populated on parse; used when the tree is rebuilt.
    Bytes Data;
    bool Modified = false;

    friend bool operator==(const ResourceDataEntry&, const ResourceDataEntry&) = default;
};

struct ResourceEntry {
    ResourceIdentifier Id;
    bool IsDirectory = false;
    std::vector<ResourceEntry> Children;
    ResourceDataEntry Data;

    [[nodiscard]] const ResourceEntry* Find(const ResourceIdentifier& id) const;

    ResourceEntry* Find(const ResourceIdentifier& id);
};

enum class ResourceLanguage : std::uint32_t {
    Neutral = 0,
    EnglishUs = 0x0409,
    EnglishUk = 0x0809,
};

class Resources {
public:
    Resources() = default;

    [[nodiscard]] static Resources Parse(const PeImage& image);

    [[nodiscard]] const DirectoryStatus& Status() const noexcept { return m_Status; }

    [[nodiscard]] bool Present() const noexcept { return m_Status.Present; }

    [[nodiscard]] bool Parsed() const noexcept { return m_Status.Parsed; }

    [[nodiscard]] bool Modified() const noexcept { return m_Status.Modified; }

    [[nodiscard]] const std::string& Warning() const noexcept { return m_Status.Warning; }

    [[nodiscard]] const ResourceEntry& Root() const noexcept { return m_Root; }

    [[nodiscard]] ResourceEntry& Root() noexcept {
        m_Status.MarkModified();
        m_Status.Present = true;
        m_Status.Parsed = true;
        return m_Root;
    }

    // Locates a leaf resource by type/name/language. When language is omitted, the first leaf is
    // returned, which matches how a single-language image is normally authored.
    [[nodiscard]] const ResourceEntry* Find(const ResourceIdentifier& type, const ResourceIdentifier& name,
                                            std::optional<std::uint32_t> language = std::nullopt) const;

    [[nodiscard]] const ResourceEntry* Find(ResourceType type, ResourceIdentifier name,
                                            std::optional<std::uint32_t> language = std::nullopt) const;

    // Adds or replaces a leaf resource and returns it.
    ResourceEntry& Set(const ResourceIdentifier& type, const ResourceIdentifier& name,
                       std::uint32_t language, Bytes data);

    ResourceEntry& Set(ResourceType type, std::uint32_t nameId, std::uint32_t language, Bytes data);

    bool Remove(const ResourceIdentifier& type, const ResourceIdentifier& name,
                std::optional<std::uint32_t> language = std::nullopt);

    // Enumerates every leaf with its three-level path.
    void Enumerate(const std::function<void(const std::vector<ResourceIdentifier>&,
                                            const ResourceDataEntry&)>& visitor) const;

    [[nodiscard]] DirectoryBlob Serialize() const;

    [[nodiscard]] std::vector<std::string> ConsistencyIssues() const;

private:
    DirectoryStatus m_Status;
    ResourceEntry m_Root;
};

} // namespace wefe
