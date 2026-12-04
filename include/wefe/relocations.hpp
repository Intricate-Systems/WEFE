#pragma once

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include "wefe/directories.hpp"
#include "wefe/types.hpp"

namespace wefe {

class PeImage;

struct RelocationEntry {
    Rva Address = 0;
    RelocationType Type = RelocationType::Dir64;
    std::uint16_t RawType = 0;

    friend bool operator==(const RelocationEntry&, const RelocationEntry&) = default;
};

class Relocations {
public:
    Relocations() = default;

    [[nodiscard]] static Relocations Parse(const PeImage& image);

    [[nodiscard]] const DirectoryStatus& Status() const noexcept { return m_Status; }

    [[nodiscard]] bool Present() const noexcept { return m_Status.Present; }

    [[nodiscard]] bool Parsed() const noexcept { return m_Status.Parsed; }

    [[nodiscard]] bool Modified() const noexcept { return m_Status.Modified; }

    [[nodiscard]] const std::string& Warning() const noexcept { return m_Status.Warning; }

    // Entries are kept blocked by 4 KiB page, matching the on-disk representation.
    [[nodiscard]] const std::vector<RelocationEntry>& Entries() const noexcept { return m_Entries; }

    [[nodiscard]] std::size_t Count() const noexcept { return m_Entries.size(); }

    [[nodiscard]] std::size_t BlockCount() const noexcept;

    [[nodiscard]] const RelocationEntry* Find(Rva address) const;

    void Add(Rva address, RelocationType type = RelocationType::Dir64);

    bool Remove(Rva address);

    void RemoveAll();

    void Clear();

    // Applies the relocation to an in-memory image buffer for the given delta.
    [[nodiscard]] std::vector<std::string> Apply(Bytes& image, Va imageBase, Va newBase) const;

    [[nodiscard]] std::vector<std::string> ConsistencyIssues() const;

    [[nodiscard]] DirectoryBlob Serialize() const;

private:
    void SortEntries();

    DirectoryStatus m_Status;
    std::vector<RelocationEntry> m_Entries;
};

} // namespace wefe
