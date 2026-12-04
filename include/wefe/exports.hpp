#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "wefe/directories.hpp"
#include "wefe/types.hpp"

namespace wefe {

class PeImage;

struct ExportSymbol {
    std::string Name;
    std::uint32_t Ordinal = 0;
    Rva Address = 0;
    bool Forwarder = false;
    std::string ForwarderName;

    // True when the symbol was added through the modification API and has no on-disk name entry yet.
    bool Added = false;

    friend bool operator==(const ExportSymbol&, const ExportSymbol&) = default;
};

class Exports {
public:
    Exports() = default;

    [[nodiscard]] static Exports Parse(const PeImage& image);

    [[nodiscard]] const DirectoryStatus& Status() const noexcept { return m_Status; }

    [[nodiscard]] bool Present() const noexcept { return m_Status.Present; }

    [[nodiscard]] bool Parsed() const noexcept { return m_Status.Parsed; }

    [[nodiscard]] bool Modified() const noexcept { return m_Status.Modified; }

    [[nodiscard]] const std::string& Warning() const noexcept { return m_Status.Warning; }

    [[nodiscard]] const std::string& ModuleName() const noexcept { return m_ModuleName; }

    void SetModuleName(std::string name);

    [[nodiscard]] std::uint32_t TimeDateStamp() const noexcept { return m_TimeDateStamp; }

    void SetTimeDateStamp(std::uint32_t value) noexcept { m_TimeDateStamp = value; }

    [[nodiscard]] std::uint32_t OrdinalBase() const noexcept { return m_OrdinalBase; }

    [[nodiscard]] std::uint16_t MajorVersion() const noexcept { return m_MajorVersion; }

    [[nodiscard]] std::uint16_t MinorVersion() const noexcept { return m_MinorVersion; }

    [[nodiscard]] const std::vector<ExportSymbol>& Symbols() const noexcept { return m_Symbols; }

    [[nodiscard]] std::size_t Count() const noexcept { return m_Symbols.size(); }

    [[nodiscard]] const ExportSymbol* Find(std::string_view name) const;

    [[nodiscard]] const ExportSymbol* FindByOrdinal(std::uint32_t ordinal) const;

    // Adds or updates an exported symbol. Returns the (possibly existing) symbol.
    ExportSymbol& Add(std::string name, Rva address);

    ExportSymbol& AddForwarder(std::string name, std::string forwarder);

    bool Remove(std::string_view name);

    bool SetAddress(std::string_view name, Rva address);

    // EAT/name table/ordinal table consistency check.
    [[nodiscard]] std::vector<std::string> ConsistencyIssues() const;

    [[nodiscard]] DirectoryBlob Serialize() const;

private:
    DirectoryStatus m_Status;
    std::string m_ModuleName;
    std::uint32_t m_TimeDateStamp = 0;
    std::uint32_t m_OrdinalBase = 1;
    std::uint16_t m_MajorVersion = 0;
    std::uint16_t m_MinorVersion = 0;
    std::vector<ExportSymbol> m_Symbols;
};

} // namespace wefe
