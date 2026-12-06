#pragma once

#include <cstdint>
#include <string>
#include <vector>

#include "wefe/directories.hpp"
#include "wefe/types.hpp"

namespace wefe {

class PeImage;

// A COFF symbol table record. Auxiliary records that follow the symbol are kept with it so the
// table can be inspected without losing the linker metadata carried in them.
struct CoffSymbol {
    std::string Name;
    std::string ShortName;
    std::uint32_t Value = 0;
    std::int16_t SectionNumber = 0;
    std::uint16_t Type = 0;
    std::uint8_t StorageClass = 0;
    std::uint8_t AuxiliaryCount = 0;
    std::uint32_t Index = 0;
    std::uint32_t NameOffset = 0;
    Bytes Auxiliary;
};

// COFF symbol and string tables. The tables live outside the section table, so WEFE parses them
// read only and preserves the original bytes when the image is written. The writer keeps the
// COFF header's pointer valid when the overlay region moves.
class CoffSymbolTable {
public:
    CoffSymbolTable() = default;

    [[nodiscard]] static CoffSymbolTable Parse(const PeImage& image);

    [[nodiscard]] const DirectoryStatus& Status() const noexcept { return m_Status; }

    [[nodiscard]] bool Present() const noexcept { return m_Status.Present; }

    [[nodiscard]] bool Parsed() const noexcept { return m_Status.Parsed; }

    [[nodiscard]] const std::string& Warning() const noexcept { return m_Status.Warning; }

    [[nodiscard]] const std::vector<CoffSymbol>& Symbols() const noexcept { return m_Symbols; }

    [[nodiscard]] const std::vector<std::string>& Strings() const noexcept { return m_Strings; }

    [[nodiscard]] const CoffSymbol* Find(std::string_view name) const;

    // Raw string table bytes including the leading size field.
    [[nodiscard]] const Bytes& StringTable() const noexcept { return m_StringTable; }

    [[nodiscard]] std::uint64_t SymbolTableOffset() const noexcept { return m_SymbolTableOffset; }

    [[nodiscard]] std::uint64_t StringTableOffset() const noexcept { return m_StringTableOffset; }

    [[nodiscard]] std::vector<std::string> ConsistencyIssues(const PeImage& image) const;

private:
    DirectoryStatus m_Status;
    std::uint64_t m_SymbolTableOffset = 0;
    std::uint64_t m_StringTableOffset = 0;
    std::vector<CoffSymbol> m_Symbols;
    std::vector<std::string> m_Strings;
    Bytes m_StringTable;
};

} // namespace wefe
