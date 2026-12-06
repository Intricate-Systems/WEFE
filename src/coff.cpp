#include "wefe/coff.hpp"

#include <algorithm>

#include "wefe/byteio.hpp"
#include "wefe/image.hpp"
#include "wefe/limits.hpp"
#include "wefe/text.hpp"

namespace wefe {

namespace {

inline constexpr std::size_t SymbolSize = 18;

} // namespace

CoffSymbolTable CoffSymbolTable::Parse(const PeImage& image) {
    CoffSymbolTable table;
    const std::uint32_t symbolOffset = image.Coff().PointerToSymbolTable;
    const std::uint32_t symbolCount = image.Coff().NumberOfSymbols;
    if (symbolOffset == 0 && symbolCount == 0) {
        return table;
    }
    table.m_Status.Present = true;

    if (symbolOffset == 0 || symbolCount == 0) {
        table.m_Status.MarkUnparsed("coff header has only one of symbol table pointer and count");
        return table;
    }
    if (symbolCount > limits::MaxGenericElements) {
        table.m_Status.MarkUnparsed("coff symbol count exceeds limit");
        return table;
    }

    const Bytes& raw = image.RawFile();
    if (image.IsImageLayout()) {
        table.m_Status.MarkUnparsed("coff symbol tables are only addressable in file layout");
        return table;
    }

    const std::uint64_t tableLength = static_cast<std::uint64_t>(symbolCount) * SymbolSize;
    if (static_cast<std::uint64_t>(symbolOffset) + tableLength > raw.size()) {
        table.m_Status.MarkUnparsed("coff symbol table extends past the end of the file");
        return table;
    }

    table.m_SymbolTableOffset = symbolOffset;
    const std::uint64_t stringOffset = static_cast<std::uint64_t>(symbolOffset) + tableLength;

    Bytes stringTable;
    if (stringOffset + 4 <= raw.size()) {
        const Reader stringReader(AsBytes(raw), "coff string table");
        const std::uint32_t declared = stringReader.U32(stringOffset);
        const std::uint64_t available = raw.size() - stringOffset;
        const std::uint64_t usable = std::min<std::uint64_t>(declared, available);
        if (usable >= 4) {
            stringTable.assign(raw.begin() + static_cast<std::ptrdiff_t>(stringOffset),
                               raw.begin() + static_cast<std::ptrdiff_t>(stringOffset + usable));
        }
        if (declared < 4) {
            table.m_Status.Warning = "coff string table size is smaller than its own header";
        } else if (declared > available) {
            table.m_Status.Warning = "coff string table extends past the end of the file";
        }
    } else {
        table.m_Status.Warning = "coff string table header is missing";
    }

    table.m_StringTableOffset = stringTable.empty() ? 0 : stringOffset;
    table.m_StringTable = stringTable;
    if (stringTable.size() > 4) {
        std::size_t cursor = 4;
        while (cursor < stringTable.size()) {
            std::size_t end = cursor;
            while (end < stringTable.size() && stringTable[end] != 0) {
                ++end;
            }
            table.m_Strings.emplace_back(
                reinterpret_cast<const char*>(stringTable.data() + cursor), end - cursor);
            if (end >= stringTable.size()) {
                break;
            }
            cursor = end + 1;
        }
    }

    const Reader reader(AsBytes(raw), "coff symbol table");
    table.m_Symbols.reserve(symbolCount);
    std::uint32_t index = 0;
    bool truncatedAuxiliary = false;
    while (index < symbolCount) {
        const std::uint64_t offset = static_cast<std::uint64_t>(symbolOffset) +
                                     static_cast<std::uint64_t>(index) * SymbolSize;
        CoffSymbol symbol;
        symbol.Index = index;
        symbol.ShortName = reader.FixedString(offset, 8);
        const std::uint32_t nameField = reader.U32(offset);
        if (nameField == 0) {
            const std::uint32_t nameOffset = reader.U32(offset + 4);
            symbol.NameOffset = nameOffset;
            if (nameOffset >= 4 && nameOffset < stringTable.size()) {
                std::size_t end = nameOffset;
                while (end < stringTable.size() && stringTable[end] != 0) {
                    ++end;
                }
                symbol.Name.assign(reinterpret_cast<const char*>(stringTable.data() + nameOffset),
                                   end - nameOffset);
            } else {
                symbol.Name = symbol.ShortName;
                table.m_Status.Warning = "coff symbol references a name outside the string table";
            }
        } else {
            symbol.Name = symbol.ShortName;
        }
        symbol.Value = reader.U32(offset + 8);
        symbol.SectionNumber = reader.I16(offset + 12);
        symbol.Type = reader.U16(offset + 14);
        symbol.StorageClass = reader.U8(offset + 16);
        symbol.AuxiliaryCount = reader.U8(offset + 17);

        const std::uint64_t auxBytes = static_cast<std::uint64_t>(symbol.AuxiliaryCount) * SymbolSize;
        const std::uint64_t auxStart = offset + SymbolSize;
        if (symbol.AuxiliaryCount != 0 && auxStart + auxBytes <= raw.size()) {
            symbol.Auxiliary.assign(raw.begin() + static_cast<std::ptrdiff_t>(auxStart),
                                    raw.begin() + static_cast<std::ptrdiff_t>(auxStart + auxBytes));
        } else if (symbol.AuxiliaryCount != 0) {
            truncatedAuxiliary = true;
        }

        table.m_Symbols.push_back(std::move(symbol));
        index += 1 + static_cast<std::uint32_t>(table.m_Symbols.back().AuxiliaryCount);
    }
    if (truncatedAuxiliary) {
        table.m_Status.Warning = "coff auxiliary record extends past the end of the file";
    }

    table.m_Status.MarkParsed();
    return table;
}

const CoffSymbol* CoffSymbolTable::Find(std::string_view name) const {
    for (const CoffSymbol& symbol : m_Symbols) {
        if (symbol.Name == name) {
            return &symbol;
        }
    }
    return nullptr;
}

std::vector<std::string> CoffSymbolTable::ConsistencyIssues(const PeImage& image) const {
    std::vector<std::string> issues;
    if (!m_Status.Present || !m_Status.Parsed) {
        return issues;
    }
    const std::int64_t sectionCount = static_cast<std::int64_t>(image.SectionCount());
    for (const CoffSymbol& symbol : m_Symbols) {
        if (symbol.SectionNumber > sectionCount) {
            issues.push_back("symbol '" + symbol.Name + "' references section " +
                             std::to_string(symbol.SectionNumber) + " but the image has " +
                             std::to_string(sectionCount));
        }
        if (symbol.SectionNumber > 0) {
            const Section& section = image.Sections()[static_cast<std::size_t>(
                symbol.SectionNumber - 1)];
            if (symbol.Value >= section.VirtualExtent() && section.VirtualExtent() != 0) {
                issues.push_back("symbol '" + symbol.Name + "' value lies past the end of section '" +
                                 section.Name() + "'");
            }
        }
    }
    return issues;
}

} // namespace wefe
