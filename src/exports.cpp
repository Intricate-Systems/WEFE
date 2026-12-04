#include "wefe/exports.hpp"

#include <algorithm>
#include <unordered_map>

#include "wefe/image.hpp"
#include "wefe/limits.hpp"
#include "wefe/text.hpp"

namespace wefe {

namespace {

inline constexpr std::size_t ExportDirectorySize = 40;

} // namespace

Exports Exports::Parse(const PeImage& image) {
    Exports exports;
    const DataDirectory& directory = image.Directory(DirectoryIndex::Export);
    if (!directory.Present()) {
        return exports;
    }
    exports.m_Status.Present = true;

    const std::optional<ByteView> region = image.TryReadRva(directory.Address, directory.Size);
    if (!region.has_value()) {
        exports.m_Status.MarkUnparsed("export directory lies outside the image");
        return exports;
    }
    if (region->size() < ExportDirectorySize) {
        exports.m_Status.MarkUnparsed("export directory is truncated");
        return exports;
    }

    const Reader reader(*region, "export directory");
    const std::uint32_t characteristics = reader.U32(0);
    const std::uint32_t timestamp = reader.U32(4);
    const std::uint16_t major = reader.U16(8);
    const std::uint16_t minor = reader.U16(10);
    const Rva nameRva = reader.U32(12);
    const std::uint32_t ordinalBase = reader.U32(16);
    const std::uint32_t functionCount = reader.U32(20);
    const std::uint32_t nameCount = reader.U32(24);
    const Rva addressTableRva = reader.U32(28);
    const Rva nameTableRva = reader.U32(32);
    const Rva ordinalTableRva = reader.U32(36);
    (void)characteristics;

    exports.m_TimeDateStamp = timestamp;
    exports.m_MajorVersion = major;
    exports.m_MinorVersion = minor;
    exports.m_OrdinalBase = ordinalBase;

    if (nameRva != 0) {
        exports.m_ModuleName = image.ReadStringRva(nameRva);
    }

    if (functionCount > limits::MaxExportSymbols) {
        exports.m_Status.MarkUnparsed("export address table exceeds the entry limit");
        return exports;
    }

    const std::optional<ByteView> addressTable =
        image.TryReadRva(addressTableRva, static_cast<std::uint64_t>(functionCount) * 4);
    if (!addressTable.has_value()) {
        exports.m_Status.MarkUnparsed("export address table lies outside the image");
        return exports;
    }

    std::vector<Rva> addresses(functionCount);
    for (std::uint32_t index = 0; index < functionCount; ++index) {
        addresses[index] = Reader(*addressTable, "eat").U32(static_cast<std::uint64_t>(index) * 4);
    }

    std::vector<std::uint32_t> nameOrdinals;
    std::vector<Rva> namePointers;
    if (nameCount > limits::MaxExportSymbols) {
        exports.m_Status.MarkUnparsed("export name table exceeds the entry limit");
        return exports;
    }
    if (nameCount > 0) {
        const std::optional<ByteView> nameTable =
            image.TryReadRva(nameTableRva, static_cast<std::uint64_t>(nameCount) * 4);
        const std::optional<ByteView> ordinalTable =
            image.TryReadRva(ordinalTableRva, static_cast<std::uint64_t>(nameCount) * 2);
        if (!nameTable.has_value() || !ordinalTable.has_value()) {
            exports.m_Status.MarkUnparsed("export name or ordinal table lies outside the image");
            return exports;
        }
        const Reader nameReader(*nameTable, "export name table");
        const Reader ordinalReader(*ordinalTable, "export ordinal table");
        nameOrdinals.resize(nameCount);
        namePointers.resize(nameCount);
        for (std::uint32_t index = 0; index < nameCount; ++index) {
            namePointers[index] = nameReader.U32(static_cast<std::uint64_t>(index) * 4);
            nameOrdinals[index] = ordinalReader.U16(static_cast<std::uint64_t>(index) * 2);
        }
    }

    std::unordered_map<std::uint32_t, std::size_t> symbolsByIndex;
    symbolsByIndex.reserve(functionCount);
    for (std::uint32_t index = 0; index < functionCount; ++index) {
        if (addresses[index] == 0) {
            continue;
        }
        ExportSymbol symbol;
        symbol.Ordinal = ordinalBase + index;
        symbol.Address = addresses[index];
        if (symbol.Address >= directory.Address && symbol.Address < directory.End()) {
            try {
                symbol.ForwarderName = image.ReadStringRva(symbol.Address);
                symbol.Forwarder = true;
                symbol.Address = 0;
            } catch (const Error&) {
                symbol.Forwarder = false;
            }
        }
        symbolsByIndex.emplace(index, exports.m_Symbols.size());
        exports.m_Symbols.push_back(std::move(symbol));
    }

    if (exports.m_Symbols.size() > limits::MaxExportSymbols) {
        throw Error(ErrorCode::LimitExceeded, "export symbol count exceeds limit");
    }

    for (std::uint32_t index = 0; index < nameCount; ++index) {
        if (nameOrdinals[index] >= functionCount) {
            continue;
        }
        const auto iterator = symbolsByIndex.find(nameOrdinals[index]);
        if (iterator == symbolsByIndex.end()) {
            continue;
        }
        ExportSymbol& symbol = exports.m_Symbols[iterator->second];
        try {
            symbol.Name = image.ReadStringRva(namePointers[index]);
        } catch (const Error& error) {
            exports.m_Status.Warning = std::string("export name at rva 0x") + Hex(namePointers[index]) +
                                       " is unreadable: " + error.what();
        }
    }

    exports.m_Status.MarkParsed();
    return exports;
}

void Exports::SetModuleName(std::string name) {
    m_ModuleName = std::move(name);
    m_Status.MarkModified();
    m_Status.Present = true;
    m_Status.Parsed = true;
}

const ExportSymbol* Exports::Find(std::string_view name) const {
    for (const ExportSymbol& symbol : m_Symbols) {
        if (!symbol.Name.empty() && IEquals(symbol.Name, name)) {
            return &symbol;
        }
    }
    return nullptr;
}

const ExportSymbol* Exports::FindByOrdinal(std::uint32_t ordinal) const {
    for (const ExportSymbol& symbol : m_Symbols) {
        if (symbol.Ordinal == ordinal) {
            return &symbol;
        }
    }
    return nullptr;
}

ExportSymbol& Exports::Add(std::string name, Rva address) {
    m_Status.Present = true;
    m_Status.Parsed = true;
    m_Status.MarkModified();

    for (ExportSymbol& symbol : m_Symbols) {
        if (IEquals(symbol.Name, name)) {
            symbol.Address = address;
            symbol.Forwarder = false;
            symbol.ForwarderName.clear();
            return symbol;
        }
    }

    ExportSymbol symbol;
    symbol.Name = std::move(name);
    symbol.Address = address;
    symbol.Ordinal = m_OrdinalBase + static_cast<std::uint32_t>(m_Symbols.size());
    symbol.Added = true;
    m_Symbols.push_back(std::move(symbol));
    return m_Symbols.back();
}

ExportSymbol& Exports::AddForwarder(std::string name, std::string forwarder) {
    ExportSymbol& symbol = Add(std::move(name), 0);
    symbol.Forwarder = true;
    symbol.ForwarderName = std::move(forwarder);
    return symbol;
}

bool Exports::Remove(std::string_view name) {
    const auto iterator = std::find_if(m_Symbols.begin(), m_Symbols.end(), [name](const ExportSymbol& symbol) {
        return !symbol.Name.empty() && IEquals(symbol.Name, name);
    });
    if (iterator == m_Symbols.end()) {
        return false;
    }
    m_Symbols.erase(iterator);
    m_Status.MarkModified();
    m_Status.Present = true;
    m_Status.Parsed = true;
    return true;
}

bool Exports::SetAddress(std::string_view name, Rva address) {
    for (ExportSymbol& symbol : m_Symbols) {
        if (!symbol.Name.empty() && IEquals(symbol.Name, name)) {
            symbol.Address = address;
            symbol.Forwarder = false;
            symbol.ForwarderName.clear();
            m_Status.MarkModified();
            m_Status.Present = true;
            m_Status.Parsed = true;
            return true;
        }
    }
    return false;
}

std::vector<std::string> Exports::ConsistencyIssues() const {
    std::vector<std::string> issues;
    std::unordered_map<std::uint32_t, int> ordinals;
    for (const ExportSymbol& symbol : m_Symbols) {
        if (++ordinals[symbol.Ordinal] > 1) {
            issues.push_back("duplicate export ordinal " + std::to_string(symbol.Ordinal));
        }
        if (symbol.Name.empty()) {
            issues.push_back("export ordinal " + std::to_string(symbol.Ordinal) + " has no name");
        }
        if (!symbol.Forwarder && symbol.Address == 0) {
            issues.push_back("export '" + symbol.Name + "' has a null address");
        }
    }
    return issues;
}

DirectoryBlob Exports::Serialize() const {
    DirectoryBlob blob;
    std::vector<const ExportSymbol*> sorted;
    sorted.reserve(m_Symbols.size());
    for (const ExportSymbol& symbol : m_Symbols) {
        if (symbol.Forwarder || symbol.Address != 0) {
            sorted.push_back(&symbol);
        }
    }
    std::sort(sorted.begin(), sorted.end(), [](const ExportSymbol* left, const ExportSymbol* right) {
        return left->Ordinal < right->Ordinal;
    });

    const std::uint32_t ordinalBase = sorted.empty() ? 0 : sorted.front()->Ordinal;
    const std::uint32_t functionCount =
        sorted.empty() ? 0 : (sorted.back()->Ordinal - ordinalBase + 1);
    if (functionCount > limits::MaxExportSymbols) {
        throw Error(ErrorCode::LimitExceeded, "export ordinal span exceeds limit");
    }

    std::vector<Rva> addresses(functionCount, 0);
    std::vector<const ExportSymbol*> named;
    for (const ExportSymbol* symbol : sorted) {
        addresses[symbol->Ordinal - ordinalBase] = symbol->Address;
        if (!symbol->Name.empty()) {
            named.push_back(symbol);
        }
    }
    std::sort(named.begin(), named.end(), [](const ExportSymbol* left, const ExportSymbol* right) {
        return left->Name < right->Name;
    });

    const std::size_t headerSize = ExportDirectorySize;
    const std::size_t addressTableOffset = headerSize;
    const std::size_t nameTableOffset = addressTableOffset + addresses.size() * 4;
    const std::size_t ordinalTableOffset = nameTableOffset + named.size() * 4;
    blob.Data.resize(ordinalTableOffset + named.size() * 2, 0);

    // Directory header. Pointer fields hold blob-relative offsets until the writer rebases them.
    blob.PutU32(0, 0);
    blob.PutU32(4, m_TimeDateStamp);
    blob.PutU16(8, m_MajorVersion);
    blob.PutU16(10, m_MinorVersion);
    blob.PutU32(12, 0);
    blob.PutU32(16, ordinalBase);
    blob.PutU32(20, functionCount);
    blob.PutU32(24, static_cast<std::uint32_t>(named.size()));
    blob.PutU32(28, static_cast<std::uint32_t>(addressTableOffset));
    blob.PutU32(32, static_cast<std::uint32_t>(nameTableOffset));
    blob.PutU32(36, static_cast<std::uint32_t>(ordinalTableOffset));
    blob.AddRvaPatch(12);
    blob.AddRvaPatch(28);
    blob.AddRvaPatch(32);
    blob.AddRvaPatch(36);

    for (std::size_t index = 0; index < addresses.size(); ++index) {
        blob.PutU32(addressTableOffset + index * 4, addresses[index]);
    }

    for (const ExportSymbol* symbol : sorted) {
        if (!symbol->Forwarder) {
            continue;
        }
        const std::uint32_t offset = static_cast<std::uint32_t>(blob.AppendCString(symbol->ForwarderName));
        const std::size_t slot = addressTableOffset + (symbol->Ordinal - ordinalBase) * 4;
        blob.PutU32(slot, offset);
        blob.AddRvaPatch(slot);
    }

    if (!m_ModuleName.empty()) {
        const std::uint32_t offset = static_cast<std::uint32_t>(blob.AppendCString(m_ModuleName));
        blob.PutU32(12, offset);
    }

    std::vector<std::uint32_t> nameOffsets;
    nameOffsets.reserve(named.size());
    for (const ExportSymbol* symbol : named) {
        nameOffsets.push_back(static_cast<std::uint32_t>(blob.AppendCString(symbol->Name)));
    }

    for (std::size_t index = 0; index < named.size(); ++index) {
        blob.PutU32(nameTableOffset + index * 4, nameOffsets[index]);
        blob.AddRvaPatch(nameTableOffset + index * 4);
        blob.PutU16(ordinalTableOffset + index * 2,
                    static_cast<std::uint16_t>(named[index]->Ordinal - ordinalBase));
    }

    return blob;
}

} // namespace wefe
