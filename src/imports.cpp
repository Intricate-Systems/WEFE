#include "wefe/imports.hpp"

#include <algorithm>
#include <unordered_set>

#include "wefe/image.hpp"
#include "wefe/limits.hpp"
#include "wefe/text.hpp"

namespace wefe {

namespace {

inline constexpr std::size_t ImportDescriptorSize = 20;
inline constexpr std::size_t DelayDescriptorSize = 32;
inline constexpr std::size_t BoundDescriptorSize = 8;
inline constexpr std::uint64_t OrdinalFlag = 0x8000000000000000ull;
inline constexpr std::uint32_t DelayAttrRva = 0x1;

bool ReadThunkSymbol(const PeImage& image, std::uint64_t thunk, ImportSymbol& symbol) {
    if ((thunk & OrdinalFlag) != 0) {
        symbol.ByOrdinal = true;
        symbol.Ordinal = static_cast<std::uint16_t>(thunk & 0xFFFF);
        return true;
    }
    if (thunk > 0xFFFFFFFFull) {
        return false;
    }
    const Rva hintNameRva = static_cast<Rva>(thunk);
    symbol.HintNameRva = hintNameRva;
    symbol.Hint = image.ReadU16Rva(hintNameRva);
    symbol.Name = image.ReadStringRva(hintNameRva + 2);
    return true;
}

} // namespace

Imports Imports::Parse(const PeImage& image) {
    Imports imports;
    const DataDirectory& directory = image.Directory(DirectoryIndex::Import);
    if (!directory.Present()) {
        return imports;
    }
    imports.m_Status.Present = true;

    const Rva base = directory.Address;
    std::size_t descriptorIndex = 0;
    while (true) {
        const Rva descriptorRva = static_cast<Rva>(base + descriptorIndex * ImportDescriptorSize);
        if (directory.Size != 0 && descriptorRva + ImportDescriptorSize > directory.End()) {
            break;
        }
        if (imports.m_Libraries.size() >= limits::MaxImportLibraries) {
            imports.m_Status.Warning = "import descriptor count exceeds limit";
            break;
        }

        std::optional<ByteView> descriptor;
        try {
            descriptor = image.TryReadRva(descriptorRva, ImportDescriptorSize);
        } catch (const Error&) {
            descriptor = std::nullopt;
        }
        if (!descriptor.has_value()) {
            imports.m_Status.Warning = "import descriptor lies outside the image";
            break;
        }

        const Reader reader(*descriptor, "import descriptor");
        const Rva lookupRva = reader.U32(0);
        const std::uint32_t timestamp = reader.U32(4);
        const std::uint32_t forwarderChain = reader.U32(8);
        const Rva nameRva = reader.U32(12);
        const Rva addressRva = reader.U32(16);

        if (lookupRva == 0 && timestamp == 0 && forwarderChain == 0 && nameRva == 0 && addressRva == 0) {
            break;
        }

        ImportLibrary library;
        library.DescriptorRva = descriptorRva;
        library.TimeDateStamp = timestamp;
        library.ForwarderChain = forwarderChain;
        library.NameRva = nameRva;
        library.LookupTableRva = lookupRva;
        library.AddressTableRva = addressRva;

        try {
            library.Name = image.ReadStringRva(nameRva);
        } catch (const Error& error) {
            imports.m_Status.Warning = std::string("import library name is unreadable: ") + error.what();
            library.Name = "<unreadable>";
        }

        const Rva thunkBase = lookupRva != 0 ? lookupRva : addressRva;
        if (thunkBase != 0) {
            for (std::size_t index = 0; index < limits::MaxImportSymbolsPerLibrary; ++index) {
                const Rva thunkRva = static_cast<Rva>(thunkBase + index * 8);
                std::uint64_t thunk = 0;
                try {
                    thunk = image.ReadU64Rva(thunkRva);
                } catch (const Error&) {
                    imports.m_Status.Warning = "import thunk array is truncated";
                    break;
                }
                if (thunk == 0) {
                    break;
                }
                ImportSymbol symbol;
                symbol.LookupRva = thunkRva;
                symbol.IatRva = addressRva != 0 ? static_cast<Rva>(addressRva + index * 8) : 0;
                if (!ReadThunkSymbol(image, thunk, symbol)) {
                    imports.m_Status.Warning = "import thunk entry has an invalid form";
                    continue;
                }
                library.Symbols.push_back(std::move(symbol));
            }
            if (library.Symbols.size() >= limits::MaxImportSymbolsPerLibrary) {
                imports.m_Status.Warning = "import thunk array exceeds the per-library limit";
            }
        }

        imports.m_Libraries.push_back(std::move(library));
        ++descriptorIndex;

        if (directory.Size == 0 && descriptorIndex > limits::MaxImportLibraries) {
            break;
        }
    }

    if (imports.m_Libraries.empty() && !imports.m_Status.Warning.empty()) {
        imports.m_Status.MarkUnparsed(imports.m_Status.Warning);
    } else {
        imports.m_Status.Parsed = true;
    }
    return imports;
}

std::size_t Imports::SymbolCount() const noexcept {
    std::size_t count = 0;
    for (const ImportLibrary& library : m_Libraries) {
        count += library.Symbols.size();
    }
    return count;
}

const ImportLibrary* Imports::FindLibrary(std::string_view name) const {
    for (const ImportLibrary& library : m_Libraries) {
        if (IEquals(library.Name, name)) {
            return &library;
        }
    }
    return nullptr;
}

const ImportSymbol* Imports::FindSymbol(std::string_view library, std::string_view symbol) const {
    for (const ImportLibrary& candidateLibrary : m_Libraries) {
        if (!IEquals(candidateLibrary.Name, library)) {
            continue;
        }
        for (const ImportSymbol& candidate : candidateLibrary.Symbols) {
            if (!candidate.ByOrdinal && IEquals(candidate.Name, symbol)) {
                return &candidate;
            }
        }
    }
    return nullptr;
}

ImportLibrary& Imports::AddLibraryDescriptor(std::string name, Rva nameRva, Rva lookupTableRva,
                                             Rva addressTableRva) {
    ImportLibrary library;
    library.Name = std::move(name);
    library.NameRva = nameRva;
    library.LookupTableRva = lookupTableRva;
    library.AddressTableRva = addressTableRva;
    library.Added = true;
    m_Status.Present = true;
    m_Status.Parsed = true;
    m_Status.MarkModified();
    m_Libraries.push_back(std::move(library));
    return m_Libraries.back();
}

ImportLibrary& Imports::AcquireAddedLibrary(std::string_view name) {
    for (ImportLibrary& library : m_Libraries) {
        if (library.Added && IEquals(library.Name, name)) {
            return library;
        }
    }
    throw Error(ErrorCode::NotFound, "no added import descriptor for '" + std::string(name) + "'");
}

ImportSymbol& Imports::RecordAddedSymbol(ImportLibrary& library, ImportSymbol symbol) {
    m_Status.Present = true;
    m_Status.Parsed = true;
    m_Status.MarkModified();
    library.Symbols.push_back(std::move(symbol));
    return library.Symbols.back();
}

void Imports::MarkModified() {
    m_Status.Present = true;
    m_Status.Parsed = true;
    m_Status.MarkModified();
}

Rva Imports::AddSymbol(std::string library, std::string symbol, std::uint16_t hint) {
    (void)library;
    (void)symbol;
    (void)hint;
    throw Error(ErrorCode::UnsupportedOperation,
                "Imports::AddSymbol requires image-level allocation; use PeImage::AddImport");
}

Rva Imports::AddOrdinal(std::string library, std::uint16_t ordinal) {
    (void)library;
    (void)ordinal;
    throw Error(ErrorCode::UnsupportedOperation,
                "Imports::AddOrdinal requires image-level allocation; use PeImage::AddImportOrdinal");
}

bool Imports::RemoveLibrary(std::string_view name) {
    const auto iterator = std::find_if(m_Libraries.begin(), m_Libraries.end(),
                                       [name](const ImportLibrary& library) {
                                           return IEquals(library.Name, name);
                                       });
    if (iterator == m_Libraries.end()) {
        return false;
    }
    m_Libraries.erase(iterator);
    m_Status.Present = true;
    m_Status.Parsed = true;
    m_Status.MarkModified();
    return true;
}

std::vector<std::string> Imports::ConsistencyIssues() const {
    std::vector<std::string> issues;
    std::unordered_set<std::string> seen;
    for (const ImportLibrary& library : m_Libraries) {
        if (library.Name.empty()) {
            issues.push_back("import descriptor with an empty module name");
        }
        if (library.AddressTableRva == 0) {
            issues.push_back("import '" + library.Name + "' has no address table");
        }
        if (library.LookupTableRva == 0 && !library.Added) {
            issues.push_back("import '" + library.Name + "' has no lookup table (bound-only import)");
        }
        const std::string lower = AsciiLower(library.Name);
        if (!seen.insert(lower).second) {
            issues.push_back("duplicate import descriptor for '" + library.Name + "'");
        }
    }
    return issues;
}

DirectoryBlob Imports::Serialize() const {
    DirectoryBlob blob;
    blob.Data.resize((m_Libraries.size() + 1) * ImportDescriptorSize, 0);
    for (std::size_t index = 0; index < m_Libraries.size(); ++index) {
        const ImportLibrary& library = m_Libraries[index];
        const std::size_t offset = index * ImportDescriptorSize;
        blob.PutU32(offset + 0, library.LookupTableRva);
        blob.PutU32(offset + 4, library.TimeDateStamp);
        blob.PutU32(offset + 8, library.ForwarderChain);
        blob.PutU32(offset + 12, library.NameRva);
        blob.PutU32(offset + 16, library.AddressTableRva);
    }
    return blob;
}

// ---------------------------------------------------------------------------------------------
// Delay imports
// ---------------------------------------------------------------------------------------------

DelayImports DelayImports::Parse(const PeImage& image) {
    DelayImports imports;
    const DataDirectory& directory = image.Directory(DirectoryIndex::DelayImport);
    if (!directory.Present()) {
        return imports;
    }
    imports.m_Status.Present = true;

    const Rva base = directory.Address;
    const std::uint64_t limit = directory.Size != 0 ? directory.Size / DelayDescriptorSize + 1
                                                    : limits::MaxImportLibraries;
    for (std::size_t index = 0; index < limit; ++index) {
        const Rva descriptorRva = static_cast<Rva>(base + index * DelayDescriptorSize);
        const std::optional<ByteView> descriptor = image.TryReadRva(descriptorRva, DelayDescriptorSize);
        if (!descriptor.has_value()) {
            imports.m_Status.Warning = "delay import descriptor lies outside the image";
            break;
        }
        const Reader reader(*descriptor, "delay import descriptor");
        const std::uint32_t attributes = reader.U32(0);
        Rva nameRva = reader.U32(4);
        Rva moduleHandleRva = reader.U32(8);
        Rva iatRva = reader.U32(12);
        Rva intRva = reader.U32(16);
        Rva boundIatRva = reader.U32(20);
        Rva unloadIatRva = reader.U32(24);
        const std::uint32_t timestamp = reader.U32(28);

        if (nameRva == 0 && iatRva == 0 && intRva == 0) {
            break;
        }

        const bool rvaBased = (attributes & DelayAttrRva) != 0;
        if (!rvaBased) {
            const std::uint64_t imageBase = image.ImageBase();
            const auto toRva = [imageBase](Rva value) -> Rva {
                const std::uint64_t address = value;
                if (address < imageBase) {
                    return value;
                }
                return static_cast<Rva>(address - imageBase);
            };
            nameRva = toRva(nameRva);
            moduleHandleRva = toRva(moduleHandleRva);
            iatRva = toRva(iatRva);
            intRva = toRva(intRva);
            boundIatRva = toRva(boundIatRva);
            unloadIatRva = toRva(unloadIatRva);
        }

        DelayImportLibrary library;
        library.DescriptorRva = descriptorRva;
        library.Attributes = attributes;
        library.TimeDateStamp = timestamp;
        library.NameRva = nameRva;
        library.NameTableRva = intRva;
        library.AddressTableRva = iatRva;
        library.ModuleHandleRva = moduleHandleRva;
        library.BoundAddressTableRva = boundIatRva;
        library.UnloadAddressTableRva = unloadIatRva;

        try {
            library.Name = image.ReadStringRva(nameRva);
        } catch (const Error& error) {
            imports.m_Status.Warning = std::string("delay import name is unreadable: ") + error.what();
            library.Name = "<unreadable>";
        }

        const Rva thunkBase = intRva != 0 ? intRva : iatRva;
        if (thunkBase != 0) {
            for (std::size_t symbolIndex = 0; symbolIndex < limits::MaxImportSymbolsPerLibrary; ++symbolIndex) {
                const Rva thunkRva = static_cast<Rva>(thunkBase + symbolIndex * 8);
                std::uint64_t thunk = 0;
                try {
                    thunk = image.ReadU64Rva(thunkRva);
                } catch (const Error&) {
                    imports.m_Status.Warning = "delay import thunk array is truncated";
                    break;
                }
                if (thunk == 0) {
                    break;
                }
                ImportSymbol symbol;
                symbol.LookupRva = thunkRva;
                symbol.IatRva = iatRva != 0 ? static_cast<Rva>(iatRva + symbolIndex * 8) : 0;
                if (!ReadThunkSymbol(image, thunk, symbol)) {
                    continue;
                }
                library.Symbols.push_back(std::move(symbol));
            }
        }

        imports.m_Libraries.push_back(std::move(library));
    }

    imports.m_Status.MarkParsed();
    return imports;
}

const DelayImportLibrary* DelayImports::FindLibrary(std::string_view name) const {
    for (const DelayImportLibrary& library : m_Libraries) {
        if (IEquals(library.Name, name)) {
            return &library;
        }
    }
    return nullptr;
}

DelayImportLibrary& DelayImports::AddLibraryDescriptor(std::string name, Rva nameRva,
                                                       Rva lookupTableRva, Rva addressTableRva) {
    DelayImportLibrary library;
    library.Name = std::move(name);
    library.Attributes = DelayAttrRva;
    library.NameRva = nameRva;
    library.NameTableRva = lookupTableRva;
    library.AddressTableRva = addressTableRva;
    library.Added = true;
    m_Status.Present = true;
    m_Status.Parsed = true;
    m_Status.MarkModified();
    m_Libraries.push_back(std::move(library));
    return m_Libraries.back();
}

DelayImportLibrary& DelayImports::AddLibraryDescriptor(DelayImportLibrary library) {
    library.Added = true;
    m_Status.Present = true;
    m_Status.Parsed = true;
    m_Status.MarkModified();
    m_Libraries.push_back(std::move(library));
    return m_Libraries.back();
}

DelayImportLibrary& DelayImports::AcquireAddedLibrary(std::string_view name) {
    for (DelayImportLibrary& library : m_Libraries) {
        if (library.Added && IEquals(library.Name, name)) {
            return library;
        }
    }
    throw Error(ErrorCode::NotFound, "no added delay import descriptor for '" + std::string(name) + "'");
}

DelayImportLibrary& DelayImports::AcquireLibrary(std::string_view name) {
    for (DelayImportLibrary& library : m_Libraries) {
        if (IEquals(library.Name, name)) {
            return library;
        }
    }
    throw Error(ErrorCode::NotFound, "no delay import descriptor for '" + std::string(name) + "'");
}

void DelayImports::MarkModified() {
    m_Status.Present = true;
    m_Status.Parsed = true;
    m_Status.MarkModified();
}

Rva DelayImports::AddSymbol(std::string library, std::string symbol, std::uint16_t hint) {
    (void)library;
    (void)symbol;
    (void)hint;
    throw Error(ErrorCode::UnsupportedOperation,
                "delay import symbols require image-level allocation; use PeImage::AddDelayImport");
}

DirectoryBlob DelayImports::Serialize() const {
    DirectoryBlob blob;
    blob.Data.resize((m_Libraries.size() + 1) * DelayDescriptorSize, 0);
    for (std::size_t index = 0; index < m_Libraries.size(); ++index) {
        const DelayImportLibrary& library = m_Libraries[index];
        const std::size_t offset = index * DelayDescriptorSize;
        blob.PutU32(offset + 0, library.Attributes | DelayAttrRva);
        blob.PutU32(offset + 4, library.NameRva);
        blob.PutU32(offset + 8, library.ModuleHandleRva);
        blob.PutU32(offset + 12, library.AddressTableRva);
        blob.PutU32(offset + 16, library.NameTableRva);
        blob.PutU32(offset + 20, library.BoundAddressTableRva);
        blob.PutU32(offset + 24, library.UnloadAddressTableRva);
        blob.PutU32(offset + 28, library.TimeDateStamp);
    }
    return blob;
}

// ---------------------------------------------------------------------------------------------
// Bound imports
// ---------------------------------------------------------------------------------------------

BoundImports BoundImports::Parse(const PeImage& image) {
    BoundImports imports;
    const DataDirectory& directory = image.Directory(DirectoryIndex::BoundImport);
    if (!directory.Present()) {
        return imports;
    }
    imports.m_Status.Present = true;

    const Rva base = directory.Address;
    std::size_t index = 0;
    const std::size_t limit = directory.Size != 0 ? directory.Size / BoundDescriptorSize + 1
                                                  : limits::MaxImportLibraries;
    while (index < limit) {
        const Rva descriptorRva = static_cast<Rva>(base + index * BoundDescriptorSize);
        const std::optional<ByteView> descriptor = image.TryReadRva(descriptorRva, BoundDescriptorSize);
        if (!descriptor.has_value()) {
            imports.m_Status.Warning = "bound import descriptor lies outside the image";
            break;
        }
        const Reader reader(*descriptor, "bound import descriptor");
        const std::uint32_t timestamp = reader.U32(0);
        const std::uint16_t nameOffset = reader.U16(4);
        const std::uint16_t forwarderRefs = reader.U16(6);
        if (timestamp == 0 && nameOffset == 0 && forwarderRefs == 0) {
            break;
        }

        BoundImportDescriptor entry;
        entry.TimeDateStamp = timestamp;
        entry.ForwarderRefs = forwarderRefs;
        entry.DescriptorRva = descriptorRva;
        if (nameOffset != 0) {
            try {
                entry.ModuleName = image.ReadStringRva(static_cast<Rva>(base + nameOffset));
            } catch (const Error&) {
                entry.ModuleName = "<unreadable>";
            }
        }
        for (std::uint16_t forwarder = 0; forwarder < forwarderRefs; ++forwarder) {
            const Rva forwarderRva =
                static_cast<Rva>(base + (index + 1 + forwarder) * BoundDescriptorSize);
            try {
                entry.ForwarderTimestamps.push_back(image.ReadU32Rva(forwarderRva));
            } catch (const Error&) {
                break;
            }
        }
        index += static_cast<std::size_t>(1 + forwarderRefs);
        imports.m_Descriptors.push_back(std::move(entry));
    }

    imports.m_Status.MarkParsed();
    return imports;
}

const BoundImportDescriptor* BoundImports::Find(std::string_view moduleName) const {
    for (const BoundImportDescriptor& descriptor : m_Descriptors) {
        if (IEquals(descriptor.ModuleName, moduleName)) {
            return &descriptor;
        }
    }
    return nullptr;
}

BoundImportDescriptor& BoundImports::Add(std::string moduleName, std::uint32_t timeDateStamp,
                                         std::vector<std::uint32_t> forwarderTimestamps) {
    BoundImportDescriptor descriptor;
    descriptor.ModuleName = std::move(moduleName);
    descriptor.TimeDateStamp = timeDateStamp;
    descriptor.ForwarderTimestamps = std::move(forwarderTimestamps);
    return Add(std::move(descriptor));
}

BoundImportDescriptor& BoundImports::Add(BoundImportDescriptor descriptor) {
    const auto iterator = std::find_if(m_Descriptors.begin(), m_Descriptors.end(),
                                       [&descriptor](const BoundImportDescriptor& existing) {
                                           return IEquals(existing.ModuleName, descriptor.ModuleName);
                                       });
    if (iterator != m_Descriptors.end()) {
        const Rva descriptorRva = iterator->DescriptorRva;
        *iterator = std::move(descriptor);
        iterator->DescriptorRva = descriptorRva;
        MarkModified();
        return *iterator;
    }
    m_Descriptors.push_back(std::move(descriptor));
    MarkModified();
    return m_Descriptors.back();
}

bool BoundImports::Remove(std::string_view moduleName) {
    const auto iterator = std::find_if(m_Descriptors.begin(), m_Descriptors.end(),
                                       [moduleName](const BoundImportDescriptor& descriptor) {
                                           return IEquals(descriptor.ModuleName, moduleName);
                                       });
    if (iterator == m_Descriptors.end()) {
        return false;
    }
    m_Descriptors.erase(iterator);
    MarkModified();
    return true;
}

void BoundImports::Clear() {
    m_Descriptors.clear();
    MarkModified();
}

void BoundImports::MarkModified() {
    m_Status.Present = true;
    m_Status.Parsed = true;
    m_Status.MarkModified();
}

std::vector<std::string> BoundImports::ConsistencyIssues() const {
    std::vector<std::string> issues;
    for (const BoundImportDescriptor& descriptor : m_Descriptors) {
        if (descriptor.ModuleName.empty()) {
            issues.push_back("bound import descriptor has no module name");
        }
        if (descriptor.TimeDateStamp == 0) {
            issues.push_back("bound import descriptor for '" + descriptor.ModuleName +
                             "' has no timestamp");
        }
        if (descriptor.ForwarderRefs != descriptor.ForwarderTimestamps.size()) {
            issues.push_back("bound import descriptor for '" + descriptor.ModuleName +
                             "' has a forwarder count that does not match its forwarder list");
        }
    }
    return issues;
}

DirectoryBlob BoundImports::Serialize() const {
    DirectoryBlob blob;

    // Descriptor entries come first, then the module name pool. Name offsets are relative to the
    // start of the directory, which is exactly where the blob lands.
    std::size_t descriptorCount = 0;
    for (const BoundImportDescriptor& descriptor : m_Descriptors) {
        descriptorCount += 1 + descriptor.ForwarderTimestamps.size();
    }
    // A zeroed descriptor terminates the array before the name pool starts; the loader walks the
    // array until it sees a zero timestamp.
    const std::size_t tableSize = (descriptorCount + 1) * BoundDescriptorSize;
    constexpr std::size_t MaxNameOffset = 0xFFFF;

    std::vector<std::size_t> nameOffsets(m_Descriptors.size(), 0);
    std::size_t namesSize = 0;
    for (std::size_t index = 0; index < m_Descriptors.size(); ++index) {
        const std::string& name = m_Descriptors[index].ModuleName;
        if (name.empty()) {
            continue;
        }
        const std::size_t offset = tableSize + namesSize;
        if (offset > MaxNameOffset) {
            continue;
        }
        nameOffsets[index] = offset;
        namesSize += name.size() + 1;
    }

    blob.Data.resize(tableSize + namesSize, 0);
    std::size_t descriptorIndex = 0;
    for (std::size_t index = 0; index < m_Descriptors.size(); ++index) {
        const BoundImportDescriptor& descriptor = m_Descriptors[index];
        const std::size_t offset = descriptorIndex * BoundDescriptorSize;
        const std::size_t forwarders = descriptor.ForwarderTimestamps.size();

        blob.PutU32(offset + 0, descriptor.TimeDateStamp);
        blob.PutU16(offset + 4, static_cast<std::uint16_t>(nameOffsets[index]));
        blob.PutU16(offset + 6, static_cast<std::uint16_t>(forwarders));
        if (nameOffsets[index] != 0) {
            blob.PutCString(nameOffsets[index], descriptor.ModuleName);
        }

        for (std::size_t forwarder = 0; forwarder < forwarders; ++forwarder) {
            const std::size_t forwarderOffset = (descriptorIndex + 1 + forwarder) * BoundDescriptorSize;
            blob.PutU32(forwarderOffset + 0, descriptor.ForwarderTimestamps[forwarder]);
            blob.PutU16(forwarderOffset + 4, 0);
            blob.PutU16(forwarderOffset + 6, 0);
        }
        descriptorIndex += 1 + forwarders;
    }
    return blob;
}

} // namespace wefe
