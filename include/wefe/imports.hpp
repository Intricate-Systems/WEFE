#pragma once

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include "wefe/directories.hpp"
#include "wefe/types.hpp"

namespace wefe {

class PeImage;

struct ImportSymbol {
    std::string Name;
    std::uint16_t Ordinal = 0;
    std::uint16_t Hint = 0;
    bool ByOrdinal = false;
    Rva IatRva = 0;
    Rva LookupRva = 0;
    Rva HintNameRva = 0;

    friend bool operator==(const ImportSymbol&, const ImportSymbol&) = default;
};

struct ImportLibrary {
    std::string Name;
    std::uint32_t TimeDateStamp = 0;
    std::uint32_t ForwarderChain = 0;
    Rva DescriptorRva = 0;
    Rva NameRva = 0;
    Rva LookupTableRva = 0;
    Rva AddressTableRva = 0;
    std::vector<ImportSymbol> Symbols;

    // True when the descriptor was synthesized by WEFE and owns its lookup/address tables.
    bool Added = false;

    friend bool operator==(const ImportLibrary&, const ImportLibrary&) = default;
};

struct DelayImportLibrary {
    std::string Name;
    std::uint32_t Attributes = 0;
    std::uint32_t TimeDateStamp = 0;
    Rva DescriptorRva = 0;
    Rva NameRva = 0;
    Rva ModuleHandleRva = 0;
    Rva AddressTableRva = 0;
    Rva NameTableRva = 0;
    Rva BoundAddressTableRva = 0;
    Rva UnloadAddressTableRva = 0;
    std::vector<ImportSymbol> Symbols;
    bool Added = false;
};

struct BoundImportDescriptor {
    std::string ModuleName;
    std::uint32_t TimeDateStamp = 0;
    std::uint16_t ForwarderRefs = 0;
    Rva DescriptorRva = 0;
    std::vector<std::uint32_t> ForwarderTimestamps;
};

class Imports {
public:
    Imports() = default;

    [[nodiscard]] static Imports Parse(const PeImage& image);

    [[nodiscard]] const DirectoryStatus& Status() const noexcept { return m_Status; }

    [[nodiscard]] bool Present() const noexcept { return m_Status.Present; }

    [[nodiscard]] bool Parsed() const noexcept { return m_Status.Parsed; }

    [[nodiscard]] bool Modified() const noexcept { return m_Status.Modified; }

    [[nodiscard]] const std::string& Warning() const noexcept { return m_Status.Warning; }

    [[nodiscard]] const std::vector<ImportLibrary>& Libraries() const noexcept { return m_Libraries; }

    [[nodiscard]] std::size_t LibraryCount() const noexcept { return m_Libraries.size(); }

    [[nodiscard]] std::size_t SymbolCount() const noexcept;

    [[nodiscard]] const ImportLibrary* FindLibrary(std::string_view name) const;

    [[nodiscard]] const ImportSymbol* FindSymbol(std::string_view library, std::string_view symbol) const;

    // Adds a name import. Existing library descriptors keep their original IAT; new symbols are
    // published through a fresh descriptor so already-linked call sites stay valid. Returns the RVA
    // of the IAT slot that will hold the resolved address. The slot is reserved by the image inside
    // an appended data section, so the address is stable before serialization.
    Rva AddSymbol(std::string library, std::string symbol, std::uint16_t hint = 0);

    Rva AddOrdinal(std::string library, std::uint16_t ordinal);

    // Registers a fully laid-out descriptor (used by PeImage after reserving IPT/IAT space).
    ImportLibrary& AddLibraryDescriptor(std::string name, Rva nameRva, Rva lookupTableRva,
                                        Rva addressTableRva);

    ImportLibrary& AcquireAddedLibrary(std::string_view name);

    ImportSymbol& RecordAddedSymbol(ImportLibrary& library, ImportSymbol symbol);

    void MarkModified();

    bool RemoveLibrary(std::string_view name);

    // Descriptors must be sorted by name for the loader's binary search in some configurations;
    // WEFE sorts on serialization and exposes the check for validation.
    [[nodiscard]] std::vector<std::string> ConsistencyIssues() const;

    [[nodiscard]] DirectoryBlob Serialize() const;

private:
    DirectoryStatus m_Status;
    std::vector<ImportLibrary> m_Libraries;
};

class DelayImports {
public:
    DelayImports() = default;

    [[nodiscard]] static DelayImports Parse(const PeImage& image);

    [[nodiscard]] const DirectoryStatus& Status() const noexcept { return m_Status; }

    [[nodiscard]] bool Present() const noexcept { return m_Status.Present; }

    [[nodiscard]] bool Parsed() const noexcept { return m_Status.Parsed; }

    [[nodiscard]] bool Modified() const noexcept { return m_Status.Modified; }

    [[nodiscard]] const std::string& Warning() const noexcept { return m_Status.Warning; }

    [[nodiscard]] const std::vector<DelayImportLibrary>& Libraries() const noexcept { return m_Libraries; }

    [[nodiscard]] const DelayImportLibrary* FindLibrary(std::string_view name) const;

    // Appends a delay-load descriptor; returns the IAT slot RVA for the new symbol.
    Rva AddSymbol(std::string library, std::string symbol, std::uint16_t hint = 0);

    DelayImportLibrary& AcquireAddedLibrary(std::string_view name);

    DelayImportLibrary& AddLibraryDescriptor(std::string name, Rva nameRva, Rva lookupTableRva,
                                             Rva addressTableRva);

    DelayImportLibrary& AddLibraryDescriptor(DelayImportLibrary library);

    DelayImportLibrary& AcquireLibrary(std::string_view name);

    void MarkModified();

    [[nodiscard]] DirectoryBlob Serialize() const;

private:
    DirectoryStatus m_Status;
    std::vector<DelayImportLibrary> m_Libraries;
};

class BoundImports {
public:
    BoundImports() = default;

    [[nodiscard]] static BoundImports Parse(const PeImage& image);

    [[nodiscard]] const DirectoryStatus& Status() const noexcept { return m_Status; }

    [[nodiscard]] bool Present() const noexcept { return m_Status.Present; }

    [[nodiscard]] bool Parsed() const noexcept { return m_Status.Parsed; }

    [[nodiscard]] bool Modified() const noexcept { return m_Status.Modified; }

    [[nodiscard]] const std::string& Warning() const noexcept { return m_Status.Warning; }

    [[nodiscard]] const std::vector<BoundImportDescriptor>& Descriptors() const noexcept { return m_Descriptors; }

    [[nodiscard]] const BoundImportDescriptor* Find(std::string_view moduleName) const;

    // Records that the module was bound against a specific build of the target DLL. Forwarder
    // timestamps describe the DLLs that the target forwards to and may be left empty.
    BoundImportDescriptor& Add(std::string moduleName, std::uint32_t timeDateStamp,
                               std::vector<std::uint32_t> forwarderTimestamps = {});

    BoundImportDescriptor& Add(BoundImportDescriptor descriptor);

    bool Remove(std::string_view moduleName);

    // Drops all bound import information, the usual prerequisite for re-binding or hashing.
    void Clear();

    void MarkModified();

    [[nodiscard]] std::vector<std::string> ConsistencyIssues() const;

    [[nodiscard]] DirectoryBlob Serialize() const;

private:
    DirectoryStatus m_Status;
    std::vector<BoundImportDescriptor> m_Descriptors;
};

} // namespace wefe
