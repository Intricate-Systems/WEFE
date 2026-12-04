#pragma once

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include "wefe/byteio.hpp"
#include "wefe/types.hpp"

namespace wefe {

struct BuilderImportSymbol {
    std::string Name;
    std::uint16_t Ordinal = 0;
    std::uint16_t Hint = 0;
    bool ByOrdinal = false;
};

struct BuilderImportLibrary {
    std::string Name;
    std::vector<BuilderImportSymbol> Symbols;
};

struct BuilderExport {
    std::string Name;
    Rva Address = 0;
    std::string Forwarder;
    std::uint32_t Ordinal = 0;
};

struct BuilderRelocation {
    Rva Address = 0;
    RelocationType Type = RelocationType::Dir64;
};

// Synthesizes PE32+ images from scratch. Useful for tests, fixtures and tooling that needs a
// structurally valid image without a Windows toolchain.
class ImageBuilder {
public:
    explicit ImageBuilder(Subsystem subsystem = Subsystem::WindowsCui);

    void SetSubsystem(Subsystem subsystem) noexcept;
    void SetMachine(Machine machine) noexcept;
    void SetImageBase(std::uint64_t imageBase) noexcept;
    void SetEntryPoint(Rva rva) noexcept;
    void SetDll(bool dll) noexcept;
    void SetConsoleApplication() noexcept;
    void SetDriver(std::uint16_t osMajor = 10) noexcept;
    void SetUefiApplication() noexcept;
    void SetSectionAlignment(std::uint32_t value) noexcept;
    void SetFileAlignment(std::uint32_t value) noexcept;
    void SetTimestamp(std::uint32_t value) noexcept;
    void SetChecksumEnabled(bool enabled) noexcept;
    void SetPdbPath(std::string path);
    void AddDllCharacteristic(DllCharacteristics characteristic) noexcept;
    void AddFileCharacteristic(FileCharacteristics characteristic) noexcept;
    void SetStackSizes(std::uint64_t reserve, std::uint64_t commit) noexcept;

    // Adds a section; sections are laid out in insertion order starting after the headers.
    void AddSection(std::string name, Bytes data, SectionCharacteristics characteristics);

    void AddImport(std::string library, BuilderImportSymbol symbol);

    void AddExport(BuilderExport symbol);

    void AddRelocation(BuilderRelocation relocation);

    // Registers TLS with the given callbacks; the index variable and template live in .tls.
    void SetTlsCallbacks(const std::vector<Rva>& callbacks);

    // Optional raw DOS stub placed between the DOS header and the PE signature.
    void SetDosStub(Bytes stub);

    // Produces the complete image. Section contents, imports, exports, relocations and TLS are
    // synthesized and the headers are computed.
    [[nodiscard]] Bytes Build() const;

private:
    struct SectionSpec {
        std::string Name;
        Bytes Data;
        SectionCharacteristics Characteristics;
    };

    Subsystem m_Subsystem;
    Machine m_Machine = Machine::Amd64;
    std::uint64_t m_ImageBase = 0x140000000ull;
    Rva m_EntryPoint = 0;
    bool m_Dll = false;
    bool m_Checksum = true;
    std::uint32_t m_SectionAlignment = 0x1000;
    std::uint32_t m_FileAlignment = 0x200;
    std::uint32_t m_Timestamp = 0x5F000000u;
    std::uint16_t m_OsMajorVersion = 6;
    std::uint16_t m_OsMinorVersion = 0;
    std::uint64_t m_StackReserve = 0x100000;
    std::uint64_t m_StackCommit = 0x1000;
    FileCharacteristics m_FileCharacteristics = FileCharacteristics::ExecutableImage |
                                                FileCharacteristics::LargeAddressAware;
    DllCharacteristics m_DllCharacteristics = DllCharacteristics::DynamicBase |
                                              DllCharacteristics::NxCompat |
                                              DllCharacteristics::HighEntropyVa;
    std::vector<SectionSpec> m_Sections;
    std::vector<BuilderImportLibrary> m_Imports;
    std::vector<BuilderExport> m_Exports;
    std::vector<BuilderRelocation> m_Relocations;
    std::vector<Rva> m_TlsCallbacks;
    bool m_TlsEnabled = false;
    std::string m_PdbPath;
    Bytes m_DosStub;
};

} // namespace wefe
