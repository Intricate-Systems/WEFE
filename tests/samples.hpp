#pragma once

#include <cstdint>
#include <string>

#include "wefe/builder.hpp"
#include "wefe/types.hpp"

namespace wefe::test {

// A console executable with code, read-only data, imports, exports, relocations, TLS, unwind
// records and a PDB path. Used as the canonical well-formed sample.
inline Bytes SampleExecutable() {
    ImageBuilder builder(Subsystem::WindowsCui);
    builder.SetEntryPoint(0x1000);
    builder.SetTimestamp(0x5F5E1000u);
    builder.SetPdbPath("D:\\build\\wefe-sample.pdb");
    builder.AddSection(".text",
                       Bytes{0x48, 0x31, 0xC0, // xor rax, rax
                             0xC3},            // ret
                       SectionCharacteristics::Code | SectionCharacteristics::Execute |
                           SectionCharacteristics::Read);
    builder.AddSection(".rdata", Bytes{'W', 'E', 'F', 'E', 0},
                       SectionCharacteristics::InitializedData | SectionCharacteristics::Read);
    builder.AddImport("KERNEL32.dll", BuilderImportSymbol{"ExitProcess", 0, 0, false});
    builder.AddImport("KERNEL32.dll", BuilderImportSymbol{"GetStdHandle", 0, 1, false});
    builder.AddImport("USER32.dll", BuilderImportSymbol{"MessageBoxA", 0, 0, false});
    builder.AddImport("NTDLL.dll", BuilderImportSymbol{"", 0x12, 0, true});
    builder.AddExport(BuilderExport{"SampleFunction", 0x1000, "", 1});
    builder.AddExport(BuilderExport{"Forwarded", 0, "KERNEL32.ExitProcess", 2});
    builder.AddRelocation(BuilderRelocation{0x1002, RelocationType::Dir64});
    builder.SetTlsCallbacks({0x1000});
    return builder.Build();
}

inline Bytes SampleDll() {
    ImageBuilder builder(Subsystem::WindowsCui);
    builder.SetDll(true);
    builder.SetEntryPoint(0x1000);
    builder.AddSection(".text",
                       Bytes{0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3},
                       SectionCharacteristics::Code | SectionCharacteristics::Execute |
                           SectionCharacteristics::Read);
    builder.AddExport(BuilderExport{"DllMain", 0x1000, "", 1});
    return builder.Build();
}

inline Bytes SampleDriver() {
    ImageBuilder builder;
    builder.SetDriver(10);
    builder.SetImageBase(0x140000000ull);
    builder.SetEntryPoint(0x1000);
    builder.AddSection(".text",
                       Bytes{0xC3},
                       SectionCharacteristics::Code | SectionCharacteristics::Execute |
                           SectionCharacteristics::Read);
    return builder.Build();
}

inline Bytes SampleUefiApplication() {
    ImageBuilder builder;
    builder.SetUefiApplication();
    builder.SetEntryPoint(0x1000);
    builder.AddSection(".text",
                       Bytes{0x48, 0x31, 0xC0, 0xC3},
                       SectionCharacteristics::Code | SectionCharacteristics::Execute |
                           SectionCharacteristics::Read);
    return builder.Build();
}

} // namespace wefe::test
