// Regenerates the seed corpus for wefe_fuzz_load. Build it against a normal (non-fuzzer) build of
// the library, because the fuzzer configuration instruments the library for coverage and cannot
// link this utility:
//
//   clang-cl /nologo /std:c++20 /MD /EHsc /Iinclude generate_corpus.cpp ../build/wefe.lib
//   generate_corpus.exe corpus
//
// The seeds are structurally valid PE32+ images of every supported flavour plus a few damaged
// headers that exercise the validation and bounds-checking paths.

#include <cstdio>
#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

#include "wefe/builder.hpp"
#include "wefe/wefe.hpp"

namespace {

void Write(const std::filesystem::path& directory, const std::string& name,
           const wefe::Bytes& data) {
    std::ofstream stream(directory / name, std::ios::binary | std::ios::trunc);
    if (!data.empty()) {
        stream.write(reinterpret_cast<const char*>(data.data()),
                     static_cast<std::streamsize>(data.size()));
    }
    std::printf("%-28s %zu bytes\n", name.c_str(), data.size());
}

wefe::Bytes Executable() {
    wefe::ImageBuilder builder(wefe::Subsystem::WindowsCui);
    builder.SetEntryPoint(0x1000);
    builder.SetPdbPath("D:\\build\\seed.pdb");
    builder.AddSection(".text", wefe::Bytes{0x48, 0x31, 0xC0, 0xC3},
                       wefe::SectionCharacteristics::Code | wefe::SectionCharacteristics::Execute |
                           wefe::SectionCharacteristics::Read);
    builder.AddSection(".rdata", wefe::Bytes{'W', 'E', 'F', 'E', 0},
                       wefe::SectionCharacteristics::InitializedData |
                           wefe::SectionCharacteristics::Read);
    builder.AddImport("KERNEL32.dll", wefe::BuilderImportSymbol{"ExitProcess", 0, 0, false});
    builder.AddImport("NTDLL.dll", wefe::BuilderImportSymbol{"", 0x12, 0, true});
    builder.AddExport(wefe::BuilderExport{"SeedFunction", 0x1000, "", 1});
    builder.AddRelocation(wefe::BuilderRelocation{0x1002, wefe::RelocationType::Dir64});
    builder.SetTlsCallbacks({0x1000});
    return builder.Build();
}

wefe::Bytes Dll() {
    wefe::ImageBuilder builder(wefe::Subsystem::WindowsCui);
    builder.SetDll(true);
    builder.SetEntryPoint(0x1000);
    builder.AddSection(".text", wefe::Bytes{0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3},
                       wefe::SectionCharacteristics::Code | wefe::SectionCharacteristics::Execute |
                           wefe::SectionCharacteristics::Read);
    builder.AddExport(wefe::BuilderExport{"DllMain", 0x1000, "", 1});
    return builder.Build();
}

} // namespace

int main(int argc, char** argv) {
    const std::filesystem::path directory = argc > 1 ? argv[1] : "corpus";
    std::error_code error;
    std::filesystem::create_directories(directory, error);
    if (error) {
        std::fprintf(stderr, "cannot create %s\n", directory.string().c_str());
        return 1;
    }

    const wefe::Bytes executable = Executable();
    Write(directory, "seed-executable.bin", executable);
    Write(directory, "seed-dll.bin", Dll());

    wefe::ImageBuilder driver;
    driver.SetDriver(10);
    driver.SetEntryPoint(0x1000);
    driver.AddSection(".text", wefe::Bytes{0xC3},
                      wefe::SectionCharacteristics::Code | wefe::SectionCharacteristics::Execute |
                          wefe::SectionCharacteristics::Read);
    Write(directory, "seed-driver.bin", driver.Build());

    wefe::ImageBuilder uefi;
    uefi.SetUefiApplication();
    uefi.SetEntryPoint(0x1000);
    uefi.AddSection(".text", wefe::Bytes{0x48, 0x31, 0xC0, 0xC3},
                    wefe::SectionCharacteristics::Code | wefe::SectionCharacteristics::Execute |
                        wefe::SectionCharacteristics::Read);
    Write(directory, "seed-uefi.bin", uefi.Build());

    // A header-only image and a zero-length file exercise the "too small" paths.
    Write(directory, "seed-empty.bin", wefe::Bytes{});
    Write(directory, "seed-mz-only.bin", wefe::Bytes{'M', 'Z', 0x90, 0x00});

    // Damaged variants of the executable seed.
    if (executable.size() > 0x200) {
        wefe::Bytes badSectionCount = executable;
        badSectionCount[0x3C + 4 + 2] = 0xFF;
        badSectionCount[0x3C + 4 + 3] = 0x7F;
        Write(directory, "seed-bad-section-count.bin", badSectionCount);

        wefe::Bytes badMagic = executable;
        badMagic[0x3C] = 0x00;
        Write(directory, "seed-bad-pe-offset.bin", badMagic);

        wefe::Bytes truncated(executable.begin(), executable.begin() + 0x180);
        Write(directory, "seed-truncated-headers.bin", truncated);
    }
    return 0;
}
