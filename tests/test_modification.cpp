#include <array>

#include "samples.hpp"
#include "test_framework.hpp"

#include "wefe/wefe.hpp"

using namespace wefe;

TEST(instrumentation_emit_code) {
    PeImage image = PeImage::FromBytes(test::SampleExecutable());
    Instrumenter instrumenter(image);

    CodeWriter writer;
    writer.Nop().Ret();
    const Rva code = instrumenter.EmitCode(writer);
    EXPECT_TRUE(code != 0);
    EXPECT_TRUE(image.RvaMapped(code));
    EXPECT_EQ(image.ReadU8Rva(code), 0x90);
    EXPECT_EQ(image.ReadU8Rva(code + 1), 0xC3);
    EXPECT_TRUE(image.FindSection(".wefeinj") != nullptr);
    EXPECT_TRUE(image.Dirty());

    const Bytes rebuilt = image.Serialize();
    const PeImage reparsed = PeImage::FromBytes(rebuilt);
    ASSERT_TRUE(reparsed.FindSection(".wefeinj") != nullptr);
    EXPECT_TRUE(reparsed.Validate().Ok());
}

TEST(instrumentation_redirect_entry_point) {
    PeImage image = PeImage::FromBytes(test::SampleExecutable());
    Instrumenter instrumenter(image);

    const Rva target = instrumenter.EmitCode(Bytes{0x90, 0xC3});
    const Rva trampoline = instrumenter.RedirectEntryPoint(target);
    EXPECT_EQ(image.EntryPoint(), target);
    EXPECT_TRUE(trampoline != 0);

    // mov rax, imm64 (48 B8) followed by the original entry VA, then jmp rax (FF E0).
    EXPECT_EQ(image.ReadU8Rva(trampoline), 0x48);
    EXPECT_EQ(image.ReadU8Rva(trampoline + 1), 0xB8);
    EXPECT_EQ(image.ReadPointerRva(trampoline + 2), 0x140001000ull);
    EXPECT_EQ(image.ReadU8Rva(trampoline + 10), 0xFF);
    EXPECT_EQ(image.ReadU8Rva(trampoline + 11), 0xE0);

    const Relocations& relocations = image.RelocationDirectory();
    EXPECT_TRUE(relocations.Find(trampoline + 2) != nullptr);

    const PeImage reparsed = PeImage::FromBytes(image.Serialize());
    EXPECT_EQ(reparsed.EntryPoint(), target);
    EXPECT_TRUE(reparsed.Validate().Ok());
}

TEST(instrumentation_find_code_cave) {
    ImageBuilder builder;
    builder.SetEntryPoint(0x1000);
    Bytes code(0x100, 0xCC);
    builder.AddSection(".text", code,
                       SectionCharacteristics::Code | SectionCharacteristics::Execute |
                           SectionCharacteristics::Read);
    PeImage image = PeImage::FromBytes(builder.Build());

    Instrumenter instrumenter(image);
    const std::optional<CodeCave> cave = instrumenter.FindCodeCave(32, 16);
    ASSERT_TRUE(cave.has_value());
    EXPECT_TRUE(cave->Address >= 0x1000);
    EXPECT_TRUE(cave->Address % 16 == 0);
    EXPECT_EQ(cave->SectionName, std::string(".text"));
    EXPECT_FALSE(instrumenter.FindCodeCave(0x2000, 16).has_value());
}

TEST(instrumentation_hook_function) {
    PeImage image = PeImage::FromBytes(test::SampleExecutable());
    Instrumenter instrumenter(image);
    const Rva target = instrumenter.EmitCode(Bytes{0xC3});
    const Rva site = instrumenter.HookFunction(0x1000, target);
    EXPECT_EQ(site, 0x1000u);
    EXPECT_EQ(image.ReadU8Rva(0x1000), 0xE9);
    EXPECT_TRUE(image.Validate().Ok());
}

TEST(instrumentation_registers_metadata) {
    PeImage image = PeImage::FromBytes(test::SampleExecutable());
    Instrumenter instrumenter(image);
    const Rva code = instrumenter.EmitCode(Bytes{0xC3});

    instrumenter.RegisterFunction(code, code + 1);
    instrumenter.RegisterGuardCfFunction(code);
    instrumenter.ExportFunction("Instrumented", code);
    instrumenter.AddRelocation(code);

    EXPECT_TRUE(image.Exceptions().FindFunction(code) != nullptr);
    EXPECT_TRUE(image.LoadConfig().GuardCfFunctions().size() == 1);
    EXPECT_TRUE(image.ExportDirectory().Find("Instrumented") != nullptr);
    EXPECT_TRUE(image.RelocationDirectory().Find(code) != nullptr);

    const Bytes rebuilt = image.Serialize();
    const PeImage reparsed = PeImage::FromBytes(rebuilt);
    EXPECT_TRUE(reparsed.Exceptions().FindFunction(code) != nullptr);
    EXPECT_TRUE(reparsed.LoadConfig().GuardCfFunctions().size() == 1);
    EXPECT_TRUE(reparsed.ExportDirectory().Find("Instrumented") != nullptr);
}

TEST(modification_imports_used_by_code) {
    PeImage image = PeImage::FromBytes(test::SampleExecutable());
    Instrumenter instrumenter(image);
    const Rva slot = instrumenter.ImportSlot("KERNEL32.dll", "Sleep");
    EXPECT_TRUE(image.RvaMapped(slot));

    const Va thunk = image.ReadPointerRva(slot);
    EXPECT_TRUE(image.RvaMapped(static_cast<Rva>(thunk)));
    EXPECT_EQ(image.ReadStringRva(static_cast<Rva>(thunk) + 2), std::string("Sleep"));

    const PeImage reparsed = PeImage::FromBytes(image.Serialize());
    EXPECT_TRUE(reparsed.ImportDirectory().FindSymbol("KERNEL32.dll", "Sleep") != nullptr);
}

TEST(modification_add_section_characteristics) {
    PeImage image = PeImage::FromBytes(test::SampleExecutable());
    Instrumenter instrumenter(image);
    Section& data = instrumenter.AddDataSection(".cfg", Bytes{1, 2, 3, 4});
    EXPECT_TRUE(data.IsWritable());
    EXPECT_TRUE(data.IsReadable());

    Section& code = instrumenter.AddCodeSection(".stub", Bytes{0xC3});
    EXPECT_TRUE(code.IsExecutable());
    EXPECT_EQ(code.VirtualAddress() % 0x1000, 0u);

    const PeImage reparsed = PeImage::FromBytes(image.Serialize());
    EXPECT_TRUE(reparsed.FindSection(".cfg") != nullptr);
    EXPECT_TRUE(reparsed.FindSection(".stub") != nullptr);
    EXPECT_TRUE(reparsed.Validate().Ok());
}

TEST(modification_noop_write_is_byte_identical) {
    const Bytes sample = test::SampleExecutable();
    const PeImage image = PeImage::FromBytes(sample);
    EXPECT_FALSE(image.Dirty());
    EXPECT_TRUE(image.Serialize() == sample);
}

TEST(build_noop_preserves_summary_and_bytes) {
    const Bytes sample = test::SampleExecutable();
    const PeImage image = PeImage::FromBytes(sample);
    WriteOptions options;
    options.RecomputeChecksum = false;
    const WriteResult result = image.Build(options);
    EXPECT_TRUE(result.Data == sample);
    EXPECT_FALSE(result.RelaidOut);
}

TEST(modification_consistency_check_reports_issues) {
    PeImage image = PeImage::FromBytes(test::SampleExecutable());
    Instrumenter instrumenter(image);
    EXPECT_TRUE(instrumenter.CheckConsistency().empty());

    Section writable(".rwx", SectionCharacteristics::Code | SectionCharacteristics::Execute |
                                SectionCharacteristics::Read | SectionCharacteristics::Write);
    writable.SetData(Bytes{0xCC});
    image.AddSection(std::move(writable));
    EXPECT_FALSE(instrumenter.CheckConsistency().empty());
}

TEST(modification_notes_for_image_kinds) {
    PeImage driver = PeImage::FromBytes(test::SampleDriver());
    Instrumenter driverInstrumenter(driver);
    EXPECT_FALSE(driverInstrumenter.Notes().Notes.empty());

    PeImage uefi = PeImage::FromBytes(test::SampleUefiApplication());
    Instrumenter uefiInstrumenter(uefi);
    EXPECT_FALSE(uefiInstrumenter.Notes().Notes.empty());
}

TEST(modification_tls_and_resources_combined) {
    PeImage image = PeImage::FromBytes(test::SampleDll());
    image.AddTlsCallback(0x1000);
    image.AddResource(ResourceType::Version, 1, 0x0409, Bytes{0x00, 0x01});
    const Rva iat = image.AddImport("KERNEL32.dll", "Sleep");
    EXPECT_TRUE(iat != 0);

    const PeImage reparsed = PeImage::FromBytes(image.Serialize());
    EXPECT_TRUE(reparsed.Tls().Present());
    EXPECT_TRUE(reparsed.ResourceDirectory().Present());
    EXPECT_TRUE(reparsed.ImportDirectory().Present());
    EXPECT_TRUE(reparsed.Validate().Ok());
}
