#include <cctype>
#include <filesystem>
#include <string>
#include <string_view>
#include <vector>

#include "helpers.hpp"
#include "samples.hpp"
#include "test_framework.hpp"

#include "wefe/wefe.hpp"

using namespace wefe;

namespace {

std::filesystem::path Fixture(const char* name) {
    return std::filesystem::path(WEFE_TEST_FIXTURE_DIR) / name;
}

const PInvokeDeclaration* FindDeclaration(const std::vector<PInvokeDeclaration>& declarations,
                                          std::string_view method) {
    for (const PInvokeDeclaration& declaration : declarations) {
        if (declaration.ManagedMethod == method) {
            return &declaration;
        }
    }
    return nullptr;
}

const PInvokeBinding* FindBinding(const PInvokeReport& report, std::string_view method) {
    for (const PInvokeBinding& binding : report.Bindings) {
        if (binding.Declaration.ManagedMethod == method) {
            return &binding;
        }
    }
    return nullptr;
}

const PInvokeNativeModule* FindModule(const PInvokeReport& report, std::string_view name) {
    for (const PInvokeNativeModule& module : report.Modules) {
        if (module.Name == name) {
            return &module;
        }
    }
    return nullptr;
}

const PInvokeStructLayout* FindStruct(const PInvokeReport& report, std::string_view name) {
    for (const PInvokeStructLayout& layout : report.Structs) {
        if (layout.Name == name) {
            return &layout;
        }
    }
    return nullptr;
}

bool HasIssue(const PInvokeReport& report, std::string_view code, std::string_view text) {
    for (const PInvokeIssue& issue : report.Issues) {
        if (issue.Code == code && issue.Message.find(text) != std::string::npos) {
            return true;
        }
    }
    return false;
}

bool HasCode(const PInvokeReport& report, std::string_view code) {
    for (const PInvokeIssue& issue : report.Issues) {
        if (issue.Code == code) {
            return true;
        }
    }
    return false;
}

std::string LowerAscii(std::string_view text) {
    std::string result;
    result.reserve(text.size());
    for (const char character : text) {
        result.push_back(
            static_cast<char>(std::tolower(static_cast<unsigned char>(character))));
    }
    return result;
}

std::filesystem::path System32() {
    const std::filesystem::path path("C:/Windows/System32");
    std::error_code error;
    if (std::filesystem::is_directory(path, error)) {
        return path;
    }
    return {};
}

std::filesystem::path SysWow64() {
    const std::filesystem::path path("C:/Windows/SysWOW64");
    std::error_code error;
    if (std::filesystem::is_directory(path, error)) {
        return path;
    }
    return {};
}

} // namespace

TEST(pinvoke_pe32_assembly_parses) {
    const PeImage assembly = PeImage::FromFile(Fixture("PInvokeSample.dll"));
    EXPECT_TRUE(assembly.IsValid());
    EXPECT_FALSE(assembly.IsPe32Plus());
    EXPECT_EQ(assembly.MachineType(), Machine::I386);
    ASSERT_TRUE(assembly.Clr().Present());
    EXPECT_TRUE(assembly.Clr().Parsed());
}

TEST(pinvoke_reads_metadata_declarations) {
    const PeImage assembly = PeImage::FromFile(Fixture("PInvokeSample.dll"));
    ASSERT_TRUE(assembly.Clr().Parsed());
    const std::vector<PInvokeDeclaration> declarations =
        ReadPInvokeDeclarations(assembly.Clr());
    ASSERT_EQ(declarations.size(), static_cast<std::size_t>(10));

    const PInvokeDeclaration* getModule = FindDeclaration(declarations, "GetModuleHandleW");
    ASSERT_TRUE(getModule != nullptr);
    EXPECT_EQ(getModule->ManagedType, std::string("PInvokeSample.Native"));
    EXPECT_EQ(getModule->Module, std::string("kernel32.dll"));
    EXPECT_EQ(getModule->EntryPoint, std::string("GetModuleHandleW"));
    EXPECT_EQ(getModule->CharSet, PInvokeCharSet::Unicode);
    EXPECT_TRUE(getModule->SupportsLastError);
    EXPECT_FALSE(getModule->NoMangle);
    EXPECT_EQ(getModule->CallingConvention, PInvokeCallingConvention::Winapi);
    EXPECT_EQ(getModule->ParameterCount, 1u);
    ASSERT_EQ(getModule->ParameterTypes.size(), static_cast<std::size_t>(1));
    EXPECT_EQ(getModule->ParameterTypes[0], std::string("string"));
    EXPECT_EQ(getModule->ReturnType, std::string("IntPtr"));
    EXPECT_TRUE(getModule->SignatureValid);

    const PInvokeDeclaration* tickCount = FindDeclaration(declarations, "GetTickCount");
    ASSERT_TRUE(tickCount != nullptr);
    EXPECT_TRUE(tickCount->NoMangle);
    EXPECT_EQ(tickCount->ParameterCount, 0u);
    EXPECT_EQ(tickCount->ReturnType, std::string("uint"));

    const PInvokeDeclaration* add = FindDeclaration(declarations, "add");
    ASSERT_TRUE(add != nullptr);
    EXPECT_EQ(add->Module, std::string("sample_native.dll"));
    EXPECT_EQ(add->CallingConvention, PInvokeCallingConvention::Cdecl);
    EXPECT_EQ(add->ParameterCount, 2u);
    ASSERT_EQ(add->ParameterTypes.size(), static_cast<std::size_t>(2));
    EXPECT_EQ(add->ParameterTypes[0], std::string("int"));
    EXPECT_EQ(add->ParameterTypes[1], std::string("int"));
    EXPECT_EQ(add->ReturnType, std::string("int"));

    const PInvokeDeclaration* ordinal = FindDeclaration(declarations, "MissingOrdinal");
    ASSERT_TRUE(ordinal != nullptr);
    EXPECT_TRUE(ordinal->ByOrdinal);
    EXPECT_EQ(ordinal->Ordinal, 65535u);

    const PInvokeDeclaration* lowerCase = FindDeclaration(declarations, "LowerCaseTickCount");
    ASSERT_TRUE(lowerCase != nullptr);
    EXPECT_EQ(lowerCase->EntryPoint, std::string("gettickcount"));
    EXPECT_TRUE(lowerCase->NoMangle);

    const PInvokeDeclaration* duplicate = FindDeclaration(declarations, "DuplicateTickCount");
    ASSERT_TRUE(duplicate != nullptr);
    EXPECT_EQ(duplicate->EntryPoint, std::string("GetTickCount"));
    EXPECT_EQ(duplicate->ReturnType, std::string("long"));
    EXPECT_EQ(duplicate->ParameterCount, 0u);

    const PInvokeDeclaration* useStruct = FindDeclaration(declarations, "UseSampleInfo");
    ASSERT_TRUE(useStruct != nullptr);
    ASSERT_EQ(useStruct->ParameterTypes.size(), static_cast<std::size_t>(1));
    EXPECT_EQ(useStruct->ParameterTypes[0], std::string("PInvokeSample.SampleInfo"));
}

TEST(pinvoke_audit_resolves_system_exports) {
    const std::filesystem::path system32 = System32();
    if (system32.empty()) {
        return;
    }
    const PeImage assembly = PeImage::FromFile(Fixture("PInvokeSample.dll"));
    PInvokeAuditOptions options;
    options.SearchDirectories.push_back(system32);
    const PInvokeReport report = AuditPInvokes(assembly, options);

    EXPECT_EQ(report.TargetArchitecture, PInvokeTargetArch::AnyCpu);
    EXPECT_EQ(report.Bindings.size(), static_cast<std::size_t>(10));
    ASSERT_EQ(report.SearchDirectories.size(), static_cast<std::size_t>(1));

    const PInvokeBinding* getModule = FindBinding(report, "GetModuleHandleW");
    ASSERT_TRUE(getModule != nullptr);
    EXPECT_TRUE(getModule->Resolved);
    EXPECT_EQ(getModule->ResolvedExport, std::string("GetModuleHandleW"));
    EXPECT_TRUE(getModule->ArchitectureCompatible);

    const PInvokeBinding* tickCount = FindBinding(report, "GetTickCount");
    ASSERT_TRUE(tickCount != nullptr);
    EXPECT_TRUE(tickCount->Resolved);

    const PInvokeBinding* missing = FindBinding(report, "Missing");
    ASSERT_TRUE(missing != nullptr);
    EXPECT_FALSE(missing->Resolved);
    EXPECT_TRUE(HasIssue(report, "export.missing", "DefinitelyMissingExport_XYZ"));

    const PInvokeBinding* ordinal = FindBinding(report, "MissingOrdinal");
    ASSERT_TRUE(ordinal != nullptr);
    EXPECT_FALSE(ordinal->Resolved);
    EXPECT_TRUE(HasIssue(report, "export.missing", "#65535"));

    const PInvokeBinding* add = FindBinding(report, "add");
    ASSERT_TRUE(add != nullptr);
    EXPECT_FALSE(add->Resolved);
    EXPECT_TRUE(HasIssue(report, "module.missing", "sample_native.dll"));

    // A wrong-case entry point is reported with the export that was probably meant.
    const PInvokeBinding* lowerCase = FindBinding(report, "LowerCaseTickCount");
    ASSERT_TRUE(lowerCase != nullptr);
    EXPECT_FALSE(lowerCase->Resolved);
    EXPECT_TRUE(HasIssue(report, "export.missing", "differs only in case"));
    EXPECT_TRUE(HasIssue(report, "export.missing", "'GetTickCount'"));

    // The same native entry point declared twice with different signatures.
    EXPECT_TRUE(HasIssue(report, "declaration.duplicate", "different signatures"));

    // Forwarders are followed through the whole chain to the implementing module.
    const PInvokeBinding* threadpool = FindBinding(report, "CloseThreadpool");
    ASSERT_TRUE(threadpool != nullptr);
    EXPECT_TRUE(threadpool->Resolved);
    EXPECT_TRUE(threadpool->Forwarded);
    EXPECT_TRUE(threadpool->ForwarderChain.find("->") != std::string::npos);
    EXPECT_TRUE(threadpool->Note.find("verified") != std::string::npos);

    EXPECT_FALSE(report.Ok());
    EXPECT_TRUE(report.ErrorCount() >= 4);
    EXPECT_TRUE(report.WarningCount() >= 2);
}

TEST(pinvoke_struct_layouts_are_reported) {
    const PeImage assembly = PeImage::FromFile(Fixture("PInvokeSample.dll"));
    const PInvokeReport report = AuditPInvokes(assembly);

    ASSERT_EQ(report.Structs.size(), static_cast<std::size_t>(2));

    const PInvokeStructLayout* sample = FindStruct(report, "PInvokeSample.SampleInfo");
    ASSERT_TRUE(sample != nullptr);
    EXPECT_EQ(sample->Size, 8u);
    EXPECT_EQ(sample->Pack, 8u);
    EXPECT_FALSE(sample->Explicit);
    EXPECT_FALSE(sample->Blittable);
    ASSERT_EQ(sample->Fields.size(), static_cast<std::size_t>(2));
    EXPECT_EQ(sample->Fields[0].Name, std::string("Size"));
    EXPECT_EQ(sample->Fields[0].Offset, 0u);
    EXPECT_EQ(sample->Fields[0].Size, 4u);
    EXPECT_EQ(sample->Fields[1].Name, std::string("Flag"));
    EXPECT_EQ(sample->Fields[1].Offset, 4u);
    EXPECT_EQ(sample->Fields[1].Size, 4u);
    EXPECT_FALSE(sample->Fields[1].Blittable);
    EXPECT_TRUE(HasIssue(report, "struct.non_blittable", "Flag"));

    // AnyCpu cannot know the pointer width, so the layout is reported as process dependent.
    const PInvokeStructLayout* pointer = FindStruct(report, "PInvokeSample.PointerInfo");
    ASSERT_TRUE(pointer != nullptr);
    EXPECT_TRUE(pointer->PointerSizeDependent);
    EXPECT_EQ(pointer->Size, 8u);
    EXPECT_TRUE(HasIssue(report, "struct.pointer_size", "PointerInfo"));
}

TEST(pinvoke_target_architecture_override) {
    const std::filesystem::path syswow64 = SysWow64();
    if (syswow64.empty()) {
        return;
    }
    const PeImage assembly = PeImage::FromFile(Fixture("PInvokeSample.dll"));
    PInvokeAuditOptions options;
    options.SearchDirectories.push_back(syswow64);
    options.TargetArchitectureOverride = PInvokeTargetArch::X86;
    const PInvokeReport report = AuditPInvokes(assembly, options);

    EXPECT_EQ(report.TargetArchitecture, PInvokeTargetArch::X86);
    const PInvokeNativeModule* kernel32 = FindModule(report, "kernel32.dll");
    ASSERT_TRUE(kernel32 != nullptr);
    EXPECT_EQ(kernel32->MachineType, Machine::I386);
}

TEST(pinvoke_audit_without_search_directories_reports_modules) {
    const PeImage assembly = PeImage::FromFile(Fixture("PInvokeSample.dll"));
    PInvokeAuditOptions options;
    const PInvokeReport report = AuditPInvokes(assembly, options);

    EXPECT_EQ(report.Bindings.size(), static_cast<std::size_t>(10));
    EXPECT_TRUE(HasIssue(report, "module.missing", "kernel32.dll"));
    EXPECT_TRUE(HasIssue(report, "module.missing", "sample_native.dll"));
    EXPECT_FALSE(report.Ok());
}

TEST(pinvoke_audit_rejects_native_image) {
    const PeImage native = PeImage::FromBytes(test::SampleExecutable());
    const PInvokeReport report = AuditPInvokes(native);
    EXPECT_TRUE(HasIssue(report, "assembly.not_managed", "not a managed assembly"));
    EXPECT_TRUE(report.Bindings.empty());
    EXPECT_FALSE(report.Ok());
}

TEST(pinvoke_pe32_is_read_only) {
    const PeImage assembly = PeImage::FromFile(Fixture("PInvokeSample.dll"));
    EXPECT_FALSE(assembly.IsPe32Plus());
    EXPECT_THROWS_CODE(assembly.Serialize(), ErrorCode::UnsupportedFormat);
}

TEST(pinvoke_x86_assembly_targets_x86) {
    const PeImage assembly = PeImage::FromFile(Fixture("PInvokeSampleX86.dll"));
    ASSERT_TRUE(assembly.Clr().Present());
    ASSERT_TRUE(assembly.Clr().Parsed());
    EXPECT_EQ(assembly.MachineType(), Machine::I386);
    EXPECT_EQ(TargetArchitecture(assembly), PInvokeTargetArch::X86);
}

TEST(pinvoke_default_search_directories_follow_target) {
    const std::filesystem::path syswow64 = SysWow64();
    const std::filesystem::path system32 = System32();
    if (system32.empty()) {
        return;
    }

    const std::vector<std::filesystem::path> x64 =
        DefaultNativeSearchDirectories(PInvokeTargetArch::X64);
    ASSERT_TRUE(!x64.empty());
    EXPECT_EQ(LowerAscii(x64.front().filename().string()), std::string("system32"));

    if (syswow64.empty()) {
        // 32-bit Windows: there is no WOW64 view, so x86 uses the only System32 directory.
        const std::vector<std::filesystem::path> x86 =
            DefaultNativeSearchDirectories(PInvokeTargetArch::X86);
        ASSERT_TRUE(!x86.empty());
        EXPECT_EQ(LowerAscii(x86.front().filename().string()), std::string("system32"));
        return;
    }

    const std::vector<std::filesystem::path> x86 =
        DefaultNativeSearchDirectories(PInvokeTargetArch::X86);
    ASSERT_TRUE(!x86.empty());
    EXPECT_EQ(LowerAscii(x86.front().filename().string()), std::string("syswow64"));

    const std::vector<std::filesystem::path> anyCpu =
        DefaultNativeSearchDirectories(PInvokeTargetArch::AnyCpu);
    ASSERT_EQ(anyCpu.size(), static_cast<std::size_t>(2));
    EXPECT_EQ(LowerAscii(anyCpu[0].filename().string()), std::string("system32"));
    EXPECT_EQ(LowerAscii(anyCpu[1].filename().string()), std::string("syswow64"));
}

TEST(pinvoke_x86_audit_uses_syswow64) {
    const std::filesystem::path syswow64 = SysWow64();
    if (syswow64.empty()) {
        return;
    }
    const PeImage assembly = PeImage::FromFile(Fixture("PInvokeSampleX86.dll"));
    PInvokeAuditOptions options;
    options.SearchDirectories = DefaultNativeSearchDirectories(PInvokeTargetArch::X86);
    const PInvokeReport report = AuditPInvokes(assembly, options);

    EXPECT_EQ(report.TargetArchitecture, PInvokeTargetArch::X86);

    const PInvokeNativeModule* kernel32 = FindModule(report, "kernel32.dll");
    ASSERT_TRUE(kernel32 != nullptr);
    EXPECT_TRUE(kernel32->Found);
    EXPECT_EQ(kernel32->MachineType, Machine::I386);
    EXPECT_TRUE(kernel32->Path.find("SysWOW64") != std::string::npos);

    const PInvokeBinding* getModule = FindBinding(report, "GetModuleHandleW");
    ASSERT_TRUE(getModule != nullptr);
    EXPECT_TRUE(getModule->Resolved);
    EXPECT_TRUE(getModule->ArchitectureCompatible);
    EXPECT_FALSE(HasCode(report, "architecture.mismatch"));

    // The pointer sized field is exactly 4 bytes in a 32-bit process.
    const PInvokeStructLayout* pointer = FindStruct(report, "PInvokeSample.PointerInfo");
    ASSERT_TRUE(pointer != nullptr);
    EXPECT_FALSE(pointer->PointerSizeDependent);
    EXPECT_EQ(pointer->Size, 4u);
}

TEST(pinvoke_x86_against_system32_reports_architecture) {
    const std::filesystem::path system32 = System32();
    const std::filesystem::path syswow64 = SysWow64();
    if (system32.empty() || syswow64.empty()) {
        return;
    }
    const PeImage assembly = PeImage::FromFile(Fixture("PInvokeSampleX86.dll"));
    PInvokeAuditOptions options;
    options.SearchDirectories.push_back(system32);
    const PInvokeReport report = AuditPInvokes(assembly, options);

    const PInvokeNativeModule* kernel32 = FindModule(report, "kernel32.dll");
    ASSERT_TRUE(kernel32 != nullptr);
    EXPECT_EQ(kernel32->MachineType, Machine::Amd64);
    EXPECT_TRUE(HasIssue(report, "architecture.mismatch", "kernel32.dll"));

    const PInvokeBinding* getModule = FindBinding(report, "GetModuleHandleW");
    ASSERT_TRUE(getModule != nullptr);
    EXPECT_FALSE(getModule->ArchitectureCompatible);
}

TEST(pinvoke_charset_suffix_mismatch_is_explained) {
    // A module that exports only the W variant of the entry point.
    ImageBuilder builder(Subsystem::WindowsCui);
    builder.SetDll(true);
    builder.SetEntryPoint(0x1000);
    builder.AddSection(".text", Bytes{0xC3},
                       SectionCharacteristics::Code | SectionCharacteristics::Execute |
                           SectionCharacteristics::Read);
    builder.AddExport(BuilderExport{"addW", 0x1000, "", 1});

    const std::filesystem::path directory =
        std::filesystem::temp_directory_path() / "wefe_pinvoke_charset_test";
    std::error_code error;
    std::filesystem::create_directories(directory, error);
    const std::filesystem::path module = directory / "sample_native.dll";
    PeImage::FromBytes(builder.Build()).SaveToFile(module);

    const PeImage assembly = PeImage::FromFile(Fixture("PInvokeSample.dll"));
    PInvokeAuditOptions options;
    options.SearchDirectories.push_back(directory);
    const PInvokeReport report = AuditPInvokes(assembly, options);

    EXPECT_TRUE(HasIssue(report, "export.charset_mismatch", "addW"));

    const PInvokeBinding* add = FindBinding(report, "add");
    ASSERT_TRUE(add != nullptr);
    EXPECT_FALSE(add->Resolved);

    std::filesystem::remove(module, error);
    std::filesystem::remove(directory, error);
}

namespace {

Bytes ForwarderModule(const char* forwarder, Rva address) {
    ImageBuilder builder(Subsystem::WindowsCui);
    builder.SetDll(true);
    builder.SetEntryPoint(0x1000);
    builder.AddSection(".text", Bytes{0xC3},
                       SectionCharacteristics::Code | SectionCharacteristics::Execute |
                           SectionCharacteristics::Read);
    builder.AddExport(BuilderExport{"add", address, forwarder, 1});
    return builder.Build();
}

} // namespace

TEST(pinvoke_forwarder_chain_is_followed_transitively) {
    const std::filesystem::path directory =
        std::filesystem::temp_directory_path() / "wefe_pinvoke_chain_test";
    std::error_code error;
    std::filesystem::create_directories(directory, error);
    PeImage::FromBytes(ForwarderModule("chain_mid.add", 0))
        .SaveToFile(directory / "sample_native.dll");
    PeImage::FromBytes(ForwarderModule("chain_end.add", 0))
        .SaveToFile(directory / "chain_mid.dll");
    PeImage::FromBytes(ForwarderModule("", 0x1000))
        .SaveToFile(directory / "chain_end.dll");

    const PeImage assembly = PeImage::FromFile(Fixture("PInvokeSample.dll"));
    PInvokeAuditOptions options;
    options.SearchDirectories.push_back(directory);
    const PInvokeReport report = AuditPInvokes(assembly, options);

    const PInvokeBinding* add = FindBinding(report, "add");
    ASSERT_TRUE(add != nullptr);
    EXPECT_TRUE(add->Resolved);
    EXPECT_TRUE(add->Forwarded);
    EXPECT_TRUE(LowerAscii(add->ForwarderChain).find("chain_mid") != std::string::npos);
    EXPECT_TRUE(LowerAscii(add->ForwarderChain).find("chain_end") != std::string::npos);
    EXPECT_TRUE(add->Note.find("verified") != std::string::npos);
    EXPECT_FALSE(HasCode(report, "forwarder.missing"));

    std::filesystem::remove_all(directory, error);
}

TEST(pinvoke_forwarder_cycle_is_reported) {
    const std::filesystem::path directory =
        std::filesystem::temp_directory_path() / "wefe_pinvoke_cycle_test";
    std::error_code error;
    std::filesystem::create_directories(directory, error);
    PeImage::FromBytes(ForwarderModule("cycle_mid.add", 0))
        .SaveToFile(directory / "sample_native.dll");
    PeImage::FromBytes(ForwarderModule("sample_native.add", 0))
        .SaveToFile(directory / "cycle_mid.dll");

    const PeImage assembly = PeImage::FromFile(Fixture("PInvokeSample.dll"));
    PInvokeAuditOptions options;
    options.SearchDirectories.push_back(directory);
    const PInvokeReport report = AuditPInvokes(assembly, options);

    EXPECT_TRUE(HasCode(report, "forwarder.cycle"));
    const PInvokeBinding* add = FindBinding(report, "add");
    ASSERT_TRUE(add != nullptr);
    EXPECT_FALSE(add->Note.find("verified") != std::string::npos);

    std::filesystem::remove_all(directory, error);
}
