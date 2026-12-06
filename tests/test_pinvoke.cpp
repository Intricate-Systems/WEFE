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

bool HasIssue(const PInvokeReport& report, std::string_view code, std::string_view text) {
    for (const PInvokeIssue& issue : report.Issues) {
        if (issue.Code == code && issue.Message.find(text) != std::string::npos) {
            return true;
        }
    }
    return false;
}

std::filesystem::path System32() {
    const std::filesystem::path path("C:/Windows/System32");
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
    ASSERT_EQ(declarations.size(), static_cast<std::size_t>(5));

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
    EXPECT_EQ(report.Bindings.size(), static_cast<std::size_t>(5));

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

    EXPECT_FALSE(report.Ok());
    EXPECT_TRUE(report.ErrorCount() >= 3);
}

TEST(pinvoke_audit_without_search_directories_reports_modules) {
    const PeImage assembly = PeImage::FromFile(Fixture("PInvokeSample.dll"));
    PInvokeAuditOptions options;
    const PInvokeReport report = AuditPInvokes(assembly, options);

    EXPECT_EQ(report.Bindings.size(), static_cast<std::size_t>(5));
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
