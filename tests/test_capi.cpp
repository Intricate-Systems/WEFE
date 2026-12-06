#include <cstring>
#include <filesystem>
#include <string>
#include <system_error>

#include "helpers.hpp"
#include "samples.hpp"
#include "test_framework.hpp"

#include "wefe/capi.h"
#include "wefe/wefe.hpp"

TEST(capi_load_and_inspect) {
    const wefe::Bytes sample = wefe::test::SampleExecutable();

    wefe_image* image = nullptr;
    wefe_error* error = nullptr;
    ASSERT_EQ(wefe_image_from_memory(sample.data(), sample.size(), &image, &error), WEFE_OK);
    ASSERT_TRUE(image != nullptr);
    EXPECT_TRUE(error == nullptr);

    EXPECT_EQ(wefe_image_machine(image), static_cast<uint16_t>(wefe::Machine::Amd64));
    EXPECT_EQ(wefe_image_kind(image), WEFE_KIND_USER_MODE);
    EXPECT_TRUE(wefe_image_entry_point(image) == 0x1000u);
    EXPECT_TRUE(wefe_image_base(image) == 0x140000000ull);
    EXPECT_EQ(wefe_section_count(image), wefe::PeImage::FromBytes(sample).SectionCount());
    EXPECT_EQ(std::string(wefe_section_name(image, 0)), std::string(".text"));

    size_t dataSize = 0;
    const uint8_t* data = wefe_section_data(image, 0, &dataSize);
    ASSERT_TRUE(data != nullptr);
    EXPECT_TRUE(dataSize > 0);

    EXPECT_EQ(wefe_export_count(image), static_cast<size_t>(2));
    const char* name = nullptr;
    uint32_t ordinal = 0;
    uint32_t address = 0;
    int forwarder = 0;
    const char* forwarderName = nullptr;
    ASSERT_EQ(wefe_export_at(image, 0, &name, &ordinal, &address, &forwarder, &forwarderName), WEFE_OK);
    EXPECT_TRUE(name != nullptr);

    EXPECT_EQ(wefe_import_library_count(image), static_cast<size_t>(3));
    EXPECT_EQ(wefe_import_symbol_count(image, 0), static_cast<size_t>(2));
    uint16_t hint = 0;
    uint16_t importOrdinal = 0;
    int byOrdinal = 0;
    uint32_t iatRva = 0;
    ASSERT_EQ(wefe_import_symbol_at(image, 0, 0, &name, &importOrdinal, &hint, &byOrdinal, &iatRva),
              WEFE_OK);
    EXPECT_EQ(std::string(name), std::string("ExitProcess"));
    EXPECT_TRUE(iatRva != 0);

    EXPECT_EQ(wefe_relocation_count(image), static_cast<size_t>(1));
    EXPECT_TRUE(wefe_image_size_of_image(image) > 0);
    EXPECT_EQ(wefe_tls_callback_count(image), static_cast<size_t>(1));
    EXPECT_TRUE(wefe_has_tls(image) == 1);
    EXPECT_EQ(wefe_debug_entry_count(image), static_cast<size_t>(1));
    EXPECT_TRUE(wefe_image_is_managed(image) == 0);
    EXPECT_TRUE(wefe_certificate_count(image) == 0);

    wefe_image_free(image);
}

TEST(capi_error_reporting) {
    const uint8_t garbage[32] = {'N', 'O', 'T', 'P', 'E'};
    wefe_image* image = nullptr;
    wefe_error* error = nullptr;
    EXPECT_EQ(wefe_image_from_memory(garbage, sizeof(garbage), &image, &error), WEFE_ERROR);
    EXPECT_TRUE(image == nullptr);
    ASSERT_TRUE(error != nullptr);
    EXPECT_TRUE(wefe_error_code(error) != 0);
    EXPECT_TRUE(std::strlen(wefe_error_message(error)) > 0);
    EXPECT_TRUE(std::string(wefe_error_code_name(wefe_error_code(error))).size() > 0);
    wefe_error_free(error);
}

TEST(capi_modify_and_serialize) {
    const wefe::Bytes sample = wefe::test::SampleExecutable();
    wefe_image* image = nullptr;
    wefe_error* error = nullptr;
    ASSERT_EQ(wefe_image_from_memory(sample.data(), sample.size(), &image, &error), WEFE_OK);

    size_t index = 99;
    const uint8_t payload[4] = {1, 2, 3, 4};
    ASSERT_EQ(wefe_add_section(image, ".capi", payload, sizeof(payload),
                               WEFE_SCN_CNT_INITIALIZED_DATA | WEFE_SCN_MEM_READ, &index, &error),
              WEFE_OK);
    EXPECT_TRUE(index < wefe_section_count(image));

    uint32_t iat = 0;
    ASSERT_EQ(wefe_add_import(image, "KERNEL32.dll", "Sleep", 0, &iat, &error), WEFE_OK);
    EXPECT_TRUE(iat != 0);

    ASSERT_EQ(wefe_add_export(image, "CapiExport", 0x1000, &error), WEFE_OK);
    ASSERT_EQ(wefe_add_relocation(image, 0x1002, WEFE_RELOC_DIR64, &error), WEFE_OK);
    ASSERT_EQ(wefe_set_entry_point(image, 0x1000, &error), WEFE_OK);

    wefe_write_options options;
    wefe_write_options_init(&options);
    options.recompute_checksum = 1;

    uint8_t* output = nullptr;
    size_t outputSize = 0;
    ASSERT_EQ(wefe_serialize(image, &options, &output, &outputSize, &error), WEFE_OK);
    ASSERT_TRUE(output != nullptr);
    EXPECT_TRUE(outputSize > sample.size());

    wefe_image* reparsed = nullptr;
    ASSERT_EQ(wefe_image_from_memory(output, outputSize, &reparsed, &error), WEFE_OK);
    bool foundSection = false;
    for (size_t i = 0; i < wefe_section_count(reparsed); ++i) {
        if (std::string(wefe_section_name(reparsed, i)) == ".capi") {
            foundSection = true;
        }
    }
    EXPECT_TRUE(foundSection);
    EXPECT_TRUE(wefe_export_count(reparsed) == static_cast<size_t>(3));

    wefe_report* report = nullptr;
    ASSERT_EQ(wefe_validate(reparsed, &report, &error), WEFE_OK);
    ASSERT_TRUE(report != nullptr);
    EXPECT_EQ(wefe_report_error_count(report), static_cast<size_t>(0));
    EXPECT_TRUE(wefe_report_message_count(report) >= 0);
    if (wefe_report_message_count(report) > 0) {
        int severity = 0;
        const char* message = wefe_report_message_at(report, 0, &severity);
        EXPECT_TRUE(message != nullptr);
        EXPECT_TRUE(std::strlen(message) > 0);
    }
    wefe_report_free(report);

    wefe_free_bytes(output);
    wefe_image_free(reparsed);
    wefe_image_free(image);
}

TEST(capi_bound_imports_and_clr) {
    const wefe::Bytes sample = wefe::test::SampleExecutable();
    wefe_image* image = nullptr;
    wefe_error* error = nullptr;
    ASSERT_EQ(wefe_image_from_memory(sample.data(), sample.size(), &image, &error), WEFE_OK);
    EXPECT_EQ(wefe_bound_import_count(image), static_cast<size_t>(0));
    EXPECT_EQ(wefe_verify_signature_digest(image), 0);
    EXPECT_EQ(wefe_clr_module_name(image)[0], '\0');
    EXPECT_EQ(wefe_clr_stream_count(image), static_cast<size_t>(0));
    EXPECT_EQ(wefe_clr_table_row_count(image, 0), 0u);
    EXPECT_EQ(wefe_enclave_import_count(image), static_cast<size_t>(0));
    EXPECT_EQ(wefe_volatile_access_count(image), static_cast<size_t>(0));
    EXPECT_EQ(wefe_dynamic_relocation_block_count(image), static_cast<size_t>(0));

    ASSERT_EQ(wefe_add_bound_import(image, "KERNEL32.dll", 0x65432100u, &error), WEFE_OK);
    ASSERT_EQ(wefe_bound_import_count(image), static_cast<size_t>(1));

    const char* module = nullptr;
    uint32_t timestamp = 0;
    uint16_t forwarders = 0;
    ASSERT_EQ(wefe_bound_import_at(image, 0, &module, &timestamp, &forwarders), WEFE_OK);
    EXPECT_EQ(std::string(module), std::string("KERNEL32.dll"));
    EXPECT_EQ(timestamp, 0x65432100u);
    EXPECT_EQ(forwarders, static_cast<uint16_t>(0));

    ASSERT_EQ(wefe_clear_bound_imports(image, &error), WEFE_OK);
    EXPECT_EQ(wefe_bound_import_count(image), static_cast<size_t>(0));
    wefe_image_free(image);
}

TEST(capi_validation_reports_errors) {
    wefe::Bytes sample = wefe::test::SampleExecutable();
    // Corrupt the entry point so validation must fail.
    const uint32_t optional = wefe::test::Locate(sample).Optional;
    wefe::test::WriteU32(sample, optional + 16, 0x00A00000);

    wefe_image* image = nullptr;
    wefe_error* error = nullptr;
    ASSERT_EQ(wefe_image_from_memory(sample.data(), sample.size(), &image, &error), WEFE_OK);

    wefe_report* report = nullptr;
    ASSERT_EQ(wefe_validate(image, &report, &error), WEFE_OK);
    ASSERT_TRUE(report != nullptr);
    EXPECT_TRUE(wefe_report_error_count(report) >= 1);
    EXPECT_TRUE(wefe_report_message_count(report) >= 1);
    wefe_report_free(report);
    wefe_image_free(image);
}

TEST(capi_save_to_file) {
    const wefe::Bytes sample = wefe::test::SampleExecutable();
    wefe_image* image = nullptr;
    wefe_error* error = nullptr;
    ASSERT_EQ(wefe_image_from_memory(sample.data(), sample.size(), &image, &error), WEFE_OK);

    const std::string path =
        (std::filesystem::temp_directory_path() / "wefe_capi_output.dll").string();
    ASSERT_EQ(wefe_save(image, nullptr, path.c_str(), &error), WEFE_OK);

    wefe_image* reloaded = nullptr;
    ASSERT_EQ(wefe_image_open(path.c_str(), &reloaded, &error), WEFE_OK);
    EXPECT_EQ(wefe_image_entry_point(reloaded), wefe_image_entry_point(image));
    wefe_image_free(reloaded);
    wefe_image_free(image);

    std::error_code code;
    std::filesystem::remove(path, code);
}

TEST(capi_authenticode_and_clr_helpers) {
    const wefe::Bytes sample = wefe::test::SampleExecutable();
    wefe_image* image = nullptr;
    wefe_error* error = nullptr;
    ASSERT_EQ(wefe_image_from_memory(sample.data(), sample.size(), &image, &error), WEFE_OK);

    wefe_authenticode_result result;
    wefe_authenticode_result_init(&result);
    EXPECT_EQ(wefe_verify_authenticode(image, nullptr, 0, &result, &error), WEFE_OK);
    EXPECT_EQ(result.signed_image, 0);

    uint8_t* metadata = nullptr;
    size_t metadataSize = 0;
    EXPECT_EQ(wefe_clr_serialize_metadata(image, &metadata, &metadataSize, &error), WEFE_ERROR);
    EXPECT_TRUE(metadata == nullptr);
    EXPECT_EQ(wefe_clr_set_module_name(image, "Renamed", &error), WEFE_ERROR);

    uint32_t funcinfoRva = 0;
    EXPECT_EQ(wefe_funcinfo_summary(image, 0, &funcinfoRva, nullptr, nullptr, nullptr, nullptr,
                                    nullptr),
              WEFE_ERROR);

    wefe_image_free(image);
}

TEST(capi_pinvoke_audit) {
    const std::filesystem::path fixture =
        std::filesystem::path(WEFE_TEST_FIXTURE_DIR) / "PInvokeSample.dll";
    if (!std::filesystem::is_regular_file(fixture)) {
        return;
    }
    wefe_image* image = nullptr;
    wefe_error* error = nullptr;
    ASSERT_EQ(wefe_image_open(fixture.string().c_str(), &image, &error), WEFE_OK);
    ASSERT_TRUE(image != nullptr);

    if (!std::filesystem::is_directory("C:/Windows/System32")) {
        wefe_image_free(image);
        return;
    }
    const char* directories[] = {"C:/Windows/System32"};
    wefe_pinvoke_report* report = nullptr;
    ASSERT_EQ(wefe_pinvoke_audit(image, directories, 1, &report, &error), WEFE_OK);
    ASSERT_TRUE(report != nullptr);
    EXPECT_EQ(wefe_pinvoke_binding_count(report), static_cast<size_t>(10));
    EXPECT_EQ(wefe_pinvoke_ok(report), 0);
    EXPECT_EQ(wefe_pinvoke_target_architecture(report), 0);

    EXPECT_EQ(wefe_pinvoke_struct_count(report), static_cast<size_t>(2));
    wefe_pinvoke_struct layout{};
    ASSERT_EQ(wefe_pinvoke_struct_at(report, 0, &layout), WEFE_OK);
    EXPECT_TRUE(std::string(layout.name).rfind("PInvokeSample.", 0) == 0);
    EXPECT_TRUE(layout.field_count >= static_cast<size_t>(1));
    wefe_pinvoke_struct_field field{};
    ASSERT_EQ(wefe_pinvoke_struct_field_at(report, 0, 0, &field), WEFE_OK);
    EXPECT_TRUE(std::string(field.name).empty() == false);

    char search_directories[4][1024];
    EXPECT_TRUE(wefe_pinvoke_default_search_directories(1, search_directories, 4) >=
                static_cast<size_t>(1));

    wefe_pinvoke_report* x86 = nullptr;
    ASSERT_EQ(wefe_pinvoke_audit_ex(image, directories, 1, 1, &x86, &error), WEFE_OK);
    ASSERT_TRUE(x86 != nullptr);
    EXPECT_EQ(wefe_pinvoke_target_architecture(x86), 1);
    wefe_pinvoke_report_free(x86);

    wefe_pinvoke_binding binding{};
    ASSERT_EQ(wefe_pinvoke_binding_at(report, 0, &binding), WEFE_OK);
    EXPECT_EQ(std::string(binding.managed_method), std::string("GetModuleHandleW"));
    EXPECT_EQ(std::string(binding.module), std::string("kernel32.dll"));
    EXPECT_EQ(binding.resolved, 1);
    EXPECT_EQ(binding.charset, 4);
    EXPECT_EQ(binding.supports_last_error, 1);
    EXPECT_EQ(binding.parameter_count, 1u);

    ASSERT_TRUE(wefe_pinvoke_issue_count(report) >= static_cast<size_t>(3));
    bool saw_error = false;
    for (size_t index = 0; index < wefe_pinvoke_issue_count(report); ++index) {
        wefe_pinvoke_issue issue{};
        ASSERT_EQ(wefe_pinvoke_issue_at(report, index, &issue), WEFE_OK);
        if (issue.severity != 2) {
            continue;
        }
        saw_error = true;
        EXPECT_TRUE(std::string(issue.code).find("missing") != std::string::npos);
        break;
    }
    EXPECT_TRUE(saw_error);

    wefe_pinvoke_report_free(report);
    wefe_image_free(image);
}
