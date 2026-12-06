#include "helpers.hpp"
#include "samples.hpp"
#include "test_framework.hpp"

#include "wefe/wefe.hpp"

using namespace wefe;

namespace {

bool HasCode(const ValidationReport& report, const std::string& code) {
    for (const Diagnostic& diagnostic : report.Diagnostics) {
        if (diagnostic.Code == code) {
            return true;
        }
    }
    return false;
}

} // namespace

TEST(validation_sample_is_clean) {
    const PeImage image = PeImage::FromBytes(test::SampleExecutable());
    const ValidationReport report = image.Validate();
    EXPECT_TRUE(report.Ok());
    EXPECT_EQ(report.ErrorCount(), static_cast<std::size_t>(0));
    EXPECT_FALSE(HasCode(report, "section.overlap"));
    EXPECT_TRUE(report.ToString().find("diagnostic") != std::string::npos);
}

TEST(validation_detects_checksum_mismatch) {
    Bytes sample = test::SampleExecutable();
    const test::ImageOffsets offsets = test::Locate(sample);
    test::WriteU32(sample, offsets.Optional + 64, 0xDEADBEEF);

    const PeImage image = PeImage::FromBytes(sample);
    const ValidationReport report = image.Validate();
    EXPECT_TRUE(HasCode(report, "checksum.mismatch"));
    EXPECT_EQ(report.WarningCount(), report.Count(Severity::Warning));
}

TEST(validation_detects_unmapped_entry_point) {
    Bytes sample = test::SampleExecutable();
    const test::ImageOffsets offsets = test::Locate(sample);
    test::WriteU32(sample, offsets.Optional + 16, 0x00900000);

    const PeImage image = PeImage::FromBytes(sample);
    const ValidationReport report = image.Validate();
    EXPECT_TRUE(HasCode(report, "entry.unmapped"));
    EXPECT_FALSE(report.Ok());
}

TEST(validation_detects_overlapping_sections) {
    Bytes sample = test::SampleExecutable();
    const test::ImageOffsets offsets = test::Locate(sample);
    ASSERT_TRUE(offsets.SectionCount >= 2);
    const std::uint32_t firstVa = test::ReadU32(sample, offsets.Sections + 12);
    test::WriteU32(sample, offsets.Sections + SectionHeaderSize + 12, firstVa);

    const PeImage image = PeImage::FromBytes(sample);
    EXPECT_TRUE(image.OverlappingSections());
    const ValidationReport report = image.Validate();
    EXPECT_TRUE(HasCode(report, "section.overlap"));
}

TEST(validation_detects_bad_alignment) {
    Bytes sample = test::SampleExecutable();
    const test::ImageOffsets offsets = test::Locate(sample);
    test::WriteU32(sample, offsets.Optional + 32, 192); // section alignment 0xC0

    const PeImage image = PeImage::FromBytes(sample);
    const ValidationReport report = image.Validate();
    EXPECT_TRUE(HasCode(report, "header.alignment"));
    EXPECT_FALSE(report.Ok());
}

TEST(validation_malformed_import_directory) {
    Bytes sample = test::SampleExecutable();
    const test::ImageOffsets offsets = test::Locate(sample);
    test::WriteU32(sample, offsets.Directories + 8, 0x7FFFFFF0u); // import directory rva
    test::WriteU32(sample, offsets.Directories + 12, 0x10000);

    const PeImage image = PeImage::FromBytes(sample);
    const ValidationReport report = image.Validate();
    EXPECT_TRUE(HasCode(report, "directory.unmapped") || HasCode(report, "import.unparsed"));
    EXPECT_FALSE(image.ImportDirectory().Parsed());
}

TEST(validation_truncated_file_is_rejected) {
    Bytes sample = test::SampleExecutable();
    sample.resize(DosHeaderSize + 16);
    EXPECT_THROWS_CODE(PeImage::FromBytes(sample), ErrorCode::TruncatedData);
}

TEST(validation_truncated_sections_zero_filled) {
    Bytes sample = test::SampleExecutable();
    sample.resize(sample.size() - 0x200);
    ImageLoadOptions options;
    options.ZeroFillTruncatedSections = true;
    const PeImage image = PeImage::FromBytes(sample, options);
    EXPECT_TRUE(image.TruncatedSections());
    EXPECT_FALSE(image.Warnings().empty());
    const ValidationReport report = image.Validate();
    EXPECT_TRUE(HasCode(report, "section.truncated"));
}

TEST(validation_driver_without_cookie_is_informational) {
    PeImage image = PeImage::FromBytes(test::SampleDriver());
    image.AddRelocation(0x1000);
    const ValidationReport report = image.Validate();
    EXPECT_TRUE(report.Ok());
}

TEST(validation_reports_unwind_issues) {
    PeImage image = PeImage::FromBytes(test::SampleExecutable());
    image.Exceptions().AddLeafFunction(0x2000, 0x3000);
    Bytes bytes = image.Serialize();
    const PeImage layout = PeImage::FromBytes(bytes);
    const std::uint64_t tableOffset =
        layout.OffsetFromRva(layout.Directory(DirectoryIndex::Exception).Address);
    ASSERT_TRUE(tableOffset + 8 <= bytes.size());
    bytes[tableOffset + 4] = 0x00; // EndAddress = 0x1000, before BeginAddress
    bytes[tableOffset + 5] = 0x10;
    bytes[tableOffset + 6] = 0x00;
    bytes[tableOffset + 7] = 0x00;
    const PeImage malformed = PeImage::FromBytes(bytes);
    const ValidationReport report = malformed.Validate();
    EXPECT_TRUE(HasCode(report, "unwind.consistency"));
}

TEST(validation_severity_names) {
    EXPECT_EQ(std::string(ToString(Severity::Error)), "error");
    EXPECT_EQ(std::string(ToString(Severity::Warning)), "warning");
    EXPECT_EQ(std::string(ToString(Severity::Info)), "info");
}

TEST(zero_fill_budget_rejects_giant_section) {
    Bytes sample = test::SampleExecutable();
    const test::ImageOffsets offsets = test::Locate(sample);
    // First section header: SizeOfRawData at +16, PointerToRawData at +20. A tiny file claiming
    // a gigabyte of raw data must be rejected instead of allocating it.
    test::WriteU32(sample, offsets.Sections + 16, 0x40000000u);
    ImageLoadOptions options;
    EXPECT_THROWS_CODE(PeImage::FromBytes(sample, options), ErrorCode::LimitExceeded);
}
