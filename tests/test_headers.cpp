#include <filesystem>

#include "helpers.hpp"
#include "samples.hpp"
#include "test_framework.hpp"

#include "wefe/wefe.hpp"

using namespace wefe;

TEST(headers_parse_sample) {
    const Bytes sample = test::SampleExecutable();
    const PeImage image = PeImage::FromBytes(sample);

    EXPECT_TRUE(image.IsValid());
    EXPECT_TRUE(image.IsPe32Plus());
    EXPECT_EQ(image.MachineType(), Machine::Amd64);
    EXPECT_EQ(image.SubsystemType(), Subsystem::WindowsCui);
    EXPECT_EQ(image.Kind(), ImageKind::UserMode);
    EXPECT_FALSE(image.IsDll());
    EXPECT_EQ(image.ImageBase(), 0x140000000ull);
    EXPECT_EQ(image.EntryPoint(), 0x1000u);
    EXPECT_EQ(image.SectionAlignment(), 0x1000u);
    EXPECT_EQ(image.FileAlignment(), 0x200u);
    EXPECT_TRUE(image.EntryPointVa() == 0x140001000ull);
    EXPECT_EQ(image.Dos().Magic, DosMagic);
    EXPECT_TRUE(image.PeOffset() >= DosHeaderSize);
    EXPECT_EQ(image.Optional().NumberOfRvaAndSizes, DirectoryCount);
    EXPECT_TRUE(image.Directory(DirectoryIndex::Import).Present());
    EXPECT_TRUE(image.Directory(DirectoryIndex::Export).Present());
    EXPECT_TRUE(image.Directory(DirectoryIndex::BaseRelocation).Present());
}

TEST(headers_classify_kinds) {
    const PeImage exe = PeImage::FromBytes(test::SampleExecutable());
    EXPECT_EQ(exe.Kind(), ImageKind::UserMode);

    const PeImage dll = PeImage::FromBytes(test::SampleDll());
    EXPECT_EQ(dll.Kind(), ImageKind::UserMode);
    EXPECT_TRUE(dll.IsDll());

    const PeImage driver = PeImage::FromBytes(test::SampleDriver());
    EXPECT_EQ(driver.Kind(), ImageKind::KernelDriver);
    EXPECT_TRUE(driver.IsDriver());

    const PeImage uefi = PeImage::FromBytes(test::SampleUefiApplication());
    EXPECT_EQ(uefi.Kind(), ImageKind::Uefi);
    EXPECT_TRUE(uefi.IsUefi());
}

TEST(headers_rva_offset_mapping) {
    const PeImage image = PeImage::FromBytes(test::SampleExecutable());
    const Section* text = image.FindSection(".text");
    ASSERT_TRUE(text != nullptr);

    const FileOffset offset = image.OffsetFromRva(text->VirtualAddress());
    EXPECT_EQ(offset, static_cast<FileOffset>(text->PointerToRawData()));
    EXPECT_EQ(image.RvaFromOffset(offset), text->VirtualAddress());

    const std::optional<FileOffset> unmapped = image.TryOffsetFromRva(0xFFFFFF0);
    EXPECT_FALSE(unmapped.has_value());
    EXPECT_TRUE(image.RvaMapped(text->VirtualAddress()));
    EXPECT_FALSE(image.RvaMapped(0x9000000));
    EXPECT_EQ(image.ReadU8Rva(text->VirtualAddress()), 0x48);
}

TEST(headers_parse_pe32_read_only) {
    // WEFE reads PE32 images (most managed assemblies) but serializes PE32+ only.
    const PeImage image = PeImage::FromFile(
        std::filesystem::path(WEFE_TEST_FIXTURE_DIR) / "PInvokeSample.dll");
    EXPECT_TRUE(image.IsValid());
    EXPECT_FALSE(image.IsPe32Plus());
    EXPECT_EQ(image.MachineType(), Machine::I386);
    EXPECT_TRUE(image.Clr().Parsed());
}

TEST(headers_reject_invalid_signatures) {
    Bytes notMz = test::SampleExecutable();
    notMz[0] = 'N';
    notMz[1] = 'O';
    EXPECT_THROWS_CODE(PeImage::FromBytes(notMz), ErrorCode::InvalidDosHeader);

    Bytes badPe = test::SampleExecutable();
    const test::ImageOffsets offsets = test::Locate(badPe);
    test::WriteU32(badPe, offsets.Pe, 0xDEADBEEF);
    EXPECT_THROWS_CODE(PeImage::FromBytes(badPe), ErrorCode::InvalidPeSignature);

    EXPECT_THROWS_CODE(PeImage::FromBytes(Bytes(16, 0)), ErrorCode::FileTooSmall);
}

TEST(headers_checksum_matches) {
    const PeImage image = PeImage::FromBytes(test::SampleExecutable());
    EXPECT_TRUE(image.Optional().CheckSum != 0);
    EXPECT_EQ(image.ComputeChecksum(), image.Optional().CheckSum);
}

TEST(headers_dos_stub_preserved) {
    ImageBuilder builder;
    builder.SetDosStub(Bytes{'T', 'E', 'S', 'T', 'S', 'T', 'U', 'B'});
    builder.SetEntryPoint(0x1000);
    builder.AddSection(".text", Bytes{0xC3},
                       SectionCharacteristics::Code | SectionCharacteristics::Execute |
                           SectionCharacteristics::Read);
    const Bytes sample = builder.Build();

    const PeImage image = PeImage::FromBytes(sample);
    ASSERT_TRUE(image.DosStub().size() >= 8);
    EXPECT_EQ(image.DosStub()[0], static_cast<std::uint8_t>('T'));
    EXPECT_EQ(image.DosStub()[7], static_cast<std::uint8_t>('B'));

    const Bytes rebuilt = image.Serialize();
    const PeImage reparsed = PeImage::FromBytes(rebuilt);
    ASSERT_TRUE(reparsed.DosStub().size() >= 8);
    EXPECT_EQ(reparsed.DosStub()[3], static_cast<std::uint8_t>('T'));
}

TEST(headers_summary_and_warnings) {
    const PeImage image = PeImage::FromBytes(test::SampleExecutable());
    const std::string summary = image.Summary();
    EXPECT_TRUE(summary.find("amd64") != std::string::npos);
    EXPECT_TRUE(summary.find("sections") != std::string::npos);
    EXPECT_TRUE(summary.find(std::to_string(image.SectionCount())) != std::string::npos);
    EXPECT_TRUE(image.Warnings().empty());
    EXPECT_EQ(std::string(ToString(ImageKind::KernelDriver)), "kernel-driver");
}
