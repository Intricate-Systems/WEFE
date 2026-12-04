#include <array>

#include "helpers.hpp"
#include "samples.hpp"
#include "test_framework.hpp"

#include "wefe/wefe.hpp"

using namespace wefe;

TEST(sections_enumerate) {
    const PeImage image = PeImage::FromBytes(test::SampleExecutable());
    EXPECT_TRUE(image.SectionCount() >= 3);
    const Section* text = image.FindSection(".text");
    ASSERT_TRUE(text != nullptr);
    EXPECT_TRUE(text->IsExecutable());
    EXPECT_FALSE(text->IsWritable());
    EXPECT_TRUE(HasFlag(text->Characteristics(), SectionCharacteristics::Code));
    EXPECT_EQ(text->VirtualAddress(), 0x1000u);
    EXPECT_TRUE(text->ContainsRva(0x1000));
    EXPECT_FALSE(text->ContainsRva(0x2000));
    EXPECT_TRUE(text->EndRva() > text->VirtualAddress());

    const Section* data = image.FindSection(".rdata");
    ASSERT_TRUE(data != nullptr);
    EXPECT_TRUE(data->IsReadable());
    EXPECT_FALSE(data->IsExecutable());
    EXPECT_EQ(std::string(data->Data().begin(), data->Data().end()).substr(0, 4), "WEFE");
}

TEST(sections_add_assigns_layout) {
    PeImage image = PeImage::FromBytes(test::SampleExecutable());
    const Rva previousEnd = image.EndOfSectionsRva();
    const std::size_t previousRaw = image.EndOfSectionsOffset();

    Section section(".wefetest", SectionCharacteristics::InitializedData | SectionCharacteristics::Read);
    section.SetData(Bytes(600, 0x41));
    Section& added = image.AddSection(std::move(section));

    EXPECT_TRUE(added.VirtualAddress() >= previousEnd);
    EXPECT_TRUE(added.PointerToRawData() >= previousRaw);
    EXPECT_EQ(added.VirtualAddress() % image.SectionAlignment(), 0u);
    EXPECT_EQ(added.PointerToRawData() % image.FileAlignment(), 0u);
    EXPECT_TRUE(image.FindSection(".wefetest") != nullptr);
    EXPECT_THROWS_CODE(image.AddSection(Section(".wefetest", SectionCharacteristics::Read)),
                       ErrorCode::AlreadyExists);
}

TEST(sections_rename_and_remove) {
    PeImage image = PeImage::FromBytes(test::SampleExecutable());
    EXPECT_TRUE(image.RenameSection(".rdata", ".rodata"));
    EXPECT_TRUE(image.FindSection(".rodata") != nullptr);
    EXPECT_FALSE(image.RenameSection(".missing", ".x"));

    EXPECT_TRUE(image.RemoveSection(".rodata"));
    EXPECT_EQ(image.FindSection(".rodata"), nullptr);
    EXPECT_FALSE(image.RemoveSection(".rodata"));

    const Bytes rebuilt = image.Serialize();
    const PeImage reparsed = PeImage::FromBytes(rebuilt);
    EXPECT_EQ(reparsed.FindSection(".rodata"), nullptr);
    EXPECT_TRUE(reparsed.FindSection(".text") != nullptr);
}

TEST(sections_append_and_patch) {
    PeImage image = PeImage::FromBytes(test::SampleExecutable());
    Section* text = image.FindSection(".text");
    ASSERT_TRUE(text != nullptr);
    const Rva appended = text->AppendData(Bytes{0x90, 0x90, 0x90, 0x90}, 4);
    EXPECT_TRUE(appended >= 0x1000);
    EXPECT_EQ(image.ReadU8Rva(appended), 0x90);

    image.PatchBytes(appended, ByteView{std::array<std::uint8_t, 2>{0xCC, 0xCC}.data(), 2});
    EXPECT_EQ(image.ReadU8Rva(appended), 0xCC);
    EXPECT_THROWS_CODE(image.PatchBytes(0xF0000, ByteView{std::array<std::uint8_t, 1>{0}.data(), 1}),
                       ErrorCode::RvaOutOfRange);
}

TEST(sections_long_name_rejected) {
    Section section(".waytoolongname", SectionCharacteristics::Read);
    EXPECT_TRUE(section.Name().size() > MaxSectionNameLength);
    EXPECT_THROWS_CODE(section.SetName(".also_long"), ErrorCode::InvalidArgument);
}

TEST(sections_data_section_acquisition) {
    PeImage image = PeImage::FromBytes(test::SampleExecutable());
    Section& first = image.AcquireDataSection(".wefedata");
    Section& second = image.AcquireDataSection(".wefedata");
    EXPECT_TRUE(&first == &second);
    EXPECT_TRUE(first.IsWritable());
}
