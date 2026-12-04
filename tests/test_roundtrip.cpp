#include <algorithm>
#include <array>
#include <cstring>
#include <filesystem>
#include <system_error>

#include "helpers.hpp"
#include "samples.hpp"
#include "test_framework.hpp"

#include "wefe/wefe.hpp"

using namespace wefe;

namespace {

// File alignment pads raw data with zeros; compare content and require only zero padding beyond it.
bool SameContent(const Bytes& left, const Bytes& right) {
    const std::size_t common = std::min(left.size(), right.size());
    if (!std::equal(left.begin(), left.begin() + static_cast<std::ptrdiff_t>(common), right.begin())) {
        return false;
    }
    const Bytes& longer = left.size() > right.size() ? left : right;
    for (std::size_t index = common; index < longer.size(); ++index) {
        if (longer[index] != 0) {
            return false;
        }
    }
    return true;
}

} // namespace

TEST(roundtrip_unmodified_is_stable) {
    const Bytes sample = test::SampleExecutable();
    const PeImage original = PeImage::FromBytes(sample);
    const Bytes rebuilt = original.Serialize();
    const PeImage reparsed = PeImage::FromBytes(rebuilt);

    EXPECT_EQ(reparsed.SectionCount(), original.SectionCount());
    EXPECT_EQ(reparsed.EntryPoint(), original.EntryPoint());
    EXPECT_EQ(reparsed.ImageBase(), original.ImageBase());
    EXPECT_EQ(reparsed.SizeOfImage(), original.SizeOfImage());
    EXPECT_EQ(reparsed.Optional().CheckSum, reparsed.ComputeChecksum());
    EXPECT_TRUE(reparsed.Validate().Ok());

    for (const Section& section : original.Sections()) {
        const Section* copy = reparsed.FindSection(section.Name());
        ASSERT_TRUE(copy != nullptr);
        EXPECT_TRUE(copy->Data() == section.Data());
        EXPECT_EQ(copy->VirtualAddress(), section.VirtualAddress());
    }

    EXPECT_EQ(reparsed.ImportDirectory().SymbolCount(), original.ImportDirectory().SymbolCount());
    EXPECT_EQ(reparsed.ExportDirectory().Count(), original.ExportDirectory().Count());
    EXPECT_EQ(reparsed.RelocationDirectory().Count(), original.RelocationDirectory().Count());
    EXPECT_EQ(reparsed.Tls().Callbacks().size(), original.Tls().Callbacks().size());

    const Bytes second = reparsed.Serialize();
    EXPECT_EQ(second.size(), rebuilt.size());
    EXPECT_TRUE(second == rebuilt);
}

TEST(roundtrip_preserves_overlay) {
    Bytes sample = test::SampleExecutable();
    const Bytes overlay{'O', 'V', 'E', 'R', 'L', 'A', 'Y'};
    sample.insert(sample.end(), overlay.begin(), overlay.end());

    const PeImage image = PeImage::FromBytes(sample);
    ASSERT_TRUE(image.Overlay().size() >= overlay.size());

    Bytes rebuilt = image.Serialize();
    const PeImage reparsed = PeImage::FromBytes(rebuilt);
    ASSERT_TRUE(reparsed.Overlay().size() >= overlay.size());
    const Bytes tail(reparsed.Overlay().end() - static_cast<std::ptrdiff_t>(overlay.size()),
                     reparsed.Overlay().end());
    EXPECT_TRUE(tail == overlay);
}

TEST(roundtrip_modified_image) {
    PeImage image = PeImage::FromBytes(test::SampleExecutable());
    const Section* text = image.FindSection(".text");
    ASSERT_TRUE(text != nullptr);
    const Rva patchRva = static_cast<Rva>(text->VirtualAddress() + 4);
    image.PatchBytes(patchRva, ByteView{std::array<std::uint8_t, 1>{0xCC}.data(), 1});
    Section added(".inject", SectionCharacteristics::InitializedData | SectionCharacteristics::Read);
    added.SetData(Bytes{'i', 'n', 'j', 'e', 'c', 't'});
    image.AddSection(std::move(added));
    image.AddExport("InjectedEntry", 0x1000);

    const Bytes rebuilt = image.Serialize();
    const PeImage reparsed = PeImage::FromBytes(rebuilt);
    EXPECT_EQ(reparsed.ReadU8Rva(patchRva), 0xCC);
    ASSERT_TRUE(reparsed.FindSection(".inject") != nullptr);
    EXPECT_EQ(std::string(reparsed.FindSection(".inject")->Data().begin(),
                          reparsed.FindSection(".inject")->Data().begin() + 6),
              std::string("inject"));
    EXPECT_TRUE(reparsed.ExportDirectory().Find("InjectedEntry") != nullptr);
    EXPECT_TRUE(reparsed.Validate().Ok());

    for (const Section& section : image.Sections()) {
        const Section* copy = reparsed.FindSection(section.Name());
        ASSERT_TRUE(copy != nullptr);
        if (section.Name() != ".text") {
            EXPECT_TRUE(SameContent(copy->Data(), section.Data()));
        }
    }
}

TEST(roundtrip_driver_and_uefi) {
    for (const Bytes& sample : {test::SampleDriver(), test::SampleUefiApplication()}) {
        const PeImage image = PeImage::FromBytes(sample);
        const Bytes rebuilt = image.Serialize();
        const PeImage reparsed = PeImage::FromBytes(rebuilt);
        EXPECT_EQ(reparsed.Kind(), image.Kind());
        EXPECT_TRUE(reparsed.Validate().Ok());
    }
}

TEST(roundtrip_mapped_image_load) {
    const PeImage fileImage = PeImage::FromBytes(test::SampleExecutable());

    Bytes mapped(fileImage.SizeOfImage(), 0);
    const std::size_t headerLength = std::min<std::size_t>(fileImage.SizeOfHeaders(),
                                                           fileImage.RawFile().size());
    std::memcpy(mapped.data(), fileImage.RawFile().data(), headerLength);
    for (const Section& section : fileImage.Sections()) {
        if (section.VirtualAddress() + section.SizeOfRawData() > mapped.size()) {
            continue;
        }
        std::memcpy(mapped.data() + section.VirtualAddress(), section.Data().data(),
                    section.Data().size());
    }

    const PeImage image = PeImage::FromMappedImage(mapped, fileImage.ImageBase());
    EXPECT_TRUE(image.IsImageLayout());
    EXPECT_EQ(image.SectionCount(), fileImage.SectionCount());
    EXPECT_EQ(image.EntryPoint(), fileImage.EntryPoint());
    const Section* text = image.FindSection(".text");
    ASSERT_TRUE(text != nullptr);
    EXPECT_EQ(image.ReadU8Rva(text->VirtualAddress()), 0x48);

    const Bytes rebuilt = image.Serialize();
    const PeImage reparsed = PeImage::FromBytes(rebuilt);
    EXPECT_EQ(reparsed.EntryPoint(), image.EntryPoint());
    EXPECT_TRUE(reparsed.FindSection(".text") != nullptr);
}

TEST(roundtrip_relayout_when_growing_section) {
    PeImage image = PeImage::FromBytes(test::SampleExecutable());
    Section* rdata = image.FindSection(".rdata");
    ASSERT_TRUE(rdata != nullptr);
    Bytes grown = rdata->Data();
    grown.resize(grown.size() + 0x400, 0x7F);
    rdata->SetData(std::move(grown));

    EXPECT_THROWS_CODE(image.Serialize(), ErrorCode::LayoutConflict);

    WriteOptions options;
    options.AllowRelayout = true;
    const WriteResult result = image.Build(options);
    EXPECT_TRUE(result.RelaidOut);
    const PeImage reparsed = PeImage::FromBytes(result.Data);
    const Section* copy = reparsed.FindSection(".rdata");
    ASSERT_TRUE(copy != nullptr);
    EXPECT_EQ(copy->Data().size(), rdata->Data().size());
    EXPECT_EQ(copy->Data().back(), static_cast<std::uint8_t>(0x7F));
    EXPECT_TRUE(reparsed.Validate().Ok());
}

TEST(roundtrip_save_to_disk) {
    const PeImage image = PeImage::FromBytes(test::SampleExecutable());
    const std::filesystem::path path =
        std::filesystem::temp_directory_path() / "wefe_roundtrip_sample.exe";
    image.SaveToFile(path);
    const PeImage reparsed = PeImage::FromFile(path);
    EXPECT_EQ(reparsed.EntryPoint(), image.EntryPoint());
    EXPECT_TRUE(reparsed.Validate().Ok());
    std::error_code code;
    std::filesystem::remove(path, code);
}
