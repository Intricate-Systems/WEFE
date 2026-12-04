#include "samples.hpp"
#include "test_framework.hpp"

#include "wefe/wefe.hpp"

using namespace wefe;

TEST(imports_parse_sample) {
    const PeImage image = PeImage::FromBytes(test::SampleExecutable());
    const Imports& imports = image.ImportDirectory();

    EXPECT_TRUE(imports.Present());
    EXPECT_TRUE(imports.Parsed());
    EXPECT_EQ(imports.LibraryCount(), static_cast<std::size_t>(3));
    EXPECT_EQ(imports.SymbolCount(), static_cast<std::size_t>(4));

    const ImportLibrary* kernel32 = imports.FindLibrary("KERNEL32.dll");
    ASSERT_TRUE(kernel32 != nullptr);
    EXPECT_EQ(kernel32->Symbols.size(), static_cast<std::size_t>(2));
    EXPECT_EQ(kernel32->Symbols[0].Name, std::string("ExitProcess"));
    EXPECT_EQ(kernel32->Symbols[0].Hint, static_cast<std::uint16_t>(0));
    EXPECT_TRUE(kernel32->Symbols[0].IatRva != 0);
    EXPECT_TRUE(image.RvaMapped(kernel32->Symbols[0].IatRva));
    EXPECT_EQ(image.ReadPointerRva(kernel32->Symbols[0].IatRva),
              static_cast<Va>(kernel32->Symbols[0].HintNameRva));

    const ImportSymbol* ordinal = imports.FindSymbol("NTDLL.dll", "");
    EXPECT_TRUE(ordinal == nullptr);
    const ImportLibrary* ntdll = imports.FindLibrary("ntdll.DLL");
    ASSERT_TRUE(ntdll != nullptr);
    ASSERT_EQ(ntdll->Symbols.size(), static_cast<std::size_t>(1));
    EXPECT_TRUE(ntdll->Symbols[0].ByOrdinal);
    EXPECT_EQ(ntdll->Symbols[0].Ordinal, static_cast<std::uint16_t>(0x12));
}

TEST(imports_add_preserves_existing) {
    PeImage image = PeImage::FromBytes(test::SampleExecutable());
    const Imports& before = image.ImportDirectory();
    const Va originalIat = before.FindLibrary("KERNEL32.dll")->Symbols[0].IatRva;
    const Va originalThunk = image.ReadPointerRva(originalIat);

    const Rva iatRva = image.AddImport("KERNEL32.dll", "Sleep", 7);
    EXPECT_TRUE(iatRva != 0);
    EXPECT_TRUE(image.RvaMapped(iatRva));
    EXPECT_EQ(image.ReadPointerRva(originalIat), originalThunk);

    const Bytes rebuilt = image.Serialize();
    const PeImage reparsed = PeImage::FromBytes(rebuilt);
    const Imports& imports = reparsed.ImportDirectory();
    ASSERT_TRUE(imports.Parsed());

    EXPECT_EQ(image.ReadPointerRva(originalIat), originalThunk);
    // A library added after parsing gets its own descriptor, so search every descriptor.
    const ImportSymbol* sleep = imports.FindSymbol("KERNEL32.dll", "Sleep");
    ASSERT_TRUE(sleep != nullptr);
    EXPECT_EQ(sleep->Hint, static_cast<std::uint16_t>(7));
    EXPECT_EQ(sleep->IatRva, iatRva);
    EXPECT_TRUE(reparsed.Validate().Ok());
}

TEST(imports_add_ordinal) {
    PeImage image = PeImage::FromBytes(test::SampleExecutable());
    const Rva iatRva = image.AddImportOrdinal("WS2_32.dll", 23);
    EXPECT_TRUE(image.RvaMapped(iatRva));

    const PeImage reparsed = PeImage::FromBytes(image.Serialize());
    const ImportLibrary* ws2 = reparsed.ImportDirectory().FindLibrary("WS2_32.dll");
    ASSERT_TRUE(ws2 != nullptr);
    ASSERT_EQ(ws2->Symbols.size(), static_cast<std::size_t>(1));
    EXPECT_TRUE(ws2->Symbols[0].ByOrdinal);
    EXPECT_EQ(ws2->Symbols[0].Ordinal, static_cast<std::uint16_t>(23));
    EXPECT_EQ(reparsed.ImportDirectory().SymbolCount(), static_cast<std::size_t>(5));
}

TEST(imports_delay_imports) {
    PeImage image = PeImage::FromBytes(test::SampleExecutable());
    EXPECT_FALSE(image.DelayImportDirectory().Present());
    const Rva iat = image.AddDelayImport("DUSER.dll", "DelayShow", 0);
    EXPECT_TRUE(image.RvaMapped(iat));

    const PeImage reparsed = PeImage::FromBytes(image.Serialize());
    ASSERT_TRUE(reparsed.DelayImportDirectory().Parsed());
    const DelayImportLibrary* library = reparsed.DelayImportDirectory().FindLibrary("DUSER.dll");
    ASSERT_TRUE(library != nullptr);
    EXPECT_EQ(library->Symbols.size(), static_cast<std::size_t>(1));
    EXPECT_EQ(library->Symbols[0].Name, std::string("DelayShow"));
}

TEST(exports_parse_sample) {
    const PeImage image = PeImage::FromBytes(test::SampleExecutable());
    const Exports& exports = image.ExportDirectory();
    EXPECT_TRUE(exports.Present());
    EXPECT_TRUE(exports.Parsed());
    EXPECT_EQ(exports.Count(), static_cast<std::size_t>(2));

    const ExportSymbol* function = exports.Find("SampleFunction");
    ASSERT_TRUE(function != nullptr);
    EXPECT_EQ(function->Address, 0x1000u);
    EXPECT_FALSE(function->Forwarder);

    const ExportSymbol* forwarded = exports.Find("Forwarded");
    ASSERT_TRUE(forwarded != nullptr);
    EXPECT_TRUE(forwarded->Forwarder);
    EXPECT_EQ(forwarded->ForwarderName, std::string("KERNEL32.ExitProcess"));
}

TEST(exports_add_and_forward) {
    PeImage image = PeImage::FromBytes(test::SampleExecutable());
    image.AddExport("Injected", 0x1000);
    image.AddForwardedExport("Alias", "NTDLL.RtlZeroMemory");

    EXPECT_TRUE(image.ExportDirectory().Find("Injected") != nullptr);
    const PeImage reparsed = PeImage::FromBytes(image.Serialize());
    ASSERT_TRUE(reparsed.ExportDirectory().Parsed());

    const ExportSymbol* injected = reparsed.ExportDirectory().Find("Injected");
    ASSERT_TRUE(injected != nullptr);
    EXPECT_EQ(injected->Address, 0x1000u);

    const ExportSymbol* alias = reparsed.ExportDirectory().Find("Alias");
    ASSERT_TRUE(alias != nullptr);
    EXPECT_TRUE(alias->Forwarder);
    EXPECT_EQ(alias->ForwarderName, std::string("NTDLL.RtlZeroMemory"));
    EXPECT_TRUE(reparsed.ExportDirectory().ConsistencyIssues().empty());
}

TEST(exports_module_name_and_dedup) {
    Exports exports;
    EXPECT_TRUE(exports.Symbols().empty());
    exports.SetModuleName("sample.dll");
    exports.Add("One", 0x1000);
    exports.Add("One", 0x1010);
    EXPECT_EQ(exports.Count(), static_cast<std::size_t>(1));
    EXPECT_EQ(exports.Find("one")->Address, 0x1010u);
    EXPECT_TRUE(exports.Remove("One"));
    EXPECT_FALSE(exports.Remove("One"));
}

TEST(exports_definitions_in_image) {
    PeImage image = PeImage::FromBytes(test::SampleExecutable());
    const ExportSymbol& symbol = image.AddExport("Exported", 0x1000);
    EXPECT_EQ(symbol.Ordinal, 3u);
    EXPECT_TRUE(image.Dirty());

    const PeImage reparsed = PeImage::FromBytes(image.Serialize());
    const ExportSymbol* found = reparsed.ExportDirectory().FindByOrdinal(3);
    ASSERT_TRUE(found != nullptr);
    EXPECT_EQ(found->Name, std::string("Exported"));
}
