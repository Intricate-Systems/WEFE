#include <algorithm>
#include <cstdio>
#include <cstring>
#include <string>

#include "helpers.hpp"
#include "samples.hpp"
#include "test_framework.hpp"

#include "wefe/wefe.hpp"

using namespace wefe;

namespace {

void WriteU64(Bytes& file, std::size_t offset, std::uint64_t value) {
    test::WriteU32(file, offset, static_cast<std::uint32_t>(value & 0xFFFFFFFFu));
    test::WriteU32(file, offset + 4, static_cast<std::uint32_t>(value >> 32));
}

std::string SectionNameAt(const Bytes& file, std::size_t headerOffset) {
    std::string name;
    for (std::size_t index = 0; index < 8; ++index) {
        const char value = static_cast<char>(file[headerOffset + index]);
        if (value == '\0') {
            break;
        }
        name.push_back(value);
    }
    return name;
}

struct LoadConfigFixture {
    Bytes File;
    Rva SectionRva = 0;
    std::size_t SectionRawOffset = 0;
    test::ImageOffsets Offsets;
};

// Builds an image with a .lc section whose load config points at SAFESEH, guard CF, address-taken
// IAT, long-jump and EH continuation tables inside the same section.
LoadConfigFixture MakeLoadConfigImage() {
    ImageBuilder builder(Subsystem::WindowsCui);
    builder.SetEntryPoint(0x1000);
    builder.AddSection(".text", Bytes{0xC3},
                       SectionCharacteristics::Code | SectionCharacteristics::Execute |
                           SectionCharacteristics::Read);
    builder.AddSection(".lc", Bytes(0x400, 0),
                       SectionCharacteristics::InitializedData | SectionCharacteristics::Read |
                           SectionCharacteristics::Write);

    LoadConfigFixture fixture;
    fixture.File = builder.Build();
    fixture.Offsets = test::Locate(fixture.File);
    for (std::uint16_t index = 0; index < fixture.Offsets.SectionCount; ++index) {
        const std::size_t base = fixture.Offsets.Sections + index * SectionHeaderSize;
        if (SectionNameAt(fixture.File, base) == ".lc") {
            fixture.SectionRva = test::ReadU32(fixture.File, base + 12);
            fixture.SectionRawOffset = test::ReadU32(fixture.File, base + 20);
        }
    }
    return fixture;
}

void FillLoadConfig(LoadConfigFixture& fixture) {
    const Va imageBase = 0x140000000ull;
    const std::size_t base = fixture.SectionRawOffset;
    const auto u16 = [&fixture, base](std::size_t offset, std::uint16_t value) {
        test::WriteU16(fixture.File, base + offset, value);
    };
    const auto u32 = [&fixture, base](std::size_t offset, std::uint32_t value) {
        test::WriteU32(fixture.File, base + offset, value);
    };
    const auto u64 = [&fixture, base](std::size_t offset, std::uint64_t value) {
        WriteU64(fixture.File, base + offset, value);
    };

    u32(0x00, 0x148);
    u64(0x140, imageBase + fixture.SectionRva + 0x2F0); // UmaFunctionPointers
    u64(0x58, imageBase + 0x1000); // security cookie inside .text
    u64(0x60, imageBase + fixture.SectionRva + 0x180); // safeseh table
    u64(0x68, 2);
    u32(0x90, 0x00041400u); // cf instrumented | function table | sorted
    u64(0x80, imageBase + fixture.SectionRva + 0x190); // guard cf table
    u64(0x88, 2);
    u64(0xA0, imageBase + fixture.SectionRva + 0x1A0); // address-taken iat
    u64(0xA8, 1);
    u64(0xB0, imageBase + fixture.SectionRva + 0x1B0); // long jump targets
    u64(0xB8, 1);
    u64(0x108, imageBase + fixture.SectionRva + 0x1C0); // eh continuations
    u64(0x110, 1);
    u16(0x94, 0x1234); // code integrity flags

    u32(0x180, 0x1000);
    u32(0x184, 0x1004);
    u32(0x190, 0x1000);
    u32(0x194, 0x1004);
    u32(0x1A0, 0x1004);
    u32(0x1B0, 0x1000);
    u32(0x1C0, 0x1000);

    // Enclave configuration and its single import entry.
    u64(0xF8, imageBase + fixture.SectionRva + 0x200);
    u32(0x200, 0x50);
    u32(0x204, 0x50);
    u32(0x20C, 1);
    u32(0x210, fixture.SectionRva + 0x260);
    u32(0x214, 0x50);
    for (std::size_t index = 0; index < 16; ++index) {
        fixture.File[base + 0x218 + index] = 0xAA;
        fixture.File[base + 0x228 + index] = 0xBB;
    }
    u32(0x238, 1);
    u32(0x23C, 2);
    u64(0x240, 0x100000);
    u32(0x248, 4);
    u32(0x24C, 5);
    u32(0x260, 1);
    u32(0x264, 3);
    for (std::size_t index = 0; index < 32; ++index) {
        fixture.File[base + 0x268 + index] = 0x11;
    }
    for (std::size_t index = 0; index < 16; ++index) {
        fixture.File[base + 0x288 + index] = 0x22;
        fixture.File[base + 0x298 + index] = 0x33;
    }
    u32(0x2A8, 0x1000);

    // Volatile metadata header, access table and info range table.
    u64(0x100, imageBase + fixture.SectionRva + 0x2C0);
    u32(0x2C0, 24);
    u16(0x2C4, 1);
    u16(0x2C6, 2);
    u32(0x2C8, fixture.SectionRva + 0x300);
    u32(0x2CC, 8);
    u32(0x2D0, fixture.SectionRva + 0x308);
    u32(0x2D4, 8);
    u32(0x300, 0x1000);
    u32(0x304, 0x1004);
    u32(0x308, 0x1000);
    u32(0x30C, 0x20);

    // Dynamic value relocation table with one v1 block.
    u64(0xC0, imageBase + fixture.SectionRva + 0x320);
    u32(0x320, 1);
    u32(0x324, 16);
    u64(0x328, 3);
    u32(0x330, 4);
    fixture.File[base + 0x334] = 0xAA;
    fixture.File[base + 0x335] = 0xBB;
    fixture.File[base + 0x336] = 0xCC;
    fixture.File[base + 0x337] = 0xDD;

    test::WriteU32(fixture.File, fixture.Offsets.Directories + 10 * 8, fixture.SectionRva);
    test::WriteU32(fixture.File, fixture.Offsets.Directories + 10 * 8 + 4, 0x200);
}

// Appends a COFF symbol table and string table to a file-layout image and points the COFF header
// at them. Returns the symbol table offset.
std::size_t AppendCoffSymbols(Bytes& file, const std::string& longName) {
    while (file.size() % 4 != 0) {
        file.push_back(0);
    }
    const std::size_t symbolOffset = file.size();

    const auto appendSymbol = [&file](const std::string& shortName, std::uint32_t nameOffset,
                                      std::uint32_t value, std::int16_t section, std::uint16_t type,
                                      std::uint8_t storage, std::uint8_t auxiliary) {
        Bytes record(18, 0);
        if (nameOffset != 0) {
            // First four bytes zero, next four an offset into the string table.
            for (int index = 0; index < 4; ++index) {
                record[4 + static_cast<std::size_t>(index)] =
                    static_cast<std::uint8_t>((nameOffset >> (index * 8)) & 0xFF);
            }
        } else {
            for (std::size_t index = 0; index < shortName.size() && index < 8; ++index) {
                record[index] = static_cast<std::uint8_t>(shortName[index]);
            }
        }
        for (int index = 0; index < 4; ++index) {
            record[8 + static_cast<std::size_t>(index)] =
                static_cast<std::uint8_t>((value >> (index * 8)) & 0xFF);
        }
        record[12] = static_cast<std::uint8_t>(section & 0xFF);
        record[13] = static_cast<std::uint8_t>((static_cast<std::uint16_t>(section) >> 8) & 0xFF);
        record[14] = static_cast<std::uint8_t>(type & 0xFF);
        record[15] = static_cast<std::uint8_t>((type >> 8) & 0xFF);
        record[16] = storage;
        record[17] = auxiliary;
        file.insert(file.end(), record.begin(), record.end());
        for (std::uint8_t aux = 0; aux < auxiliary; ++aux) {
            file.insert(file.end(), 18, 0);
        }
    };

    appendSymbol(".file", 0, 0, 1, 0, 103, 1);
    appendSymbol("", 4, 0x1000, 1, 0x20, 2, 0);

    Bytes strings(4, 0);
    const std::uint32_t stringSize = static_cast<std::uint32_t>(4 + longName.size() + 1);
    for (int index = 0; index < 4; ++index) {
        strings[static_cast<std::size_t>(index)] =
            static_cast<std::uint8_t>((stringSize >> (index * 8)) & 0xFF);
    }
    strings.insert(strings.end(), longName.begin(), longName.end());
    strings.push_back(0);
    file.insert(file.end(), strings.begin(), strings.end());

    const test::ImageOffsets offsets = test::Locate(file);
    test::WriteU32(file, offsets.Coff + 8, static_cast<std::uint32_t>(symbolOffset));
    test::WriteU16(file, offsets.Coff + 12, 3); // two symbols plus one auxiliary record
    return symbolOffset;
}

} // namespace

TEST(load_config_safeseh_and_guard_tables) {
    LoadConfigFixture fixture = MakeLoadConfigImage();
    FillLoadConfig(fixture);

    PeImage image = PeImage::FromBytes(fixture.File);
    const LoadConfigDirectory& config = image.LoadConfig();
    ASSERT_TRUE(config.Present());
    ASSERT_TRUE(config.Parsed());
    EXPECT_EQ(config.StructureSize(), 0x148u);
    EXPECT_EQ(config.UmaFunctionPointers(), image.ImageBase() + fixture.SectionRva + 0x2F0);
    EXPECT_TRUE(config.SafeSehEnabled());
    EXPECT_EQ(config.SafeSehTable(), image.ImageBase() + fixture.SectionRva + 0x180);
    EXPECT_EQ(config.SafeSehCount(), 2u);
    ASSERT_EQ(config.SafeSehHandlers().size(), static_cast<std::size_t>(2));
    EXPECT_EQ(config.SafeSehHandlers()[0], 0x1000u);
    EXPECT_EQ(config.SafeSehHandlers()[1], 0x1004u);
    ASSERT_EQ(config.GuardCfFunctions().size(), static_cast<std::size_t>(2));
    ASSERT_EQ(config.AddressTakenIatEntries().size(), static_cast<std::size_t>(1));
    EXPECT_EQ(config.AddressTakenIatEntries()[0], 0x1004u);
    ASSERT_EQ(config.LongJumpTargets().size(), static_cast<std::size_t>(1));
    ASSERT_EQ(config.EhContinuations().size(), static_cast<std::size_t>(1));
    EXPECT_EQ(config.EhContinuations()[0], 0x1000u);
    EXPECT_EQ(config.CodeIntegrityInfo().Flags, 0x1234u);

    const EnclaveConfiguration& enclave = config.EnclaveConfig();
    ASSERT_TRUE(enclave.Present);
    ASSERT_TRUE(enclave.Parsed);
    EXPECT_EQ(enclave.Size, 0x50u);
    EXPECT_EQ(enclave.NumberOfImports, 1u);
    ASSERT_EQ(enclave.Imports.size(), static_cast<std::size_t>(1));
    EXPECT_EQ(enclave.Imports[0].MatchType, 1u);
    EXPECT_EQ(enclave.Imports[0].ImportName, 0x1000u);
    EXPECT_EQ(enclave.Imports[0].UniqueOrAuthorId[0], 0x11);
    EXPECT_EQ(enclave.EnclaveSize, 0x100000ull);

    const VolatileMetadata& volatileMetadata = config.VolatileMetadataInfo();
    ASSERT_TRUE(volatileMetadata.Present);
    ASSERT_TRUE(volatileMetadata.Parsed);
    EXPECT_EQ(volatileMetadata.MinimumVersion, 1);
    EXPECT_EQ(volatileMetadata.MaximumVersion, 2);
    ASSERT_EQ(volatileMetadata.AccessTable.size(), static_cast<std::size_t>(2));
    EXPECT_EQ(volatileMetadata.AccessTable[0], 0x1000u);
    ASSERT_EQ(volatileMetadata.InfoRanges.size(), static_cast<std::size_t>(1));
    EXPECT_EQ(volatileMetadata.InfoRanges[0].Address, 0x1000u);
    EXPECT_EQ(volatileMetadata.InfoRanges[0].Size, 0x20u);

    const DynamicValueRelocationTable& dynamicRelocations = config.DynamicRelocations();
    ASSERT_TRUE(dynamicRelocations.Present);
    ASSERT_TRUE(dynamicRelocations.Parsed);
    EXPECT_EQ(dynamicRelocations.Version, 1u);
    ASSERT_EQ(dynamicRelocations.Blocks.size(), static_cast<std::size_t>(1));
    EXPECT_EQ(dynamicRelocations.Blocks[0].Symbol, 3u);
    ASSERT_EQ(dynamicRelocations.Blocks[0].Fixups.size(), static_cast<std::size_t>(4));
    EXPECT_EQ(dynamicRelocations.Blocks[0].Fixups[0], 0xAA);

    const ValidationReport report = image.Validate();
    bool sawArchitectureNote = false;
    for (const Diagnostic& diagnostic : report.Diagnostics) {
        if (diagnostic.Code == "safeseh.architecture") {
            sawArchitectureNote = true;
            EXPECT_EQ(diagnostic.Kind, DiagnosticKind::Security);
        }
    }
    EXPECT_TRUE(sawArchitectureNote);

    // Remove one guard entry, add an EH continuation and rebuild. Counts, table pointers and the
    // guard flags must all follow the tables.
    EXPECT_TRUE(image.LoadConfig().RemoveGuardCfFunction(0x1000));
    image.LoadConfig().AddEhContinuation(0x1004);
    const PeImage rebuilt = PeImage::FromBytes(image.Serialize());
    const LoadConfigDirectory& parsed = rebuilt.LoadConfig();
    ASSERT_TRUE(parsed.Parsed());
    ASSERT_EQ(parsed.GuardCfFunctions().size(), static_cast<std::size_t>(1));
    EXPECT_EQ(parsed.GuardCfFunctions()[0], 0x1004u);
    EXPECT_TRUE(HasFlag(parsed.GuardFlags(), GuardFlags::CfFunctionTablePresent));
    EXPECT_EQ(parsed.EhContinuations().size(), static_cast<std::size_t>(2));
    EXPECT_TRUE(HasFlag(parsed.GuardFlags(), GuardFlags::GuardEhContinuationTablePresent));
    EXPECT_TRUE(parsed.SafeSehEnabled());
}

TEST(unwind_handler_scopes_and_chained_info) {
    PeImage image = PeImage::FromBytes(test::SampleExecutable());
    const std::vector<RuntimeFunction> existing = image.Exceptions().Functions();
    for (const RuntimeFunction& function : existing) {
        image.Exceptions().RemoveFunction(function.BeginAddress);
    }

    // UNWIND_INFO with an exception handler and __C_specific_handler scope data: version 1,
    // exception handler flag, prolog 0x10, no unwind codes, handler rva, count, one entry.
    Bytes scopeInfo{0x09, 0x10, 0x00, 0x00};
    const Rva handlerRva = 0x1000;
    for (int index = 0; index < 4; ++index) {
        scopeInfo.push_back(static_cast<std::uint8_t>((handlerRva >> (index * 8)) & 0xFF));
    }
    scopeInfo.insert(scopeInfo.end(), {0x01, 0x00, 0x00, 0x00}); // scope count
    const std::uint32_t scopeValues[] = {0x1000, 0x1004, 0x1000, 0x0000};
    for (const std::uint32_t value : scopeValues) {
        for (int index = 0; index < 4; ++index) {
            scopeInfo.push_back(static_cast<std::uint8_t>((value >> (index * 8)) & 0xFF));
        }
    }
    image.Exceptions().AddFunction(0x1000, 0x1010, scopeInfo);

    // Chained unwind info: same header with the chain-info flag and a parent runtime function.
    Bytes chainedInfo{0x21, 0x00, 0x00, 0x00};
    const std::uint32_t chainedValues[] = {0x1000, 0x1004, 0x1000};
    for (const std::uint32_t value : chainedValues) {
        for (int index = 0; index < 4; ++index) {
            chainedInfo.push_back(static_cast<std::uint8_t>((value >> (index * 8)) & 0xFF));
        }
    }
    image.Exceptions().AddFunction(0x1020, 0x1030, chainedInfo);

    const PeImage rebuilt = PeImage::FromBytes(image.Serialize());
    const ExceptionDirectory& exceptions = rebuilt.Exceptions();
    ASSERT_TRUE(exceptions.Parsed());
    ASSERT_EQ(exceptions.Count(), static_cast<std::size_t>(2));

    const RuntimeFunction* scoped = exceptions.FindFunction(0x1002);
    ASSERT_TRUE(scoped != nullptr);
    const std::optional<UnwindInfo> scopedInfo =
        exceptions.ParseUnwindInfo(rebuilt, scoped->UnwindInfoAddress);
    ASSERT_TRUE(scopedInfo.has_value());
    EXPECT_TRUE(scopedInfo->HasExceptionHandler());
    EXPECT_EQ(scopedInfo->HandlerKind, HandlerDataKind::CScopeTable);
    ASSERT_EQ(scopedInfo->Scopes.size(), static_cast<std::size_t>(1));
    EXPECT_EQ(scopedInfo->Scopes[0].BeginAddress, 0x1000u);
    EXPECT_EQ(scopedInfo->Scopes[0].EndAddress, 0x1004u);
    EXPECT_EQ(scopedInfo->Scopes[0].HandlerAddress, 0x1000u);

    const RuntimeFunction* chained = exceptions.FindFunction(0x1022);
    ASSERT_TRUE(chained != nullptr);
    const std::optional<UnwindInfo> chainedParsed =
        exceptions.ParseUnwindInfo(rebuilt, chained->UnwindInfoAddress);
    ASSERT_TRUE(chainedParsed.has_value());
    EXPECT_TRUE(chainedParsed->Chained());
    ASSERT_TRUE(chainedParsed->ChainedFunction.has_value());
    EXPECT_EQ(chainedParsed->ChainedFunction->BeginAddress, 0x1000u);
    EXPECT_EQ(chainedParsed->ChainedFunction->UnwindInfoAddress, 0x1000u);
    EXPECT_TRUE(exceptions.UnwindChain(rebuilt, 0x1022).size() >= static_cast<std::size_t>(1));
}

TEST(coff_symbols_parse_and_follow_overlay) {
    const std::string longName = "wefe_long_symbol_name";
    Bytes file = test::SampleExecutable();
    const std::size_t symbolOffset = AppendCoffSymbols(file, longName);

    PeImage image = PeImage::FromBytes(file);
    const CoffSymbolTable& symbols = image.SymbolTable();
    ASSERT_TRUE(symbols.Present());
    ASSERT_TRUE(symbols.Parsed());
    ASSERT_EQ(symbols.Symbols().size(), static_cast<std::size_t>(2));
    EXPECT_EQ(symbols.Symbols()[0].Name, std::string(".file"));
    EXPECT_EQ(symbols.Symbols()[0].AuxiliaryCount, 1);
    EXPECT_EQ(symbols.Symbols()[0].Auxiliary.size(), static_cast<std::size_t>(18));
    EXPECT_EQ(symbols.Symbols()[1].Name, longName);
    EXPECT_EQ(symbols.Symbols()[1].Value, 0x1000u);
    EXPECT_EQ(symbols.Symbols()[1].SectionNumber, static_cast<std::int16_t>(1));
    EXPECT_EQ(symbols.Symbols()[1].Type, 0x20u);
    EXPECT_EQ(symbols.Symbols()[1].StorageClass, 2u);
    ASSERT_EQ(symbols.Strings().size(), static_cast<std::size_t>(1));
    EXPECT_EQ(symbols.Strings()[0], longName);
    EXPECT_EQ(symbols.SymbolTableOffset(), symbolOffset);

    // Adding a section pushes the overlay (and the symbol table) later in the file. The COFF
    // header pointer must follow it.
    Section extra(".extra",
                  SectionCharacteristics::InitializedData | SectionCharacteristics::Read);
    extra.SetData(Bytes(16, 0x5A));
    image.AddSection(std::move(extra));
    const PeImage rebuilt = PeImage::FromBytes(image.Serialize());
    ASSERT_TRUE(rebuilt.SymbolTable().Parsed());
    ASSERT_EQ(rebuilt.SymbolTable().Symbols().size(), static_cast<std::size_t>(2));
    EXPECT_EQ(rebuilt.SymbolTable().Symbols()[1].Name, longName);
    EXPECT_TRUE(rebuilt.SymbolTable().SymbolTableOffset() != symbolOffset);
    EXPECT_EQ(rebuilt.SymbolTable().SymbolTableOffset() % 4, static_cast<std::uint64_t>(0));
}

TEST(transaction_rollback_and_commit) {
    PeImage image = PeImage::FromBytes(test::SampleExecutable());
    const std::size_t sectionCount = image.SectionCount();
    const Rva entry = image.EntryPoint();

    {
        ImageTransaction transaction = image.Transaction();
        EXPECT_TRUE(transaction.Active());
        image.AddSection(Section(".rolled", SectionCharacteristics::InitializedData |
                                              SectionCharacteristics::Read));
        image.SetEntryPoint(0x1001);
        image.LoadConfig().AddGuardCfFunction(0x1000);
        transaction.Rollback();
        EXPECT_FALSE(transaction.Active());
    }
    EXPECT_EQ(image.SectionCount(), sectionCount);
    EXPECT_EQ(image.EntryPoint(), entry);
    EXPECT_FALSE(image.LoadConfig().Present());

    {
        ImageTransaction transaction = image.Transaction();
        image.AddSection(Section(".committed", SectionCharacteristics::InitializedData |
                                                SectionCharacteristics::Read));
        transaction.Commit();
    }
    EXPECT_EQ(image.SectionCount(), sectionCount + 1);
    EXPECT_TRUE(image.FindSection(".committed") != nullptr);
}

TEST(unknown_directories_are_preserved) {
    PeImage image = PeImage::FromBytes(test::SampleExecutable());
    const Section* rdata = image.FindSection(".rdata");
    ASSERT_TRUE(rdata != nullptr);
    const Bytes expected = image.DirectoryBytes(DirectoryIndex::Resource); // empty
    EXPECT_TRUE(expected.empty());

    image.SetDirectory(DirectoryIndex::Architecture, DataDirectory{rdata->VirtualAddress(), 5});
    EXPECT_EQ(image.DirectoryStateOf(DirectoryIndex::Architecture), DirectoryState::Preserved);
    const Bytes marker = image.DirectoryBytes(DirectoryIndex::Architecture);
    ASSERT_EQ(marker.size(), static_cast<std::size_t>(5));

    const PeImage rebuilt = PeImage::FromBytes(image.Serialize());
    EXPECT_EQ(rebuilt.DirectoryStateOf(DirectoryIndex::Architecture), DirectoryState::Preserved);
    EXPECT_TRUE(rebuilt.DirectoryBytes(DirectoryIndex::Architecture) == marker);
}

TEST(mapped_image_roundtrip_and_reconstruction_validation) {
    PeImage image = PeImage::FromBytes(test::SampleExecutable());
    const Bytes mapped = image.MappedImage();
    EXPECT_EQ(mapped.size(), static_cast<std::size_t>(image.SizeOfImage()));

    const PeImage loaded = PeImage::FromMappedImage(mapped, image.ImageBase());
    EXPECT_TRUE(loaded.IsImageLayout());
    EXPECT_EQ(loaded.SectionCount(), image.SectionCount());
    for (const Section& section : image.Sections()) {
        const Section* copy = loaded.FindSection(section.Name());
        ASSERT_TRUE(copy != nullptr);
        EXPECT_TRUE(copy->Data().size() >= section.Data().size());
    }

    PeImage modified = PeImage::FromBytes(test::SampleExecutable());
    modified.AddImport("KERNEL32.dll", "Sleep");
    modified.AddSection(Section(".payload", SectionCharacteristics::InitializedData |
                                              SectionCharacteristics::Read));
    modified.LoadConfig().AddGuardCfFunction(0x1000);
    const ValidationReport report = modified.ValidateRebuild();
    EXPECT_FALSE(report.HasErrors());
    bool sawValidated = false;
    for (const Diagnostic& diagnostic : report.Diagnostics) {
        if (diagnostic.Code == "rebuild.validated") {
            sawValidated = true;
        }
    }
    EXPECT_TRUE(sawValidated);
}

TEST(signature_state_invalidation) {
    PeImage unsignedImage = PeImage::FromBytes(test::SampleExecutable());
    EXPECT_EQ(unsignedImage.SignatureStateOf(), SignatureState::Unsigned);

    Bytes file = test::SampleExecutable();
    PeImage image = PeImage::FromBytes(file);
    image.CertificatesTable().Add(Bytes{1, 2, 3, 4});
    const Bytes signedFile = image.Serialize();
    PeImage signedImage = PeImage::FromBytes(signedFile);
    ASSERT_TRUE(signedImage.CertificatesTable().Signed());
    EXPECT_EQ(signedImage.SignatureStateOf(), SignatureState::DigestMismatch);

    signedImage.SetEntryPoint(signedImage.EntryPoint());
    EXPECT_EQ(signedImage.SignatureStateOf(), SignatureState::InvalidatedByModification);
    const WriteResult result = signedImage.Build();
    EXPECT_TRUE(result.SignatureInvalidated);
}

TEST(capi_extended_surface_and_transaction) {
    PeImage source = PeImage::FromBytes(test::SampleExecutable());
    source.Exceptions().AddLeafFunction(0x1000, 0x1004);
    source.LoadConfig().AddGuardCfFunction(0x1000);
    const Bytes bytes = source.Serialize();

    wefe_image* image = nullptr;
    wefe_error* error = nullptr;
    ASSERT_EQ(wefe_image_from_memory(bytes.data(), bytes.size(), &image, &error), WEFE_OK);
    ASSERT_TRUE(image != nullptr);

    EXPECT_EQ(wefe_guard_cf_function_count(image), static_cast<std::size_t>(1));
    EXPECT_EQ(wefe_guard_cf_function_at(image, 0), 0x1000u);
    EXPECT_EQ(wefe_se_handler_count(image), 0ull);
    EXPECT_EQ(wefe_signature_state(image), 0);

    ASSERT_EQ(wefe_runtime_function_count(image), static_cast<std::size_t>(1));
    uint8_t version = 0;
    uint8_t flags = 0;
    uint8_t prolog = 0;
    uint8_t frameRegister = 0;
    uint8_t frameOffset = 0;
    uint32_t handlerRva = 0;
    int handlerKind = -1;
    uint32_t chainedBegin = 0;
    uint32_t chainedEnd = 0;
    uint32_t chainedUnwind = 0;
    size_t scopeCount = 0;
    ASSERT_EQ(wefe_unwind_info(image, 0, &version, &flags, &prolog, &frameRegister, &frameOffset,
                               &handlerRva, &handlerKind, &chainedBegin, &chainedEnd,
                               &chainedUnwind, &scopeCount),
              WEFE_OK);
    EXPECT_EQ(version, static_cast<uint8_t>(1));
    EXPECT_EQ(scopeCount, static_cast<std::size_t>(0));
    EXPECT_EQ(wefe_unwind_code_count(image, 0), static_cast<std::size_t>(0));

    const size_t sectionCount = wefe_section_count(image);
    wefe_transaction* transaction = nullptr;
    ASSERT_EQ(wefe_transaction_begin(image, &transaction, &error), WEFE_OK);
    size_t index = 0;
    ASSERT_EQ(wefe_add_section(image, ".catx", nullptr, 0,
                               WEFE_SCN_CNT_INITIALIZED_DATA | WEFE_SCN_MEM_READ, &index, &error),
              WEFE_OK);
    EXPECT_EQ(wefe_section_count(image), sectionCount + 1);
    ASSERT_EQ(wefe_transaction_rollback(transaction, &error), WEFE_OK);
    wefe_transaction_free(transaction);
    EXPECT_EQ(wefe_section_count(image), sectionCount);

    ASSERT_EQ(wefe_transaction_begin(image, &transaction, &error), WEFE_OK);
    ASSERT_EQ(wefe_add_section(image, ".committed", nullptr, 0,
                               WEFE_SCN_CNT_INITIALIZED_DATA | WEFE_SCN_MEM_READ, &index, &error),
              WEFE_OK);
    ASSERT_EQ(wefe_transaction_commit(transaction, &error), WEFE_OK);
    wefe_transaction_free(transaction);
    EXPECT_EQ(wefe_section_count(image), sectionCount + 1);

    uint8_t* mapped = nullptr;
    size_t mappedSize = 0;
    ASSERT_EQ(wefe_serialize_mapped(image, nullptr, &mapped, &mappedSize, &error), WEFE_OK);
    EXPECT_TRUE(mappedSize >= wefe_image_size_of_image(image));
    wefe_free_bytes(mapped);
    wefe_image_free(image);
}

TEST(guard_table_entry_flags_roundtrip) {
    PeImage image = PeImage::FromBytes(test::SampleExecutable());
    LoadConfigDirectory& config = image.LoadConfig();
    config.SetGuardFlags(0x40000000u | 0x00000400u); // eight-byte entries, table present
    config.AddGuardCfFunction(0x1000);
    config.SetGuardCfFunctionFlags(0x1000, 0x00000003u);
    config.AddAddressTakenIatEntry(0x1010);
    config.AddLongJumpTarget(0x1020);
    config.AddEhContinuation(0x1030);

    const PeImage rebuilt = PeImage::FromBytes(image.Serialize());
    const LoadConfigDirectory& parsed = rebuilt.LoadConfig();
    ASSERT_TRUE(parsed.Parsed());
    EXPECT_EQ(parsed.GuardFunctionTableStride(), 8u);
    ASSERT_EQ(parsed.GuardCfFunctions().size(), static_cast<std::size_t>(1));
    ASSERT_EQ(parsed.GuardCfFunctionFlags().size(), static_cast<std::size_t>(1));
    EXPECT_EQ(parsed.GuardCfFunctionFlags()[0], 3u);
    EXPECT_EQ(parsed.GuardCFFunctionCount(), 1ull);
    ASSERT_EQ(parsed.AddressTakenIatEntries().size(), static_cast<std::size_t>(1));
    EXPECT_EQ(parsed.AddressTakenIatEntries()[0], 0x1010u);
    ASSERT_EQ(parsed.LongJumpTargets().size(), static_cast<std::size_t>(1));
    EXPECT_EQ(parsed.LongJumpTargets()[0], 0x1020u);
    ASSERT_EQ(parsed.EhContinuations().size(), static_cast<std::size_t>(1));
    EXPECT_EQ(parsed.EhContinuations()[0], 0x1030u);
    EXPECT_TRUE(HasFlag(parsed.GuardFlags(), GuardFlags::GuardEhContinuationTablePresent));
}

TEST(capi_security_metadata_editing) {
    const Bytes sample = test::SampleExecutable();
    wefe_image* image = nullptr;
    wefe_error* error = nullptr;
    ASSERT_EQ(wefe_image_from_memory(sample.data(), sample.size(), &image, &error), WEFE_OK);
    ASSERT_TRUE(image != nullptr);

    int removed = 0;
    ASSERT_EQ(wefe_add_guard_address_taken_iat(image, 0x1010, &error), WEFE_OK);
    EXPECT_EQ(wefe_guard_address_taken_iat_count(image), static_cast<size_t>(1));
    ASSERT_EQ(wefe_remove_guard_address_taken_iat(image, 0x1010, &removed, &error), WEFE_OK);
    EXPECT_EQ(removed, 1);
    EXPECT_EQ(wefe_guard_address_taken_iat_count(image), static_cast<size_t>(0));

    ASSERT_EQ(wefe_add_guard_long_jump(image, 0x1020, &error), WEFE_OK);
    ASSERT_EQ(wefe_remove_guard_long_jump(image, 0x1020, &removed, &error), WEFE_OK);
    EXPECT_EQ(removed, 1);
    ASSERT_EQ(wefe_add_guard_eh_continuation(image, 0x1030, &error), WEFE_OK);
    ASSERT_EQ(wefe_remove_guard_eh_continuation(image, 0x1030, &removed, &error), WEFE_OK);
    EXPECT_EQ(removed, 1);
    ASSERT_EQ(wefe_add_safeseh_handler(image, 0x1040, &error), WEFE_OK);
    EXPECT_EQ(wefe_safe_seh_enabled(image), 1);
    ASSERT_EQ(wefe_remove_safeseh_handler(image, 0x1040, &removed, &error), WEFE_OK);
    EXPECT_EQ(removed, 1);

    ASSERT_EQ(wefe_set_guard_flags(image, 0x00000400u, &error), WEFE_OK);
    ASSERT_EQ(wefe_add_guard_cf_function(image, 0x1000, &error), WEFE_OK);
    ASSERT_EQ(wefe_set_guard_cf_function_flags(image, 0x1000, 3, &error), WEFE_OK);
    EXPECT_EQ(wefe_guard_cf_function_flags_at(image, 0), 3u);
    EXPECT_EQ(wefe_guard_cf_enabled(image), 1);
    ASSERT_EQ(wefe_remove_guard_cf_function(image, 0x1000, &removed, &error), WEFE_OK);
    EXPECT_EQ(removed, 1);
    EXPECT_EQ(wefe_guard_cf_function_count(image), static_cast<size_t>(0));

    ASSERT_EQ(wefe_set_guard_function_pointers(image, 0x140001000ull, 0x140002000ull, &error),
              WEFE_OK);
    EXPECT_EQ(wefe_guard_cf_check_function(image), 0x140001000ull);
    EXPECT_EQ(wefe_guard_cf_dispatch_function(image), 0x140002000ull);
    ASSERT_EQ(wefe_set_code_integrity(image, 1, 2, 3, &error), WEFE_OK);
    EXPECT_EQ(wefe_code_integrity_flags(image), static_cast<uint16_t>(1));
    EXPECT_EQ(wefe_code_integrity_catalog(image), static_cast<uint16_t>(2));
    EXPECT_EQ(wefe_code_integrity_catalog_offset(image), 3u);

    ASSERT_EQ(wefe_add_unwind(image, 0x1000, 0x1004, nullptr, 0, &error), WEFE_OK);
    int updated = 0;
    ASSERT_EQ(wefe_set_unwind_range(image, 0x1000, 0x1008, &updated, &error), WEFE_OK);
    EXPECT_EQ(updated, 1);
    uint32_t begin = 0;
    uint32_t end = 0;
    ASSERT_EQ(wefe_runtime_function_at(image, 0, &begin, &end, nullptr), WEFE_OK);
    EXPECT_EQ(begin, 0x1000u);
    EXPECT_EQ(end, 0x1008u);

    ASSERT_EQ(wefe_add_tls_callback(image, 0x1050, &error), WEFE_OK);
    ASSERT_EQ(wefe_remove_tls_callback(image, 0x1050, &removed, &error), WEFE_OK);
    EXPECT_EQ(removed, 1);

    size_t trailing = 1;
    EXPECT_TRUE(wefe_load_config_trailing(image, &trailing) == nullptr || trailing == 0);
    EXPECT_TRUE(wefe_load_config_structure_size(image) > 0);

    const size_t debugCount = wefe_debug_entry_count(image);
    const uint8_t debugData[4] = {1, 2, 3, 4};
    ASSERT_EQ(wefe_add_debug_entry(image, 0, debugData, sizeof(debugData), &error), WEFE_OK);
    EXPECT_EQ(wefe_debug_entry_count(image), debugCount + 1);
    ASSERT_EQ(wefe_remove_debug_entry(image, debugCount, &removed, &error), WEFE_OK);
    EXPECT_EQ(removed, 1);
    ASSERT_EQ(wefe_set_pdb_path(image, "build\\app.pdb", nullptr, 0, 2, &error), WEFE_OK);

    uint32_t delayIat = 0;
    ASSERT_EQ(wefe_add_delay_import(image, "USER32.dll", "MessageBoxA", 0, &delayIat, &error),
              WEFE_OK);
    EXPECT_TRUE(delayIat != 0);
    const uint8_t namedResource[3] = {9, 8, 7};
    ASSERT_EQ(wefe_add_resource_named(image, "MYTYPE", "MYNAME", 0x0409, namedResource,
                                      sizeof(namedResource), &error),
              WEFE_OK);

    const uint8_t certificate[6] = {0x30, 0x04, 1, 2, 3, 4};
    ASSERT_EQ(wefe_add_certificate(image, 2, certificate, sizeof(certificate), &error), WEFE_OK);
    EXPECT_EQ(wefe_certificate_count(image), static_cast<size_t>(1));
    ASSERT_EQ(wefe_remove_certificate(image, 0, &removed, &error), WEFE_OK);
    EXPECT_EQ(removed, 1);
    ASSERT_EQ(wefe_add_certificate(image, 2, certificate, sizeof(certificate), &error), WEFE_OK);
    ASSERT_EQ(wefe_clear_certificates(image, &error), WEFE_OK);
    EXPECT_EQ(wefe_certificate_count(image), static_cast<size_t>(0));
    wefe_image_free(image);
}

TEST(repeated_rebuild_is_deterministic) {
    PeImage image = PeImage::FromBytes(test::SampleExecutable());
    image.LoadConfig().AddGuardCfFunction(0x1000);
    image.Exceptions().AddLeafFunction(0x1000, 0x1004);

    const Bytes first = image.Serialize();
    const PeImage reparsed = PeImage::FromBytes(first);
    const Bytes second = reparsed.Serialize();
    EXPECT_TRUE(first == second);
}

TEST(guard_entries_keep_full_32_bit_rvas) {
    PeImage image = PeImage::FromBytes(test::SampleExecutable());
    LoadConfigDirectory& config = image.LoadConfig();
    config.SetGuardFlags(0x00000400u);
    config.AddGuardCfFunction(0x10000000u);

    const PeImage rebuilt = PeImage::FromBytes(image.Serialize());
    const LoadConfigDirectory& parsed = rebuilt.LoadConfig();
    ASSERT_EQ(parsed.GuardCfFunctions().size(), static_cast<std::size_t>(1));
    EXPECT_EQ(parsed.GuardCfFunctions()[0], 0x10000000u);
}

TEST(guard_flag_stride_change_rewrites_tables) {
    PeImage image = PeImage::FromBytes(test::SampleExecutable());
    image.LoadConfig().SetGuardFlags(0x00000400u);
    image.LoadConfig().AddGuardCfFunction(0x1000);
    const PeImage first = PeImage::FromBytes(image.Serialize());
    ASSERT_EQ(first.LoadConfig().GuardFunctionTableStride(), 4u);

    PeImage widened = PeImage::FromBytes(first.RawFile());
    widened.LoadConfig().SetGuardFlags(0x50000400u); // stride 9
    const PeImage reparsed = PeImage::FromBytes(widened.Serialize());
    EXPECT_EQ(reparsed.LoadConfig().GuardFunctionTableStride(), 9u);
    ASSERT_EQ(reparsed.LoadConfig().GuardCfFunctions().size(), static_cast<std::size_t>(1));
    EXPECT_EQ(reparsed.LoadConfig().GuardCfFunctions()[0], 0x1000u);
    EXPECT_TRUE(reparsed.Validate().ErrorCount() == 0);
}

TEST(unwind_two_slot_operations_advance_both_slots) {
    PeImage image = PeImage::FromBytes(test::SampleExecutable());
    // prolog 0x15, four slots: save-xmm128 with its extra word, alloc-small, push.
    const Bytes info{0x01, 0x15, 0x04, 0x00, 0x15, 0x68, 0x05, 0x00,
                     0x10, 0xC2, 0x0C, 0x30};
    image.Exceptions().AddFunction(0x1000, 0x1004, info);

    const PeImage rebuilt = PeImage::FromBytes(image.Serialize());
    const ExceptionDirectory& directory = rebuilt.Exceptions();
    ASSERT_EQ(directory.Count(), static_cast<std::size_t>(1));
    const RuntimeFunction* function = directory.FindFunction(0x1000);
    ASSERT_TRUE(function != nullptr);
    const std::optional<UnwindInfo> parsed = directory.UnwindFor(rebuilt, 0x1000);
    ASSERT_TRUE(parsed.has_value());
    ASSERT_EQ(parsed->Codes.size(), static_cast<std::size_t>(3));
    EXPECT_EQ(parsed->Codes[0].CodeOffset, 0x15);
    EXPECT_EQ(parsed->Codes[0].Opcode, UnwindOpcode::SaveXmm128);
    EXPECT_EQ(parsed->Codes[0].Extra, 5u);
    EXPECT_EQ(parsed->Codes[1].CodeOffset, 0x10);
    EXPECT_EQ(parsed->Codes[1].Opcode, UnwindOpcode::AllocateSmall);
    EXPECT_EQ(parsed->Codes[2].CodeOffset, 0x0C);
    EXPECT_EQ(parsed->Codes[2].Opcode, UnwindOpcode::PushNonVolatile);
    for (const std::string& issue :
         directory.ValidateUnwindInfo(rebuilt, function->UnwindInfoAddress)) {
        EXPECT_TRUE(issue.find("not ordered") == std::string::npos);
    }
}

TEST(exception_handler_data_follows_funcinfo_pointer) {
    ImageBuilder builder(Subsystem::WindowsCui);
    builder.SetEntryPoint(0x1000);
    builder.AddSection(".text", Bytes(0x200, 0x90),
                       SectionCharacteristics::Code | SectionCharacteristics::Execute |
                           SectionCharacteristics::Read);
    builder.AddSection(".data", Bytes(0x200, 0),
                       SectionCharacteristics::InitializedData | SectionCharacteristics::Read |
                           SectionCharacteristics::Write);
    PeImage image = PeImage::FromBytes(builder.Build());
    const Section* data = image.FindSection(".data");
    ASSERT_TRUE(data != nullptr);
    const Rva funcInfoRva = data->VirtualAddress() + 0x40;

    Bytes funcInfo(16, 0);
    test::WriteU32(funcInfo, 0, 0x19930522u);
    test::WriteU32(funcInfo, 4, 1);
    image.PatchBytes(funcInfoRva, funcInfo);

    Bytes info{0x19, 0x01, 0x00, 0x00};
    info.resize(12, 0);
    test::WriteU32(info, 4, 0x1000);        // exception handler RVA
    test::WriteU32(info, 8, funcInfoRva);   // language data: RVA to FuncInfo
    image.Exceptions().AddFunction(0x1000, 0x1004, info);

    const PeImage rebuilt = PeImage::FromBytes(image.Serialize());
    const std::optional<UnwindInfo> parsed = rebuilt.Exceptions().UnwindFor(rebuilt, 0x1000);
    ASSERT_TRUE(parsed.has_value());
    EXPECT_EQ(parsed->HandlerKind, HandlerDataKind::MsvcFuncInfo);
    EXPECT_EQ(parsed->FuncInfoRva, funcInfoRva);
    EXPECT_EQ(parsed->FuncInfoHeader[0], 0x19930522u);
}

TEST(exception_compact_handler_data_is_preserved_as_opaque) {
    PeImage image = PeImage::FromBytes(test::SampleExecutable());
    Bytes info{0x19, 0x01, 0x00, 0x00};
    info.resize(12, 0);
    test::WriteU32(info, 4, 0x1000); // exception handler RVA
    test::WriteU32(info, 8, 0x220);  // compact FuncInfo4-like data, not an RVA
    image.Exceptions().AddFunction(0x1000, 0x1004, info);

    const PeImage rebuilt = PeImage::FromBytes(image.Serialize());
    const std::optional<UnwindInfo> parsed = rebuilt.Exceptions().UnwindFor(rebuilt, 0x1000);
    ASSERT_TRUE(parsed.has_value());
    EXPECT_EQ(parsed->HandlerKind, HandlerDataKind::Opaque);
    EXPECT_TRUE(parsed->Scopes.empty());
    EXPECT_FALSE(parsed->HandlerData.empty());
}

TEST(unwind_epilog_codes_are_not_ordering_errors) {
    UnwindInfo info;
    info.Version = 2;
    info.SizeOfProlog = 0x15;
    UnwindCode epilog;
    epilog.CodeOffset = 5;
    epilog.Opcode = UnwindOpcode::Epilog;
    epilog.Extra = 1;
    UnwindCode allocate;
    allocate.CodeOffset = 0x10;
    allocate.Opcode = UnwindOpcode::AllocateSmall;
    allocate.OpInfo = 5;
    UnwindCode push;
    push.CodeOffset = 0x0C;
    push.Opcode = UnwindOpcode::PushNonVolatile;
    push.OpInfo = 3;
    info.Codes = {epilog, allocate, push};
    EXPECT_TRUE(ExceptionDirectory::ValidateUnwindCodes(info).empty());
}

TEST(funcinfo_decodes_unwind_map_try_blocks_and_handlers) {
    PeImage image = PeImage::FromBytes(test::SampleExecutable());
    Section& section = image.AcquireDataSection(".ehdata");
    const Rva base = section.AppendData(Bytes(0x100, 0), 8);

    Bytes blob(0x100, 0);
    const auto put32 = [&blob](std::size_t offset, std::uint32_t value) {
        for (int index = 0; index < 4; ++index) {
            blob[offset + static_cast<std::size_t>(index)] =
                static_cast<std::uint8_t>((value >> (index * 8)) & 0xFF);
        }
    };
    put32(0x00, 0x19930522u);   // magic with EH flags
    put32(0x04, 1);             // max state
    put32(0x08, base + 0x40);   // unwind map
    put32(0x0C, 1);             // one try block
    put32(0x10, base + 0x60);   // try block map
    put32(0x14, 2);             // ip to state entries
    put32(0x18, base + 0xC0);   // ip to state map
    put32(0x1C, 0);             // exception specification list
    put32(0x20, 0);             // eh flags
    put32(0x40, 0xFFFFFFFFu);   // unwind state -1
    put32(0x44, 0);             // no action
    put32(0x48, 0);             // state 0
    put32(0x4C, 0);
    put32(0x60, 0);             // try low
    put32(0x64, 0);             // try high
    put32(0x68, 1);             // catch high
    put32(0x6C, 2);             // two handlers
    put32(0x70, base + 0x80);   // handler array
    put32(0x80, 0x00000001u);   // const catch
    put32(0x84, 0x1000u);       // type descriptor
    put32(0x88, 0);             // catch object offset
    put32(0x8C, 0x1000u);       // handler
    put32(0x90, 0x00000008u);   // reference catch
    put32(0x94, 0);             // catch all
    put32(0x98, 0xFFFFFFF0u);   // negative catch object offset
    put32(0x9C, 0x1001u);       // handler
    put32(0xC0, 0x1000u);       // ip
    put32(0xC4, 0);             // state
    put32(0xC8, 0x1002u);
    put32(0xCC, 1);
    image.PatchBytes(base, AsBytes(blob));

    const std::optional<MsvcFuncInfo> decoded = image.Exceptions().ParseFuncInfo(image, base);
    ASSERT_TRUE(decoded.has_value());
    EXPECT_EQ(decoded->Magic, 0x19930522u);
    EXPECT_EQ(decoded->MaxState, 1);
    EXPECT_EQ(decoded->UnwindMap.size(), static_cast<std::size_t>(2));
    EXPECT_EQ(decoded->UnwindMap[0].ToState, -1);
    ASSERT_EQ(decoded->TryBlocks.size(), static_cast<std::size_t>(1));
    ASSERT_EQ(decoded->TryBlocks[0].Handlers.size(), static_cast<std::size_t>(2));
    EXPECT_EQ(decoded->TryBlocks[0].TryHigh, 0);
    EXPECT_EQ(decoded->TryBlocks[0].CatchHigh, 1);
    EXPECT_EQ(decoded->TryBlocks[0].Handlers[0].TypeRva, 0x1000u);
    EXPECT_EQ(decoded->TryBlocks[0].Handlers[1].TypeRva, 0u);
    EXPECT_EQ(decoded->TryBlocks[0].Handlers[1].CatchObjectOffset, -16);
    EXPECT_EQ(decoded->IpToStateMap.size(), static_cast<std::size_t>(2));
    EXPECT_TRUE(decoded->Issues.empty());
}

TEST(funcinfo_absent_for_builder_images) {
    const PeImage image = PeImage::FromBytes(test::SampleExecutable());
    EXPECT_FALSE(image.Exceptions().ParseFuncInfo(image, 0x1000).has_value());
}
