#include <filesystem>

#include "helpers.hpp"
#include "samples.hpp"
#include "test_framework.hpp"

#include "wefe/wefe.hpp"

using namespace wefe;

namespace {

// Builds a WIN_CERTIFICATE record: dwLength, wRevision, wCertificateType, payload, 8-byte padded.
Bytes MakeCertificate(const Bytes& payload) {
    const std::uint32_t length = static_cast<std::uint32_t>(8 + payload.size());
    Bytes record;
    for (int index = 0; index < 4; ++index) {
        record.push_back(static_cast<std::uint8_t>((length >> (index * 8)) & 0xFF));
    }
    record.push_back(0x00);
    record.push_back(0x02);
    record.push_back(0x02);
    record.push_back(0x00);
    record.insert(record.end(), payload.begin(), payload.end());
    while (record.size() % 8 != 0) {
        record.push_back(0);
    }
    return record;
}

// DER helpers: enough to assemble an Authenticode blob without a crypto dependency.
void DerAppendLength(Bytes& out, std::size_t length) {
    if (length < 0x80) {
        out.push_back(static_cast<std::uint8_t>(length));
        return;
    }
    Bytes digits;
    while (length != 0) {
        digits.insert(digits.begin(), static_cast<std::uint8_t>(length & 0xFF));
        length >>= 8;
    }
    out.push_back(static_cast<std::uint8_t>(0x80 | digits.size()));
    out.insert(out.end(), digits.begin(), digits.end());
}

Bytes DerWrap(std::uint8_t tag, const Bytes& content) {
    Bytes out;
    out.push_back(tag);
    DerAppendLength(out, content.size());
    out.insert(out.end(), content.begin(), content.end());
    return out;
}

void Append(Bytes& target, const Bytes& source) {
    target.insert(target.end(), source.begin(), source.end());
}

Bytes MakeAuthenticodeBlob(const Bytes& digest) {
    const Bytes spcOid =
        DerWrap(0x06, Bytes{0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x01, 0x04});
    const Bytes sha256Oid =
        DerWrap(0x06, Bytes{0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01});

    Bytes algorithmContent;
    Append(algorithmContent, sha256Oid);
    Append(algorithmContent, DerWrap(0x05, {}));

    Bytes digestInfoContent;
    Append(digestInfoContent, DerWrap(0x30, algorithmContent));
    Append(digestInfoContent, DerWrap(0x04, digest));

    Bytes spcContent;
    Append(spcContent, DerWrap(0x30, {}));
    Append(spcContent, DerWrap(0x30, digestInfoContent));

    Bytes blob;
    Append(blob, spcOid);
    Append(blob, DerWrap(0xA0, DerWrap(0x30, spcContent)));
    return blob;
}

// Minimal managed metadata: root header, one table (#~) with a single Module row and a #Strings
// heap holding that module name.
Bytes MakeMinimalClrMetadata() {
    const std::string version("v4.0.30319");
    Bytes tableStream(28, 0);
    tableStream[4] = 2;  // major version
    tableStream[5] = 0;  // minor version
    tableStream[6] = 0;  // heap sizes: two byte indexes
    tableStream[7] = 1;  // reserved
    tableStream[8] = 1;  // valid mask: Module only
    for (int index = 0; index < 4; ++index) {
        tableStream[24 + index] = index == 0 ? 1 : 0;  // one Module row
    }
    // Module row: generation, name index, mvid, encid, enc base id.
    const std::uint8_t moduleRow[] = {0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00};
    tableStream.insert(tableStream.end(), moduleRow, moduleRow + sizeof(moduleRow));

    const Bytes strings{0x00, 'M', 'o', 'd', 'u', 'l', 'e', 'N', 'a',
                        'm', 'e', 0x00};

    const std::size_t headersEnd = 32 + 12 + 20;
    const std::size_t tableOffset = headersEnd;
    const std::size_t stringsOffset = tableOffset + tableStream.size();

    Bytes metadata(16, 0);
    metadata[0] = 0x42;
    metadata[1] = 0x53;
    metadata[2] = 0x4A;
    metadata[3] = 0x42;
    metadata[4] = 1;
    metadata[6] = 1;
    const std::uint32_t versionLength = static_cast<std::uint32_t>(version.size() + 1);
    for (int index = 0; index < 4; ++index) {
        metadata[12 + index] = static_cast<std::uint8_t>((versionLength >> (index * 8)) & 0xFF);
    }
    Append(metadata, Bytes(version.begin(), version.end()));
    metadata.push_back(0);
    while (metadata.size() % 4 != 0) {
        metadata.push_back(0);
    }
    metadata.push_back(0);  // flags
    metadata.push_back(0);
    metadata.push_back(2);  // stream count
    metadata.push_back(0);

    const auto appendStreamHeader = [&metadata](const std::string& name, std::size_t offset,
                                                std::size_t size) {
        for (int index = 0; index < 4; ++index) {
            metadata.push_back(static_cast<std::uint8_t>((offset >> (index * 8)) & 0xFF));
        }
        for (int index = 0; index < 4; ++index) {
            metadata.push_back(static_cast<std::uint8_t>((size >> (index * 8)) & 0xFF));
        }
        metadata.insert(metadata.end(), name.begin(), name.end());
        metadata.push_back(0);
        while (metadata.size() % 4 != 0) {
            metadata.push_back(0);
        }
    };
    appendStreamHeader("#~", tableOffset, tableStream.size());
    appendStreamHeader("#Strings", stringsOffset, strings.size());

    Append(metadata, tableStream);
    Append(metadata, strings);
    return metadata;
}

} // namespace

TEST(relocations_parse_and_modify) {
    PeImage image = PeImage::FromBytes(test::SampleExecutable());
    const Relocations& relocations = image.RelocationDirectory();
    EXPECT_TRUE(relocations.Present());
    ASSERT_EQ(relocations.Count(), static_cast<std::size_t>(1));
    EXPECT_EQ(relocations.Entries()[0].Address, 0x1002u);
    EXPECT_EQ(relocations.Entries()[0].Type, RelocationType::Dir64);

    const Rva newRelocation = image.FindSection(".rdata")->VirtualAddress();
    image.AddRelocation(newRelocation, RelocationType::Dir64);
    EXPECT_EQ(image.RelocationDirectory().Count(), static_cast<std::size_t>(2));

    const PeImage reparsed = PeImage::FromBytes(image.Serialize());
    ASSERT_TRUE(reparsed.RelocationDirectory().Present());
    EXPECT_EQ(reparsed.RelocationDirectory().Count(), static_cast<std::size_t>(2));
    EXPECT_TRUE(reparsed.RelocationDirectory().Find(newRelocation) != nullptr);
}

TEST(tls_parse_and_extend) {
    PeImage image = PeImage::FromBytes(test::SampleExecutable());
    const TlsDirectory& tls = image.Tls();
    EXPECT_TRUE(tls.Present());
    EXPECT_TRUE(tls.Parsed());
    ASSERT_EQ(tls.Callbacks().size(), static_cast<std::size_t>(1));
    EXPECT_EQ(tls.Callbacks()[0], 0x1000u);
    EXPECT_TRUE(tls.AddressOfIndex() != 0);

    image.AddTlsCallback(0x1000);
    EXPECT_EQ(image.Tls().Callbacks().size(), static_cast<std::size_t>(1));
    image.AddTlsCallback(0x1001);
    EXPECT_EQ(image.Tls().Callbacks().size(), static_cast<std::size_t>(2));

    const PeImage reparsed = PeImage::FromBytes(image.Serialize());
    ASSERT_TRUE(reparsed.Tls().Parsed());
    EXPECT_EQ(reparsed.Tls().Callbacks().size(), static_cast<std::size_t>(2));
    EXPECT_EQ(reparsed.Tls().Callbacks()[1], 0x1001u);
}

TEST(tls_created_when_absent) {
    const PeImage plain = PeImage::FromBytes(test::SampleDll());
    EXPECT_FALSE(plain.Tls().Present());

    PeImage image = PeImage::FromBytes(test::SampleDll());
    image.AddTlsCallback(0x1000);
    const PeImage reparsed = PeImage::FromBytes(image.Serialize());
    ASSERT_TRUE(reparsed.Tls().Present());
    ASSERT_TRUE(reparsed.Tls().Parsed());
    EXPECT_EQ(reparsed.Tls().Callbacks().size(), static_cast<std::size_t>(1));
    EXPECT_TRUE(reparsed.Tls().AddressOfIndex() >= reparsed.ImageBase());
    EXPECT_TRUE(reparsed.Tls().IndexRva(reparsed) != 0);
}

TEST(unwind_parse_builder_function) {
    PeImage image = PeImage::FromBytes(test::SampleExecutable());
    ExceptionDirectory& exceptions = image.Exceptions();
    EXPECT_FALSE(exceptions.Present());

    exceptions.AddLeafFunction(0x1000, 0x1004);
    const PeImage reparsed = PeImage::FromBytes(image.Serialize());
    ASSERT_TRUE(reparsed.Exceptions().Present());
    EXPECT_EQ(reparsed.Exceptions().Count(), static_cast<std::size_t>(1));

    const RuntimeFunction* function = reparsed.Exceptions().FindFunction(0x1001);
    ASSERT_TRUE(function != nullptr);
    EXPECT_EQ(function->BeginAddress, 0x1000u);
    EXPECT_EQ(function->EndAddress, 0x1004u);

    const std::optional<UnwindInfo> info =
        reparsed.Exceptions().ParseUnwindInfo(reparsed, function->UnwindInfoAddress);
    ASSERT_TRUE(info.has_value());
    EXPECT_EQ(info->Version, static_cast<std::uint8_t>(1));
    EXPECT_TRUE(info->Codes.empty());
    EXPECT_FALSE(info->HasExceptionHandler());
}

TEST(unwind_push_info_roundtrip) {
    const Bytes info = ExceptionDirectory::PushUnwindInfo({{4, 5}, {1, 3}}, 5, 0, 0);
    ASSERT_TRUE(info.size() >= 8);
    EXPECT_EQ(info[0], static_cast<std::uint8_t>(1));
    EXPECT_EQ(info[1], static_cast<std::uint8_t>(5));
    EXPECT_EQ(info[2], static_cast<std::uint8_t>(2));
    EXPECT_EQ(info[4], static_cast<std::uint8_t>(4));
    EXPECT_EQ(info[5], static_cast<std::uint8_t>(0x50));
}

TEST(loadconfig_guard_tables) {
    PeImage image = PeImage::FromBytes(test::SampleExecutable());
    LoadConfigDirectory& loadConfig = image.LoadConfig();
    EXPECT_FALSE(loadConfig.Present());

    loadConfig.AddGuardCfFunction(0x1000);
    loadConfig.AddGuardCfFunction(0x1001);
    loadConfig.SetGuardFlags(0x00041400u);
    EXPECT_TRUE(loadConfig.GuardCfEnabled());
    EXPECT_EQ(loadConfig.GuardCfFunctions().size(), static_cast<std::size_t>(2));

    const PeImage reparsed = PeImage::FromBytes(image.Serialize());
    const LoadConfigDirectory& parsed = reparsed.LoadConfig();
    ASSERT_TRUE(parsed.Present());
    ASSERT_TRUE(parsed.Parsed());
    EXPECT_EQ(parsed.StructureSize(), LoadConfigDirectory::KnownStructureSize());
    EXPECT_EQ(parsed.GuardCfFunctions().size(), static_cast<std::size_t>(2));
    EXPECT_EQ(parsed.GuardCfFunctions()[0], 0x1000u);
    EXPECT_TRUE(parsed.GuardCfEnabled());
    EXPECT_EQ(parsed.GuardFunctionTableStride(), 4u);
}

TEST(debug_codeview_and_pdb_path) {
    PeImage image = PeImage::FromBytes(test::SampleExecutable());
    const DebugDirectory& debug = image.Debug();
    EXPECT_TRUE(debug.Present());
    ASSERT_TRUE(debug.Parsed());
    const DebugEntry* codeView = debug.FindCodeView();
    ASSERT_TRUE(codeView != nullptr);
    EXPECT_EQ(codeView->CodeViewSignature, std::string("RSDS"));
    EXPECT_EQ(codeView->PdbPath, std::string("D:\\build\\wefe-sample.pdb"));
    EXPECT_EQ(codeView->Age, 1u);
    EXPECT_EQ(codeView->Guid.size(), static_cast<std::size_t>(16));
    EXPECT_TRUE(codeView->PointerToRawData != 0);
    EXPECT_TRUE(codeView->GuidString().size() > 30);

    image.Debug().SetPdbPath(std::string("C:\\symbols\\renamed.pdb"));
    const PeImage reparsed = PeImage::FromBytes(image.Serialize());
    const DebugEntry* updated = reparsed.Debug().FindCodeView();
    ASSERT_TRUE(updated != nullptr);
    EXPECT_EQ(updated->PdbPath, std::string("C:\\symbols\\renamed.pdb"));
    EXPECT_TRUE(updated->PointerToRawData != 0);
    EXPECT_TRUE(reparsed.RvaFromOffset(updated->PointerToRawData) == updated->AddressOfRawData);
}

TEST(resources_add_find_remove) {
    PeImage image = PeImage::FromBytes(test::SampleExecutable());
    EXPECT_FALSE(image.ResourceDirectory().Present());

    const Bytes manifest = {'<', 'x', 'm', 'l', '/', '>'};
    image.AddResource(ResourceType::Manifest, 1, 0x0409, manifest);
    EXPECT_TRUE(image.ResourceDirectory().Present());

    const PeImage reparsed = PeImage::FromBytes(image.Serialize());
    const Resources& resources = reparsed.ResourceDirectory();
    ASSERT_TRUE(resources.Parsed());
    const ResourceEntry* entry =
        resources.Find(ResourceIdentifier::FromId(24), ResourceIdentifier::FromId(1), 0x0409);
    ASSERT_TRUE(entry != nullptr);
    EXPECT_EQ(entry->Data.Data.size(), manifest.size());
    EXPECT_TRUE(entry->Data.Data == manifest);

    std::size_t count = 0;
    resources.Enumerate([&count](const auto& path, const ResourceDataEntry& data) {
        ++count;
        EXPECT_EQ(path.size(), static_cast<std::size_t>(3));
        EXPECT_EQ(data.Size, 6u);
    });
    EXPECT_EQ(count, static_cast<std::size_t>(1));

    PeImage mutableImage = PeImage::FromBytes(image.Serialize());
    EXPECT_TRUE(mutableImage.ResourceDirectory().Remove(ResourceIdentifier::FromId(24),
                                                        ResourceIdentifier::FromId(1)));
    const PeImage cleared = PeImage::FromBytes(mutableImage.Serialize());
    EXPECT_TRUE(cleared.ResourceDirectory().Find(ResourceIdentifier::FromId(24),
                                                 ResourceIdentifier::FromId(1)) == nullptr);
}

TEST(resources_replace_existing) {
    PeImage image = PeImage::FromBytes(test::SampleExecutable());
    image.AddResource(ResourceType::Manifest, 1, 0x0409, Bytes{'a'});
    image.AddResource(ResourceType::Manifest, 1, 0x0409, Bytes{'b', 'b'});
    const PeImage reparsed = PeImage::FromBytes(image.Serialize());
    const ResourceEntry* entry = reparsed.ResourceDirectory().Find(
        ResourceIdentifier::FromId(24), ResourceIdentifier::FromId(1), 0x0409);
    ASSERT_TRUE(entry != nullptr);
    EXPECT_EQ(entry->Data.Data.size(), static_cast<std::size_t>(2));
}

TEST(certificates_parse_and_rebuild) {
    Bytes sample = test::SampleExecutable();
    const test::ImageOffsets offsets = test::Locate(sample);
    const std::uint64_t certificateOffset = (sample.size() + 7u) & ~7ull;
    sample.resize(static_cast<std::size_t>(certificateOffset), 0);

    const Bytes certificate = MakeCertificate(Bytes{0x30, 0x82, 0x00, 0x01, 0xAA, 0xBB});
    sample.insert(sample.end(), certificate.begin(), certificate.end());
    test::WriteU32(sample, offsets.Directories + 4 * 8, static_cast<std::uint32_t>(certificateOffset));
    test::WriteU32(sample, offsets.Directories + 4 * 8 + 4,
                   static_cast<std::uint32_t>(certificate.size()));

    PeImage image = PeImage::FromBytes(sample);
    const Certificates& certificates = image.CertificatesTable();
    ASSERT_TRUE(certificates.Present());
    ASSERT_TRUE(certificates.Parsed());
    EXPECT_EQ(certificates.Count(), static_cast<std::size_t>(1));
    EXPECT_TRUE(certificates.Signed());
    EXPECT_EQ(certificates.Entries()[0].Type, static_cast<std::uint16_t>(0x0002));
    EXPECT_EQ(certificates.Entries()[0].Data.size(), static_cast<std::size_t>(6));

    const Bytes digest = ComputeAuthenticodeDigest(image);
    EXPECT_EQ(digest.size(), static_cast<std::size_t>(32));

    image.CertificatesTable().Clear();
    const PeImage cleared = PeImage::FromBytes(image.Serialize());
    EXPECT_EQ(cleared.CertificatesTable().Count(), static_cast<std::size_t>(0));
    EXPECT_FALSE(cleared.Directory(DirectoryIndex::Security).Present());
}

TEST(clr_absent) {
    const PeImage image = PeImage::FromBytes(test::SampleExecutable());
    EXPECT_FALSE(image.Clr().Present());
    EXPECT_FALSE(image.IsManaged());
}

TEST(directory_status_keeps_parse_warning) {
    DirectoryStatus status;
    status.Present = true;
    status.Warning = "structure is only partially understood";
    status.MarkParsed();
    EXPECT_TRUE(status.Parsed);
    EXPECT_EQ(std::string(status.Warning), std::string("structure is only partially understood"));
    EXPECT_EQ(status.State(), DirectoryState::PartiallyParsed);
}

TEST(clr_metadata_tables_and_heaps) {
    PeImage image = PeImage::FromBytes(test::SampleExecutable());
    Section& section = image.AcquireDataSection(".wefeclr");
    const Rva headerRva = section.AppendData(Bytes(72, 0), 8);
    const Bytes metadata = MakeMinimalClrMetadata();
    const Rva metadataRva = section.AppendData(AsBytes(metadata), 4);

    Bytes header(72, 0);
    Writer writer(header);
    writer.PutU32(0, 72);
    writer.PutU16(4, 2);
    writer.PutU16(6, 5);
    writer.PutU32(8, metadataRva);
    writer.PutU32(12, static_cast<std::uint32_t>(metadata.size()));
    writer.PutU32(16, 1);  // il only
    image.PatchBytes(headerRva, AsBytes(header));

    DataDirectory directory;
    directory.Address = headerRva;
    directory.Size = 72;
    image.SetDirectory(DirectoryIndex::ClrRuntime, directory);

    const ClrRuntime& clr = image.Clr();
    ASSERT_TRUE(clr.Present());
    ASSERT_TRUE(clr.Parsed());
    EXPECT_TRUE(clr.IsIlOnly());
    EXPECT_EQ(clr.MetadataVersion(), std::string("v4.0.30319"));
    EXPECT_TRUE(clr.HasTableStream());
    EXPECT_EQ(clr.RowCount(0), 1u);
    EXPECT_EQ(clr.RowCount(1), 0u);
    EXPECT_EQ(clr.Heaps().String, static_cast<std::uint8_t>(2));
    EXPECT_EQ(clr.ModuleName(), std::string("ModuleName"));
    EXPECT_EQ(clr.String(1), std::string("ModuleName"));
    EXPECT_TRUE(clr.Guid(1).empty());
    EXPECT_TRUE(clr.ConsistencyIssues().empty());
}

TEST(clr_metadata_rewrite_roundtrip) {
    PeImage image = PeImage::FromBytes(test::SampleExecutable());
    Section& section = image.AcquireDataSection(".wefeclr");
    const Rva headerRva = section.AppendData(Bytes(72, 0), 8);
    const Bytes metadata = MakeMinimalClrMetadata();
    const Rva metadataRva = section.AppendData(AsBytes(metadata), 4);

    Bytes header(72, 0);
    Writer writer(header);
    writer.PutU32(0, 72);
    writer.PutU16(4, 2);
    writer.PutU16(6, 5);
    writer.PutU32(8, metadataRva);
    writer.PutU32(12, static_cast<std::uint32_t>(metadata.size()));
    writer.PutU32(16, 1);
    image.PatchBytes(headerRva, AsBytes(header));
    DataDirectory directory;
    directory.Address = headerRva;
    directory.Size = 72;
    image.SetDirectory(DirectoryIndex::ClrRuntime, directory);

    ClrRuntime& clr = image.Clr();
    ASSERT_TRUE(clr.Parsed());
    ASSERT_EQ(clr.Tables().size(), static_cast<std::size_t>(1));
    const std::uint32_t index = clr.AddString("Renamed.Module");
    EXPECT_EQ(clr.AddString("Renamed.Module"), index);
    ASSERT_TRUE(clr.SetModuleName("Renamed.Module"));
    EXPECT_TRUE(clr.Modified());
    EXPECT_EQ(clr.ModuleName(), std::string("Renamed.Module"));

    // A new ModuleRef row proves the row decoder and serializer agree on column widths.
    const std::uint32_t row = clr.AddRow(0x1A);
    EXPECT_EQ(row, 0u);
    EXPECT_TRUE(clr.SetCell(0x1A, 0, 0, clr.AddString("Imported.dll")));
    const Bytes rebuilt = clr.SerializeMetadata();
    EXPECT_FALSE(rebuilt.empty());

    const Bytes serialized = image.Serialize();
    PeImage reparsed = PeImage::FromBytes(serialized);
    const ClrRuntime& after = reparsed.Clr();
    ASSERT_TRUE(after.Present());
    ASSERT_TRUE(after.Parsed());
    EXPECT_EQ(after.ModuleName(), std::string("Renamed.Module"));
    EXPECT_EQ(after.RowCount(0), 1u);
    EXPECT_EQ(after.RowCount(0x1A), 1u);
    ASSERT_TRUE(after.FindTable(0x1A) != nullptr);
    EXPECT_EQ(after.String(after.FindTable(0x1A)->Rows[0][0]), std::string("Imported.dll"));
    EXPECT_TRUE(after.ConsistencyIssues().empty());
    EXPECT_EQ(reparsed.Directory(DirectoryIndex::ClrRuntime).Size, 72u);
}

TEST(bound_imports_roundtrip) {
    PeImage image = PeImage::FromBytes(test::SampleExecutable());
    BoundImports& bound = image.BoundImportDirectory();
    EXPECT_FALSE(bound.Present());

    bound.Add("KERNEL32.dll", 0x65432100, {0x11111111, 0x22222222});
    bound.Add("USER32.dll", 0x65000000);
    EXPECT_TRUE(bound.Modified());
    EXPECT_TRUE(bound.Find("kernel32.DLL") != nullptr);

    const PeImage reparsed = PeImage::FromBytes(image.Serialize());
    const BoundImports& parsed = reparsed.BoundImportDirectory();
    ASSERT_TRUE(parsed.Present());
    ASSERT_TRUE(parsed.Parsed());
    ASSERT_EQ(parsed.Descriptors().size(), static_cast<std::size_t>(2));

    const BoundImportDescriptor* kernel = parsed.Find("KERNEL32.dll");
    ASSERT_TRUE(kernel != nullptr);
    EXPECT_EQ(kernel->TimeDateStamp, 0x65432100u);
    EXPECT_EQ(kernel->ForwarderRefs, static_cast<std::uint16_t>(2));
    ASSERT_EQ(kernel->ForwarderTimestamps.size(), static_cast<std::size_t>(2));
    EXPECT_EQ(kernel->ForwarderTimestamps[0], 0x11111111u);
    EXPECT_EQ(kernel->ForwarderTimestamps[1], 0x22222222u);
    EXPECT_TRUE(parsed.ConsistencyIssues().empty());

    PeImage mutableImage = PeImage::FromBytes(reparsed.RawFile());
    EXPECT_TRUE(mutableImage.BoundImportDirectory().Remove("USER32.dll"));
    const PeImage removed = PeImage::FromBytes(mutableImage.Serialize());
    EXPECT_EQ(removed.BoundImportDirectory().Descriptors().size(), static_cast<std::size_t>(1));
}

TEST(loadconfig_trailing_bytes_preserved) {
    PeImage image = PeImage::FromBytes(test::SampleExecutable());
    Bytes data(0x150, 0x5A);
    data[0] = 0x50;
    data[1] = 0x01;  // declared structure size 0x150
    data[2] = 0x00;
    data[3] = 0x00;
    const Rva rva = image.AcquireDataSection(".wefelc").AppendData(AsBytes(data), 8);

    DataDirectory directory;
    directory.Address = rva;
    directory.Size = static_cast<std::uint32_t>(data.size());
    image.SetDirectory(DirectoryIndex::LoadConfig, directory);

    const LoadConfigDirectory& config = image.LoadConfig();
    ASSERT_TRUE(config.Parsed());
    EXPECT_EQ(config.StructureSize(), 0x150u);
    EXPECT_EQ(config.UmaFunctionPointers(), 0x5A5A5A5A5A5A5A5Aull);
    EXPECT_EQ(config.TrailingBytes().size(), static_cast<std::size_t>(8));

    const PeImage reparsed = PeImage::FromBytes(image.Serialize());
    const LoadConfigDirectory& parsed = reparsed.LoadConfig();
    ASSERT_TRUE(parsed.Parsed());
    EXPECT_EQ(parsed.StructureSize(), 0x150u);
    EXPECT_EQ(parsed.UmaFunctionPointers(), 0x5A5A5A5A5A5A5A5Aull);
    ASSERT_EQ(parsed.TrailingBytes().size(), static_cast<std::size_t>(8));
    EXPECT_EQ(parsed.TrailingBytes()[0], static_cast<std::uint8_t>(0x5A));
}

TEST(authenticode_digest_binds_image_contents) {
    PeImage image = PeImage::FromBytes(test::SampleExecutable());
    const Bytes digest = ComputeAuthenticodeDigest(image, DigestAlgorithm::Sha256);
    image.CertificatesTable().Add(MakeAuthenticodeBlob(digest), CertificateType::PkcsSignedData);
    const Bytes serialized = image.Serialize();

    PeImage signedImage = PeImage::FromBytes(serialized);
    std::string reason;
    EXPECT_TRUE(VerifyAuthenticodeDigest(signedImage, &reason));

    const std::optional<AuthenticodeSignature> extracted =
        ExtractAuthenticodeDigest(signedImage.CertificatesTable().Entries()[0]);
    ASSERT_TRUE(extracted.has_value());
    EXPECT_EQ(extracted->Algorithm, DigestAlgorithm::Sha256);
    EXPECT_TRUE(extracted->Digest == digest);

    const Section* code = signedImage.FindSection(".text");
    ASSERT_TRUE(code != nullptr);
    Bytes tampered = serialized;
    tampered[code->PointerToRawData()] ^= 0xFF;
    PeImage broken = PeImage::FromBytes(std::move(tampered));
    EXPECT_FALSE(VerifyAuthenticodeDigest(broken, &reason));
    EXPECT_FALSE(reason.empty());
}

TEST(authenticode_digest_omits_instead_of_zeroing_fields) {
    const PeImage image = PeImage::FromBytes(test::SampleExecutable());
    // The checksum and certificate directory entry are omitted from the hashed stream, not
    // replaced with zeroes. This vector catches a zero-fill regression.
    EXPECT_EQ(ToHexString(AsBytes(ComputeAuthenticodeDigest(image, DigestAlgorithm::Sha256))),
              "ff6cf3b307bb9c9727b6675252f5199aa1c1e9ddad260358347eb6cb288a7773");
}

TEST(authenticode_verify_real_signed_image) {
    const std::filesystem::path path = "C:/Windows/System32/kernel32.dll";
    if (!std::filesystem::exists(path)) {
        return;
    }
    PeImage image = PeImage::FromFile(path);
    const AuthenticodeVerification verification = VerifyAuthenticode(image);
    EXPECT_TRUE(verification.Signed);
    EXPECT_TRUE(verification.DigestMatches);
    EXPECT_TRUE(verification.SignatureVerified);
    EXPECT_FALSE(verification.SignerSubject.empty());
    EXPECT_FALSE(verification.RootTrusted);
    EXPECT_FALSE(verification.Chain.empty());

    // Changing one byte of code must break the digest binding but leave the RSA signature valid.
    const Section* code = image.FindSection(".text");
    ASSERT_TRUE(code != nullptr);
    Bytes tampered = image.RawFile();
    tampered[code->PointerToRawData()] ^= 0xFF;
    const PeImage broken = PeImage::FromBytes(std::move(tampered));
    const AuthenticodeVerification brokenResult = VerifyAuthenticode(broken);
    EXPECT_TRUE(brokenResult.Signed);
    EXPECT_FALSE(brokenResult.DigestMatches);
}

TEST(rich_header_absent_on_builder_images) {
    const PeImage image = PeImage::FromBytes(test::SampleExecutable());
    EXPECT_FALSE(image.Rich().Present());
    EXPECT_EQ(image.Rich().Describe(), std::string("no rich header"));
}
