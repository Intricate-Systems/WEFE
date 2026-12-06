// wefe - command line front end for the WEFE library.

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "wefe/wefe.hpp"

namespace {

using namespace wefe;

void PrintUsage() {
    std::printf(
        "wefe %s - Windows Executable Format Explorer\n"
        "\n"
        "usage: wefe <command> <image> [options]\n"
        "\n"
        "commands:\n"
        "  info        headers, layout and directory summary\n"
        "  sections    section table with characteristics\n"
        "  imports     import descriptors, thunks and iat slots\n"
        "  exports     export table, ordinals and forwarders\n"
        "  relocs      base relocations\n"
        "  resources   resource tree\n"
        "  tls         tls directory and callbacks\n"
        "  unwind      runtime functions and unwind records\n"
        "  loadconfig  load configuration, security cookie and guard tables\n"
        "  debug       debug directory entries and codeview records\n"
        "  certs       certificate table and authenticode digest\n"
        "  verify      authenticode digest, rsa signature and certificate chain\n"
        "  clr         clr runtime header, metadata streams and module\n"
        "  pinvoke     audit P/Invoke declarations against native DLL exports\n"
        "  delay       delay load import descriptors\n"
        "  bound       bound import descriptors\n"
        "  coff        coff symbol and string tables\n"
        "  validate    run the validation suite\n"
        "\n"
        "options:\n"
        "  --json              machine readable output where supported\n"
        "  --native-dir <dir>  native module directory, searched first (pinvoke, repeatable)\n"
        "  --arch <arch>       audit for anycpu, x86, x64 or arm64 instead of the assembly\n"
        "  --no-system         do not add System32/SysWOW64 or PATH (pinvoke)\n"
        "  --no-forwarders     do not follow export forwarder chains (pinvoke)\n",
        std::string(LibraryVersion).c_str());
}

void PrintInfo(const PeImage& image) {
    std::printf("summary          %s\n", image.Summary().c_str());
    std::printf("file size        %zu bytes\n", image.RawFile().size());
    std::printf("image base       0x%s\n", Hex(image.ImageBase()).c_str());
    std::printf("entry point      0x%s (va 0x%s)\n", Hex(image.EntryPoint()).c_str(),
                Hex(image.EntryPointVa()).c_str());
    std::printf("section align    0x%s\n", Hex(image.SectionAlignment()).c_str());
    std::printf("file align       0x%s\n", Hex(image.FileAlignment()).c_str());
    std::printf("size of image    0x%s\n", Hex(image.SizeOfImage()).c_str());
    std::printf("size of headers  0x%s\n", Hex(image.SizeOfHeaders()).c_str());
    std::printf("checksum         0x%s (computed 0x%s)\n", Hex(image.Optional().CheckSum).c_str(),
                Hex(image.ComputeChecksum()).c_str());
    std::printf("characteristics  %s\n", wefe::ToString(image.Coff().Characteristics).c_str());
    std::printf("dll characteristics  %s\n", wefe::ToString(image.Optional().DllCharacteristicsValue).c_str());
    std::printf("image kind       %s\n", std::string(wefe::ToString(image.Kind())).c_str());
    std::printf("rich header      %s\n", image.Rich().Describe().c_str());
    if (!image.DosStub().empty()) {
        std::printf("dos stub         %zu bytes\n", image.DosStub().size());
    }

    std::printf("\ndata directories:\n");
    for (std::uint32_t raw = 0; raw < DirectoryCount; ++raw) {
        const auto index = static_cast<DirectoryIndex>(raw);
        const DataDirectory& directory = image.Directory(index);
        if (directory.Empty()) {
            continue;
        }
        std::printf("  %-22s rva 0x%-8s size 0x%-8s %s\n",
                    std::string(wefe::ToString(index)).c_str(), Hex(directory.Address).c_str(),
                    Hex(directory.Size).c_str(),
                    std::string(wefe::ToString(image.DirectoryStateOf(index))).c_str());
    }

    if (!image.Warnings().empty()) {
        std::printf("\nparser warnings:\n");
        for (const std::string& warning : image.Warnings()) {
            std::printf("  %s\n", warning.c_str());
        }
    }
}

void PrintSections(const PeImage& image) {
    std::printf("%-10s %10s %10s %10s %10s  %s\n", "name", "rva", "vsize", "raw", "rawsize",
                "characteristics");
    for (const Section& section : image.Sections()) {
        std::printf("%-10s 0x%s 0x%s 0x%s 0x%s  %s\n", section.Name().c_str(),
                    Hex(section.VirtualAddress()).c_str(), Hex(section.VirtualSize()).c_str(),
                    Hex(section.PointerToRawData()).c_str(), Hex(section.SizeOfRawData()).c_str(),
                    wefe::ToString(section.Characteristics()).c_str());
    }
}

void PrintImports(const PeImage& image) {
    const Imports& imports = image.ImportDirectory();
    if (!imports.Present()) {
        std::printf("no import directory\n");
        return;
    }
    if (!imports.Parsed()) {
        std::printf("import directory could not be parsed: %s\n", imports.Warning().c_str());
        return;
    }
    std::printf("%zu libraries, %zu symbols\n\n", imports.LibraryCount(), imports.SymbolCount());
    for (const ImportLibrary& library : imports.Libraries()) {
        std::printf("%s (iat 0x%s, ilt 0x%s)\n", library.Name.c_str(),
                    Hex(library.AddressTableRva).c_str(), Hex(library.LookupTableRva).c_str());
        for (const ImportSymbol& symbol : library.Symbols) {
            if (symbol.ByOrdinal) {
                std::printf("  #%u (iat 0x%s)\n", symbol.Ordinal, Hex(symbol.IatRva).c_str());
            } else {
                std::printf("  %-40s hint %-5u iat 0x%s\n", symbol.Name.c_str(), symbol.Hint,
                            Hex(symbol.IatRva).c_str());
            }
        }
        std::printf("\n");
    }
    for (const std::string& issue : imports.ConsistencyIssues()) {
        std::printf("issue: %s\n", issue.c_str());
    }
}

void PrintExports(const PeImage& image) {
    const Exports& exports = image.ExportDirectory();
    if (!exports.Present()) {
        std::printf("no export directory\n");
        return;
    }
    if (!exports.Parsed()) {
        std::printf("export directory could not be parsed: %s\n", exports.Warning().c_str());
        return;
    }
    std::printf("module %s, %zu symbols, ordinal base %u\n\n",
                exports.ModuleName().empty() ? "<unnamed>" : exports.ModuleName().c_str(),
                exports.Count(), exports.OrdinalBase());
    for (const ExportSymbol& symbol : exports.Symbols()) {
        if (symbol.Forwarder) {
            std::printf("  [%4u] %-40s -> %s\n", symbol.Ordinal, symbol.Name.c_str(),
                        symbol.ForwarderName.c_str());
        } else {
            std::printf("  [%4u] %-40s rva 0x%s\n", symbol.Ordinal,
                        symbol.Name.empty() ? "<ordinal only>" : symbol.Name.c_str(),
                        Hex(symbol.Address).c_str());
        }
    }
}

void PrintRelocations(const PeImage& image) {
    const Relocations& relocations = image.RelocationDirectory();
    if (!relocations.Present()) {
        std::printf("no base relocations (image may be fixed-base)\n");
        return;
    }
    std::printf("%zu entries in %zu block(s)\n\n", relocations.Count(), relocations.BlockCount());
    for (const RelocationEntry& entry : relocations.Entries()) {
        std::printf("  0x%s %s\n", Hex(entry.Address).c_str(),
                    std::string(wefe::ToString(entry.Type)).c_str());
    }
}

void PrintResourceNode(const ResourceEntry& node, int depth) {
    for (const ResourceEntry& child : node.Children) {
        std::printf("%*s%s%s\n", depth * 2, "", child.Id.ToString().c_str(),
                    child.IsDirectory ? "/" : "");
        if (child.IsDirectory) {
            PrintResourceNode(child, depth + 1);
        } else {
            std::printf("%*s  %u bytes, codepage %u, rva 0x%s\n", depth * 2, "", child.Data.Size,
                        child.Data.CodePage, Hex(child.Data.DataRva).c_str());
        }
    }
}

void PrintResources(const PeImage& image) {
    const Resources& resources = image.ResourceDirectory();
    if (!resources.Present()) {
        std::printf("no resource directory\n");
        return;
    }
    if (!resources.Parsed()) {
        std::printf("resource directory could not be parsed: %s\n", resources.Warning().c_str());
        return;
    }
    PrintResourceNode(resources.Root(), 0);
}

void PrintTls(const PeImage& image) {
    const TlsDirectory& tls = image.Tls();
    if (!tls.Present()) {
        std::printf("no tls directory\n");
        return;
    }
    std::printf("tls template   0x%s - 0x%s\n", Hex(tls.StartAddressOfRawData()).c_str(),
                Hex(tls.EndAddressOfRawData()).c_str());
    std::printf("tls index      va 0x%s (rva 0x%s)\n", Hex(tls.AddressOfIndex()).c_str(),
                Hex(tls.IndexRva(image)).c_str());
    std::printf("zero fill      %u bytes\n", tls.SizeOfZeroFill());
    std::printf("characteristics 0x%s\n", Hex(tls.Characteristics()).c_str());
    std::printf("callbacks      %zu\n", tls.Callbacks().size());
    for (const Rva callback : tls.Callbacks()) {
        std::printf("  0x%s\n", Hex(callback).c_str());
    }
}

void PrintUnwind(const PeImage& image, std::optional<Rva> filter) {
    const ExceptionDirectory& exceptions = image.Exceptions();
    if (!exceptions.Present()) {
        std::printf("no exception directory\n");
        return;
    }
    std::printf("%zu runtime function(s)\n\n", exceptions.Count());
    std::size_t printed = 0;
    for (const RuntimeFunction& function : exceptions.Functions()) {
        if (filter.has_value() && function.BeginAddress != *filter &&
            function.UnwindInfoAddress != *filter) {
            continue;
        }
        if (++printed > 64) {
            std::printf("... (%zu more)\n", exceptions.Count() - 64);
            break;
        }
        std::printf("0x%s - 0x%s  unwind 0x%s\n", Hex(function.BeginAddress).c_str(),
                    Hex(function.EndAddress).c_str(), Hex(function.UnwindInfoAddress).c_str());
        const std::optional<UnwindInfo> info =
            exceptions.ParseUnwindInfo(image, function.UnwindInfoAddress);
        if (!info.has_value()) {
            std::printf("    <unreadable>\n");
            continue;
        }
        std::printf("    prolog %u bytes, %zu codes, flags 0x%02x\n", info->SizeOfProlog,
                    info->Codes.size(), static_cast<unsigned>(info->Flags));
        for (const UnwindCode& code : info->Codes) {
            std::printf("      +%-4u %-20s info %u\n", code.CodeOffset,
                        std::string(wefe::ToString(code.Opcode)).c_str(), code.OpInfo);
        }
        if (info->Chained()) {
            if (info->ChainedFunction.has_value()) {
                std::printf("    chained to 0x%s (unwind 0x%s)\n",
                            Hex(info->ChainedFunction->BeginAddress).c_str(),
                            Hex(info->ChainedFunction->UnwindInfoAddress).c_str());
            }
        }
        if (info->HasExceptionHandler()) {
            std::printf("    handler rva 0x%s (%s)", Hex(info->HandlerRva).c_str(),
                        std::string(wefe::ToString(info->HandlerKind)).c_str());
            if (!info->Scopes.empty()) {
                std::printf(", %zu scope records", info->Scopes.size());
            }
            if (info->FuncInfoRecord.has_value()) {
                std::printf(", %zu try blocks", info->FuncInfoRecord->TryBlocks.size());
            }
            std::printf("\n");
            for (const ScopeTableEntry& scope : info->Scopes) {
                std::printf("      scope 0x%s - 0x%s handler 0x%s jump 0x%s\n",
                            Hex(scope.BeginAddress).c_str(), Hex(scope.EndAddress).c_str(),
                            Hex(scope.HandlerAddress).c_str(), Hex(scope.JumpTarget).c_str());
            }
            if (info->FuncInfoRecord.has_value()) {
                const MsvcFuncInfo& funcInfo = *info->FuncInfoRecord;
                std::printf("      funcinfo 0x%s magic 0x%s max state %d",
                            Hex(funcInfo.FunctionRva).c_str(), Hex(funcInfo.Magic).c_str(),
                            static_cast<int>(funcInfo.MaxState));
                if (funcInfo.ESTypeList != 0) {
                    std::printf(", type list 0x%s", Hex(funcInfo.ESTypeList).c_str());
                }
                if (funcInfo.EHFlags != 0) {
                    std::printf(", eh flags 0x%s", Hex(funcInfo.EHFlags, 2).c_str());
                }
                std::printf("\n");
                std::printf("      %zu unwind map entries, %zu ip to state entries\n",
                            funcInfo.UnwindMap.size(), funcInfo.IpToStateMap.size());
                for (const MsvcTryBlock& block : funcInfo.TryBlocks) {
                    std::printf("      try states %d-%d, catches up to %d\n",
                                static_cast<int>(block.TryLow), static_cast<int>(block.TryHigh),
                                static_cast<int>(block.CatchHigh));
                    for (const MsvcHandler& handler : block.Handlers) {
                        std::printf("        catch handler 0x%s type 0x%s adjectives 0x%s object 0x%s\n",
                                    Hex(handler.HandlerRva).c_str(), Hex(handler.TypeRva).c_str(),
                                    Hex(handler.Adjectives, 2).c_str(),
                                    Hex(static_cast<std::uint32_t>(handler.CatchObjectOffset)).c_str());
                    }
                }
                for (const std::string& issue : funcInfo.Issues) {
                    std::printf("      funcinfo issue: %s\n", issue.c_str());
                }
            }
        }
        for (const std::string& issue :
             exceptions.ValidateUnwindInfo(image, function.UnwindInfoAddress)) {
            std::printf("    issue: %s\n", issue.c_str());
        }
    }
}

void PrintLoadConfig(const PeImage& image) {
    const LoadConfigDirectory& config = image.LoadConfig();
    if (!config.Present()) {
        std::printf("no load config directory\n");
        return;
    }
    std::printf("structure size  0x%s\n", Hex(config.StructureSize()).c_str());
    std::printf("security cookie 0x%s\n", Hex(config.SecurityCookie()).c_str());
    std::printf("guard flags     0x%s\n", Hex(config.GuardFlags()).c_str());
    std::printf("guard cf        %s\n", config.GuardCfEnabled() ? "enabled" : "disabled");
    std::printf("guard cf check  0x%s\n", Hex(config.GuardCfCheckFunctionPointer()).c_str());
    std::printf("guard cf dispatch 0x%s\n", Hex(config.GuardCfDispatchFunctionPointer()).c_str());
    std::printf("guard cf table  0x%s (%llu entries, stride %u)\n",
                Hex(config.GuardCFFunctionTable()).c_str(),
                static_cast<unsigned long long>(config.GuardCFFunctionCount()),
                config.GuardFunctionTableStride());
    std::printf("address-taken iat entries  %zu\n", config.AddressTakenIatEntries().size());
    std::printf("long jump targets          %zu\n", config.LongJumpTargets().size());
    std::printf("eh continuations           %zu\n", config.EhContinuations().size());
    std::printf("xfg check pointer          0x%s\n", Hex(config.GuardXfgCheckFunctionPointer()).c_str());
    std::printf("safeseh table              0x%s (%llu entries, %zu decoded)\n",
                Hex(config.SafeSehTable()).c_str(),
                static_cast<unsigned long long>(config.SafeSehCount()),
                config.SafeSehHandlers().size());
    std::printf("code integrity flags 0x%s catalog %u offset 0x%s\n",
                Hex(config.CodeIntegrityInfo().Flags, 4).c_str(),
                static_cast<unsigned>(config.CodeIntegrityInfo().Catalog),
                Hex(config.CodeIntegrityInfo().CatalogOffset).c_str());
    const DynamicValueRelocationTable& dynamicRelocations = config.DynamicRelocations();
    std::printf("dynamic value reloc table  0x%s", Hex(config.DynamicValueRelocTable()).c_str());
    if (dynamicRelocations.Present) {
        std::printf(" (version %u, %zu blocks)", dynamicRelocations.Version,
                    dynamicRelocations.Blocks.size());
    }
    std::printf("\n");
    const EnclaveConfiguration& enclave = config.EnclaveConfig();
    std::printf("enclave config pointer     0x%s", Hex(config.EnclaveConfigurationPointer()).c_str());
    if (enclave.Present) {
        std::printf(" (%zu imports)", enclave.Imports.size());
    }
    std::printf("\n");
    std::printf("uma function pointers    0x%s\n", Hex(config.UmaFunctionPointers()).c_str());
    const VolatileMetadata& volatileMetadata = config.VolatileMetadataInfo();
    std::printf("volatile metadata pointer  0x%s", Hex(config.VolatileMetadataPointer()).c_str());
    if (volatileMetadata.Present) {
        std::printf(" (%zu access entries, %zu ranges)", volatileMetadata.AccessTable.size(),
                    volatileMetadata.InfoRanges.size());
    }
    std::printf("\n");
    std::size_t printed = 0;
    for (const Rva function : config.GuardCfFunctions()) {
        if (printed++ >= 32) {
            std::printf("  ... (%zu more)\n", config.GuardCfFunctions().size() - 32);
            break;
        }
        std::printf("  cf 0x%s\n", Hex(function).c_str());
    }
}

void PrintDebug(const PeImage& image) {
    const DebugDirectory& debug = image.Debug();
    if (!debug.Present()) {
        std::printf("no debug directory\n");
        return;
    }
    for (const DebugEntry& entry : debug.Entries()) {
        std::printf("%-24s size %-6u rva 0x%-8s raw 0x%s\n",
                    std::string(wefe::ToString(entry.Type)).c_str(), entry.SizeOfData,
                    Hex(entry.AddressOfRawData).c_str(), Hex(entry.PointerToRawData).c_str());
        if (entry.IsCodeView()) {
            std::printf("    %s guid %s age %u\n", entry.CodeViewSignature.c_str(),
                        entry.GuidString().c_str(), entry.Age);
            std::printf("    pdb %s\n", entry.PdbPath.c_str());
        }
        if (!entry.PogoEntries.empty()) {
            std::printf("    %zu pogo entries\n", entry.PogoEntries.size());
        }
        if (!entry.Checksum.empty()) {
            std::printf("    %s checksum %s\n", entry.ChecksumAlgorithm.c_str(),
                        ToHexString(AsBytes(entry.Checksum)).c_str());
        }
    }
}

void PrintCertificates(const PeImage& image) {
    const Certificates& certificates = image.CertificatesTable();
    if (!certificates.Present()) {
        std::printf("image is not signed\n");
        return;
    }
    std::printf("%zu certificate record(s)\n", certificates.Count());
    for (const CertificateEntry& entry : certificates.Entries()) {
        std::printf("  type 0x%s revision 0x%s length %u offset 0x%s\n",
                    Hex(entry.Type, 4).c_str(), Hex(entry.Revision, 4).c_str(), entry.Length(),
                    Hex(entry.FileOffset).c_str());
    }
    const Bytes digest = ComputeAuthenticodeDigest(image);
    std::printf("authenticode (sha256) %s\n", ToHexString(AsBytes(digest)).c_str());
    for (const CertificateEntry& entry : certificates.Entries()) {
        const std::optional<AuthenticodeSignature> stored = ExtractAuthenticodeDigest(entry);
        if (stored.has_value()) {
            std::printf("signature digest (%s) %s\n",
                        stored->Algorithm == DigestAlgorithm::Sha256 ? "sha256" : "sha1",
                        ToHexString(AsBytes(stored->Digest)).c_str());
        }
    }
    if (certificates.Signed()) {
        std::string reason;
        if (VerifyAuthenticodeDigest(image, &reason)) {
            std::printf("signature digest matches the image contents\n");
        } else {
            std::printf("signature digest check failed: %s\n", reason.c_str());
        }
        std::printf("signature state  %s\n",
                    std::string(wefe::ToString(image.SignatureStateOf())).c_str());
    }
}

void PrintAuthenticode(const PeImage& image, const AuthenticodeVerifyOptions& options) {
    const AuthenticodeVerification verification = VerifyAuthenticode(image, options);
    std::printf("signed            %s\n", verification.Signed ? "yes" : "no");
    if (!verification.Signed) {
        return;
    }
    std::printf("digest matches    %s (%s)\n", verification.DigestMatches ? "yes" : "no",
                verification.Algorithm == DigestAlgorithm::Sha256 ? "sha256" : "sha1");
    std::printf("rsa signature     %s\n", verification.SignatureVerified ? "verified" : "failed");
    std::printf("certificate chain %s\n", verification.ChainVerified ? "verified" : "failed");
    std::printf("self-signed root  %s\n", verification.RootSelfSigned ? "yes" : "no");
    std::printf("trusted root      %s\n", verification.RootTrusted ? "yes" : "no trust anchors");
    if (!verification.SignerSubject.empty()) {
        std::printf("signer            %s\n", verification.SignerSubject.c_str());
    }
    if (!verification.IssuerSubject.empty()) {
        std::printf("issuer            %s\n", verification.IssuerSubject.c_str());
    }
    std::printf("timestamp         %s\n", verification.TimestampPresent ? "present" : "absent");
    std::printf("result            %s\n", verification.Reason.c_str());
    for (std::size_t index = 0; index < verification.Chain.size(); ++index) {
        const AuthenticodeCertificateInfo& certificate = verification.Chain[index];
        std::printf("  chain %zu         %s\n", index, certificate.Subject.c_str());
        std::printf("    issuer        %s\n", certificate.Issuer.c_str());
        std::printf("    serial        %s, public key %u bits%s\n", certificate.SerialNumber.c_str(),
                    certificate.PublicKeyBits,
                    certificate.IsCertificateAuthority ? ", ca" : "");
        std::printf("    sha256        %s\n", ToHexString(AsBytes(certificate.Sha256Thumbprint)).c_str());
    }
    for (const std::string& note : verification.Notes) {
        std::printf("  note: %s\n", note.c_str());
    }
}

void PrintCoff(const PeImage& image) {
    const CoffSymbolTable& symbols = image.SymbolTable();
    if (!symbols.Present()) {
        std::printf("no coff symbol table\n");
        return;
    }
    std::printf("symbol table offset 0x%s, %zu symbols, %zu strings\n",
                Hex(symbols.SymbolTableOffset()).c_str(), symbols.Symbols().size(),
                symbols.Strings().size());
    if (!symbols.Parsed()) {
        std::printf("symbol table is unreadable: %s\n", symbols.Warning().c_str());
        return;
    }
    std::size_t printed = 0;
    for (const CoffSymbol& symbol : symbols.Symbols()) {
        if (printed++ >= 64) {
            std::printf("... (%zu more)\n", symbols.Symbols().size() - 64);
            break;
        }
        std::printf("  %-32s value 0x%s section %d type 0x%s storage %u aux %u\n",
                    symbol.Name.c_str(), Hex(symbol.Value).c_str(),
                    static_cast<int>(symbol.SectionNumber), Hex(symbol.Type, 4).c_str(),
                    static_cast<unsigned>(symbol.StorageClass),
                    static_cast<unsigned>(symbol.AuxiliaryCount));
    }
}

void PrintDelayImports(const PeImage& image) {
    const DelayImports& imports = image.DelayImportDirectory();
    if (!imports.Present()) {
        std::printf("no delay import directory\n");
        return;
    }
    if (!imports.Parsed()) {
        std::printf("delay import directory is unreadable: %s\n", imports.Warning().c_str());
        return;
    }
    for (const DelayImportLibrary& library : imports.Libraries()) {
        std::printf("%-24s %zu symbols\n", library.Name.c_str(), library.Symbols.size());
        for (const ImportSymbol& symbol : library.Symbols) {
            if (symbol.ByOrdinal) {
                std::printf("  ordinal %u  iat 0x%s\n", static_cast<unsigned>(symbol.Ordinal),
                            Hex(symbol.IatRva).c_str());
            } else {
                std::printf("  %-24s iat 0x%s\n", symbol.Name.c_str(), Hex(symbol.IatRva).c_str());
            }
        }
    }
}

void PrintBoundImports(const PeImage& image) {
    const BoundImports& bound = image.BoundImportDirectory();
    if (!bound.Present()) {
        std::printf("no bound import directory\n");
        return;
    }
    if (!bound.Parsed()) {
        std::printf("bound import directory is unreadable: %s\n", bound.Warning().c_str());
        return;
    }
    for (const BoundImportDescriptor& descriptor : bound.Descriptors()) {
        std::printf("%-24s timestamp 0x%s forwarders %u\n", descriptor.ModuleName.c_str(),
                    Hex(descriptor.TimeDateStamp).c_str(),
                    static_cast<unsigned>(descriptor.ForwarderRefs));
        for (const std::uint32_t timestamp : descriptor.ForwarderTimestamps) {
            std::printf("  forwarded to build 0x%s\n", Hex(timestamp).c_str());
        }
    }
}

void PrintClr(const PeImage& image) {
    const ClrRuntime& clr = image.Clr();
    if (!clr.Present()) {
        std::printf("not a managed image\n");
        return;
    }
    std::printf("metadata version %s\n", clr.MetadataVersion().c_str());
    std::printf("metadata rva     0x%s size 0x%s\n", Hex(clr.Header().Metadata.Address).c_str(),
                Hex(clr.Header().Metadata.Size).c_str());
    std::printf("runtime version  %u.%u\n", clr.Header().MajorRuntimeVersion,
                clr.Header().MinorRuntimeVersion);
    std::printf("flags            0x%s%s\n", Hex(clr.Header().Flags).c_str(),
                clr.IsIlOnly() ? " (il only)" : "");
    std::printf("entry point      token 0x%s\n", Hex(clr.Header().EntryPointToken).c_str());
    if (!clr.ModuleName().empty()) {
        std::printf("module           %s\n", clr.ModuleName().c_str());
    }
    for (const ClrStream& stream : clr.Streams()) {
        std::printf("  stream %-12s offset 0x%-8s size 0x%s\n", stream.Name.c_str(),
                    Hex(stream.Offset).c_str(), Hex(stream.Size).c_str());
    }
    if (clr.HasTableStream()) {
        std::size_t rowTotal = 0;
        std::size_t tableCount = 0;
        for (std::uint8_t table = 0; table < 64; ++table) {
            const std::uint32_t rows = clr.RowCount(table);
            if (rows == 0) {
                continue;
            }
            ++tableCount;
            rowTotal += rows;
            const ClrTableSchema* schema = ClrSchema(table);
            std::printf("  table %-24s %u rows\n", schema != nullptr ? schema->Name : "?", rows);
        }
        std::printf("  %zu tables, %zu rows\n", tableCount, rowTotal);
        if (const ClrTable* module = clr.FindTable(0); module != nullptr && !module->Rows.empty()) {
            const Bytes mvid = clr.Guid(module->Rows[0][2]);
            if (!mvid.empty()) {
                std::printf("  module mvid      %s\n", ToHexString(AsBytes(mvid)).c_str());
            }
        }
        if (const ClrTable* assembly = clr.FindTable(0x20);
            assembly != nullptr && !assembly->Rows.empty()) {
            const auto& row = assembly->Rows[0];
            std::printf("  assembly         %s %u.%u.%u.%u\n", clr.String(row[7]).c_str(), row[1],
                        row[2], row[3], row[4]);
        }
    }
}

std::string PInvokeMethodName(const PInvokeDeclaration& declaration) {
    return declaration.ManagedType.empty()
               ? declaration.ManagedMethod
               : declaration.ManagedType + "." + declaration.ManagedMethod;
}

std::string PInvokeParameters(const PInvokeDeclaration& declaration) {
    std::string text = "(";
    for (std::size_t index = 0; index < declaration.ParameterTypes.size(); ++index) {
        if (index != 0) {
            text += ", ";
        }
        text += declaration.ParameterTypes[index];
    }
    text += ")";
    return text;
}

std::string EnvironmentValue(const char* name) {
#ifdef _WIN32
    char* value = nullptr;
    std::size_t length = 0;
    if (_dupenv_s(&value, &length, name) == 0 && value != nullptr) {
        std::string result(value);
        std::free(value);
        return result;
    }
    return {};
#else
    const char* value = std::getenv(name);
    return value != nullptr ? std::string(value) : std::string();
#endif
}

std::string JsonQuote(std::string_view text) {
    std::string out = "\"";
    for (const char raw : text) {
        const auto character = static_cast<unsigned char>(raw);
        switch (character) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (character < 0x20) {
                    char buffer[8] = {};
                    std::snprintf(buffer, sizeof(buffer), "\\u%04x",
                                  static_cast<unsigned>(character));
                    out += buffer;
                } else {
                    out += static_cast<char>(character);
                }
                break;
        }
    }
    out += '"';
    return out;
}

void PrintPInvokeReport(const PInvokeReport& report) {
    std::printf("target            %s\n", std::string(ToString(report.TargetArchitecture)).c_str());
    std::printf("declarations      %zu\n", report.Declarations.size());

    if (!report.SearchDirectories.empty()) {
        std::printf("\nsearch path:\n");
        for (std::size_t index = 0; index < report.SearchDirectories.size() && index < 12;
             ++index) {
            std::printf("  %s\n", report.SearchDirectories[index].c_str());
        }
        if (report.SearchDirectories.size() > 12) {
            std::printf("  ... (%zu more)\n", report.SearchDirectories.size() - 12);
        }
    }

    if (!report.Modules.empty()) {
        std::printf("\nmodules:\n");
        for (const PInvokeNativeModule& module : report.Modules) {
            if (module.Found) {
                std::printf("  %-24s %-10s %s\n", module.Name.c_str(),
                            std::string(ToString(module.MachineType)).c_str(),
                            module.Path.c_str());
            } else {
                std::printf("  %-24s missing\n", module.Name.c_str());
            }
        }
    }

    if (!report.Structs.empty()) {
        std::printf("\nstructs:\n");
        for (const PInvokeStructLayout& layout : report.Structs) {
            std::printf("  %-32s %4u bytes%s%s%s\n", layout.Name.c_str(),
                        static_cast<unsigned>(layout.Size),
                        layout.Blittable ? "" : " (not blittable)",
                        layout.Explicit ? " (explicit)" : "",
                        layout.SizeKnown ? "" : " (size is a lower bound)");
            for (const PInvokeStructField& field : layout.Fields) {
                std::printf("      +%-4u %-16s %s\n", static_cast<unsigned>(field.Offset),
                            field.Type.c_str(), field.Name.c_str());
            }
        }
    }

    if (!report.Bindings.empty()) {
        std::printf("\nbindings:\n");
        for (const PInvokeBinding& binding : report.Bindings) {
            const char* status = !binding.Resolved
                                     ? "missing"
                                     : (binding.ArchitectureCompatible ? "ok" : "arch");
            const PInvokeDeclaration& declaration = binding.Declaration;
            std::printf("  [%-7s] %-46s -> %s!%s", status,
                        PInvokeMethodName(declaration).c_str(), declaration.Module.c_str(),
                        declaration.EntryPoint.c_str());
            if (binding.Resolved) {
                std::printf(" %s -> %s", PInvokeParameters(declaration).c_str(),
                            declaration.ReturnType.empty() ? "?" : declaration.ReturnType.c_str());
            }
            if (binding.Forwarded) {
                std::printf(" [forwarded to %s]", binding.ForwarderTarget.c_str());
            }
            if (!binding.Note.empty() && binding.ForwarderChain.empty()) {
                std::printf(" (%s)", binding.Note.c_str());
            }
            std::printf("\n");
            if (!binding.ForwarderChain.empty()) {
                std::printf("      chain: %s\n", binding.ForwarderChain.c_str());
            }
        }
    }

    std::printf("\nissues:\n");
    if (report.Issues.empty()) {
        std::printf("  none\n");
    } else {
        for (const PInvokeIssue& issue : report.Issues) {
            std::printf("  %-7s %-24s %s\n", std::string(ToString(issue.Severity)).c_str(),
                        issue.Code.c_str(), issue.Message.c_str());
        }
    }

    std::size_t resolved = 0;
    for (const PInvokeBinding& binding : report.Bindings) {
        if (binding.Resolved) {
            ++resolved;
        }
    }
    std::printf("\nsummary           %zu/%zu resolved, %zu error(s), %zu warning(s)\n", resolved,
                report.Bindings.size(), report.ErrorCount(), report.WarningCount());
}

void PrintPInvokeJson(const PInvokeReport& report) {
    std::string out;
    out.reserve(8192);
    out += "{\n  \"targetArchitecture\": ";
    out += JsonQuote(ToString(report.TargetArchitecture));
    out += ",\n  \"ok\": ";
    out += report.Ok() ? "true" : "false";

    out += ",\n  \"searchDirectories\": [";
    for (std::size_t index = 0; index < report.SearchDirectories.size(); ++index) {
        if (index != 0) {
            out += ", ";
        }
        out += JsonQuote(report.SearchDirectories[index]);
    }
    out += "],\n  \"declarations\": [";
    for (std::size_t index = 0; index < report.Declarations.size(); ++index) {
        const PInvokeDeclaration& declaration = report.Declarations[index];
        if (index != 0) {
            out += ',';
        }
        out += "\n    {\"managedType\": ";
        out += JsonQuote(declaration.ManagedType);
        out += ", \"managedMethod\": ";
        out += JsonQuote(declaration.ManagedMethod);
        out += ", \"module\": ";
        out += JsonQuote(declaration.Module);
        out += ", \"entryPoint\": ";
        out += JsonQuote(declaration.EntryPoint);
        out += ", \"callingConvention\": ";
        out += JsonQuote(ToString(declaration.CallingConvention));
        out += ", \"charSet\": ";
        out += JsonQuote(ToString(declaration.CharSet));
        out += ", \"noMangle\": ";
        out += declaration.NoMangle ? "true" : "false";
        out += ", \"supportsLastError\": ";
        out += declaration.SupportsLastError ? "true" : "false";
        out += ", \"byOrdinal\": ";
        out += declaration.ByOrdinal ? "true" : "false";
        out += ", \"ordinal\": ";
        out += std::to_string(declaration.Ordinal);
        out += ", \"parameterCount\": ";
        out += std::to_string(declaration.ParameterCount);
        out += ", \"returnType\": ";
        out += JsonQuote(declaration.ReturnType);
        out += ", \"parameterTypes\": [";
        for (std::size_t parameter = 0; parameter < declaration.ParameterTypes.size();
             ++parameter) {
            if (parameter != 0) {
                out += ", ";
            }
            out += JsonQuote(declaration.ParameterTypes[parameter]);
        }
        out += "], \"signatureValid\": ";
        out += declaration.SignatureValid ? "true" : "false";
        out += "}";
    }
    out += "\n  ],\n  \"modules\": [";

    for (std::size_t index = 0; index < report.Modules.size(); ++index) {
        const PInvokeNativeModule& module = report.Modules[index];
        if (index != 0) {
            out += ',';
        }
        out += "\n    {\"name\": ";
        out += JsonQuote(module.Name);
        out += ", \"path\": ";
        out += JsonQuote(module.Path);
        out += ", \"found\": ";
        out += module.Found ? "true" : "false";
        out += ", \"parsed\": ";
        out += module.Parsed ? "true" : "false";
        out += ", \"machine\": ";
        out += JsonQuote(ToString(module.MachineType));
        out += ", \"error\": ";
        out += JsonQuote(module.Error);
        out += "}";
    }
    out += "\n  ],\n  \"structs\": [";
    for (std::size_t index = 0; index < report.Structs.size(); ++index) {
        const PInvokeStructLayout& layout = report.Structs[index];
        if (index != 0) {
            out += ',';
        }
        out += "\n    {\"name\": ";
        out += JsonQuote(layout.Name);
        out += ", \"size\": ";
        out += std::to_string(layout.Size);
        out += ", \"declaredSize\": ";
        out += std::to_string(layout.DeclaredSize);
        out += ", \"pack\": ";
        out += std::to_string(layout.Pack);
        out += ", \"explicitLayout\": ";
        out += layout.Explicit ? "true" : "false";
        out += ", \"blittable\": ";
        out += layout.Blittable ? "true" : "false";
        out += ", \"pointerSizeDependent\": ";
        out += layout.PointerSizeDependent ? "true" : "false";
        out += ", \"fields\": [";
        for (std::size_t field = 0; field < layout.Fields.size(); ++field) {
            if (field != 0) {
                out += ", ";
            }
            out += "{\"name\": ";
            out += JsonQuote(layout.Fields[field].Name);
            out += ", \"type\": ";
            out += JsonQuote(layout.Fields[field].Type);
            out += ", \"offset\": ";
            out += std::to_string(layout.Fields[field].Offset);
            out += ", \"size\": ";
            out += std::to_string(layout.Fields[field].Size);
            out += ", \"blittable\": ";
            out += layout.Fields[field].Blittable ? "true" : "false";
            out += "}";
        }
        out += "]}";
    }
    out += "\n  ],\n  \"bindings\": [";

    for (std::size_t index = 0; index < report.Bindings.size(); ++index) {
        const PInvokeBinding& binding = report.Bindings[index];
        if (index != 0) {
            out += ',';
        }
        out += "\n    {\"declaration\": ";
        out += std::to_string(index);
        out += ", \"resolved\": ";
        out += binding.Resolved ? "true" : "false";
        out += ", \"resolvedExport\": ";
        out += JsonQuote(binding.ResolvedExport);
        out += ", \"forwarded\": ";
        out += binding.Forwarded ? "true" : "false";
        out += ", \"forwarderTarget\": ";
        out += JsonQuote(binding.ForwarderTarget);
        out += ", \"forwarderChain\": ";
        out += JsonQuote(binding.ForwarderChain);
        out += ", \"architectureCompatible\": ";
        out += binding.ArchitectureCompatible ? "true" : "false";
        out += ", \"modulePath\": ";
        out += JsonQuote(binding.ModulePath);
        out += ", \"note\": ";
        out += JsonQuote(binding.Note);
        out += "}";
    }
    out += "\n  ],\n  \"issues\": [";

    for (std::size_t index = 0; index < report.Issues.size(); ++index) {
        const PInvokeIssue& issue = report.Issues[index];
        if (index != 0) {
            out += ',';
        }
        out += "\n    {\"severity\": ";
        out += JsonQuote(ToString(issue.Severity));
        out += ", \"code\": ";
        out += JsonQuote(issue.Code);
        out += ", \"message\": ";
        out += JsonQuote(issue.Message);
        out += ", \"module\": ";
        out += JsonQuote(issue.Module);
        out += ", \"managedMethod\": ";
        out += JsonQuote(issue.ManagedMethod);
        out += "}";
    }
    out += "\n  ]\n}\n";
    std::printf("%s", out.c_str());
}

int RunPInvoke(int argc, char** argv) {
    if (argc < 3) {
        PrintUsage();
        return 2;
    }
    const std::string path = argv[2];
    PInvokeAuditOptions options;
    std::vector<std::filesystem::path> nativeDirectories;
    std::vector<std::filesystem::path> pathDirectories;
    std::optional<PInvokeTargetArch> overrideArchitecture;

    bool searchSystem = true;
    bool json = false;
    bool followForwarders = true;
    for (int index = 3; index < argc; ++index) {
        const std::string_view argument = argv[index];
        if (argument == "--native-dir") {
            if (index + 1 >= argc) {
                std::fprintf(stderr, "--native-dir needs a directory\n");
                return 2;
            }
            nativeDirectories.emplace_back(argv[++index]);
        } else if (argument == "--no-system") {
            searchSystem = false;
        } else if (argument == "--json") {
            json = true;
        } else if (argument == "--no-forwarders") {
            followForwarders = false;
        } else if (argument == "--arch") {
            if (index + 1 >= argc) {
                std::fprintf(stderr, "--arch needs anycpu, x86, x64 or arm64\n");
                return 2;
            }
            const std::string_view name = argv[++index];
            if (name == "anycpu") {
                overrideArchitecture = PInvokeTargetArch::AnyCpu;
            } else if (name == "x86") {
                overrideArchitecture = PInvokeTargetArch::X86;
            } else if (name == "x64") {
                overrideArchitecture = PInvokeTargetArch::X64;
            } else if (name == "arm64") {
                overrideArchitecture = PInvokeTargetArch::Arm64;
            } else {
                std::fprintf(stderr, "unknown architecture '%s'\n", std::string(name).c_str());
                return 2;
            }
        } else {
            std::fprintf(stderr, "unknown pinvoke option '%s'\n", std::string(argument).c_str());
            return 2;
        }
    }

    if (searchSystem) {
        const std::string pathVariable = EnvironmentValue("PATH");
        if (!pathVariable.empty()) {
#ifdef _WIN32
            constexpr char separator = ';';
#else
            constexpr char separator = ':';
#endif
            const std::string& paths = pathVariable;
            std::size_t begin = 0;
            while (begin <= paths.size()) {
                const std::size_t end = paths.find(separator, begin);
                const std::string entry = paths.substr(
                    begin, end == std::string::npos ? std::string::npos : end - begin);
                if (!entry.empty()) {
                    pathDirectories.emplace_back(entry);
                }
                if (end == std::string::npos) {
                    break;
                }
                begin = end + 1;
            }
        }
    }

    try {
        const PeImage assembly = PeImage::FromFile(path);
        const PInvokeTargetArch target =
            overrideArchitecture.value_or(TargetArchitecture(assembly));
        options.FollowForwarders = followForwarders;
        options.TargetArchitectureOverride = target;

        // Explicit directories win, then the assembly's own directory (the loader looks there
        // before the Windows directory), then the Windows directory that matches the target
        // process width: SysWOW64 for x86, System32 for x64 and arm64.
        for (const std::filesystem::path& directory : nativeDirectories) {
            options.SearchDirectories.push_back(directory);
        }
        const std::filesystem::path assemblyDirectory =
            std::filesystem::path(path).parent_path();
        if (!assemblyDirectory.empty()) {
            options.SearchDirectories.push_back(assemblyDirectory);
        }
        if (searchSystem) {
            for (const std::filesystem::path& directory : DefaultNativeSearchDirectories(target)) {
                options.SearchDirectories.push_back(directory);
            }
            for (const std::filesystem::path& directory : pathDirectories) {
                options.SearchDirectories.push_back(directory);
            }
        }

        const PInvokeReport report = AuditPInvokes(assembly, options);
        if (json) {
            PrintPInvokeJson(report);
        } else {
            PrintPInvokeReport(report);
        }
        return report.Ok() ? 0 : 1;
    } catch (const Error& error) {
        std::fprintf(stderr, "error: %s (%s)\n", error.what(),
                     std::string(wefe::ToString(error.Code())).c_str());
        return 1;
    } catch (const std::exception& error) {
        std::fprintf(stderr, "error: %s\n", error.what());
        return 1;
    }
}

int RunValidate(const PeImage& image) {
    const ValidationReport report = image.Validate();
    std::printf("%s\n", report.ToString().c_str());
    return report.Ok() ? 0 : 1;
}

} // namespace

int main(int argc, char** argv) {
    if (argc < 3) {
        PrintUsage();
        return argc < 2 ? 0 : 2;
    }

    const std::string_view command = argv[1];
    const std::string path = argv[2];

    if (command == "help" || command == "--help" || command == "-h") {
        PrintUsage();
        return 0;
    }
    if (command == "version" || command == "--version") {
        std::printf("wefe %s\n", std::string(LibraryVersion).c_str());
        return 0;
    }
    if (command == "pinvoke") {
        return RunPInvoke(argc, argv);
    }

    try {
        const PeImage image = PeImage::FromFile(path);

        if (command == "info") {
            PrintInfo(image);
        } else if (command == "sections") {
            PrintSections(image);
        } else if (command == "imports") {
            PrintImports(image);
        } else if (command == "exports") {
            PrintExports(image);
        } else if (command == "relocs") {
            PrintRelocations(image);
        } else if (command == "resources") {
            PrintResources(image);
        } else if (command == "tls") {
            PrintTls(image);
        } else if (command == "unwind") {
            std::optional<Rva> filter;
            if (argc > 3) {
                filter = static_cast<Rva>(std::strtoul(argv[3], nullptr, 0));
            }
            PrintUnwind(image, filter);
        } else if (command == "loadconfig") {
            PrintLoadConfig(image);
        } else if (command == "debug") {
            PrintDebug(image);
        } else if (command == "certs") {
            PrintCertificates(image);
        } else if (command == "verify") {
            AuthenticodeVerifyOptions options;
            if (argc > 3) {
                std::ifstream stream(argv[3], std::ios::binary);
                if (!stream) {
                    std::fprintf(stderr, "cannot open trust anchor '%s'\n", argv[3]);
                    return 2;
                }
                options.TrustedRoots.emplace_back(std::istreambuf_iterator<char>(stream),
                                                  std::istreambuf_iterator<char>());
            }
            PrintAuthenticode(image, options);
        } else if (command == "clr") {
            PrintClr(image);
        } else if (command == "delay") {
            PrintDelayImports(image);
        } else if (command == "bound") {
            PrintBoundImports(image);
        } else if (command == "coff") {
            PrintCoff(image);
        } else if (command == "validate") {
            return RunValidate(image);
        } else {
            std::fprintf(stderr, "unknown command '%s'\n\n", std::string(command).c_str());
            PrintUsage();
            return 2;
        }
        return 0;
    } catch (const Error& error) {
        std::fprintf(stderr, "error: %s (%s)\n", error.what(),
                     std::string(wefe::ToString(error.Code())).c_str());
        return 1;
    } catch (const std::exception& error) {
        std::fprintf(stderr, "error: %s\n", error.what());
        return 1;
    }
}
