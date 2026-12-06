# C++ API

Everything lives in `namespace wefe`. Include `wefe/wefe.hpp` for the whole library, or a single
header when you want a smaller dependency.

## Loading

```cpp
wefe::PeImage image = wefe::PeImage::FromFile("driver.sys");             // file layout
wefe::PeImage image = wefe::PeImage::FromBytes(buffer);                  // owned copy
wefe::PeImage image = wefe::PeImage::FromMappedImage(mapped, size, base); // loader layout
```

`ImageLoadOptions` controls how strict the loader is:

```cpp
wefe::ImageLoadOptions options;
options.ZeroFillTruncatedSections = true;   // pad a short file and warn instead of failing
options.MaximumZeroFillBytes = 16 << 20;    // refuse to synthesize more than 16 MiB in total
options.AllowOverlappingSections = true;    // accept overlaps, validation reports them
options.MaximumSections = 96;               // hard cap for untrusted headers
```

A failed load throws `wefe::Error`. A load that succeeds but finds damage returns an image with
warnings:

```cpp
for (const std::string& warning : image.Warnings()) {
    std::fprintf(stderr, "warning: %s\n", warning.c_str());
}
```

## Headers and layout

```cpp
image.Dos();                     // DOS header
image.DosStub();                 // bytes before the PE signature
image.Coff();                    // COFF header
image.Optional();                // optional header (PE32 or PE32+)
image.Rich();                    // Rich header
image.Sections();                // const std::vector<Section>&
image.FindSection(".text");      // Section* or nullptr
image.FindSectionByRva(rva);
image.Directory(wefe::DirectoryIndex::Import);
image.DirectoryStateOf(wefe::DirectoryIndex::Tls);
image.TryDirectoryBytes(wefe::DirectoryIndex::GlobalPtr);   // std::optional<ByteView>
image.Summary();
```

`DirectoryBytes` returns an owned copy of a directory's original bytes whether or not WEFE
understands the structure. Directories that WEFE parses but does not regenerate (the IAT, the
global pointer directory, an unknown architecture entry) can be inspected that way without losing
their contents.

Reads are bounds checked and use RVAs:

```cpp
wefe::FileOffset offset = image.OffsetFromRva(rva);
std::optional<wefe::FileOffset> maybe = image.TryOffsetFromRva(rva);
wefe::ByteView bytes = image.ReadRva(rva, length);
std::uint32_t value = image.ReadU32Rva(rva);
std::string text = image.ReadStringRva(nameRva);
```

## Directories

Each directory accessor returns a parsed object with `Present()`, `Parsed()`, `Modified()`,
`Warning()` and `Status()`.

```cpp
const wefe::Imports& imports = image.ImportDirectory();
for (const wefe::ImportLibrary& library : imports.Libraries()) {
    for (const wefe::ImportSymbol& symbol : library.Symbols) {
        // symbol.ByOrdinal, symbol.Ordinal, symbol.Name, symbol.Hint, symbol.IatRva
    }
}

const wefe::Exports& exports = image.ExportDirectory();
const wefe::ExportSymbol* symbol = exports.Find("Start");
```

The other directories work the same way:

| Accessor | Object | Highlights |
| --- | --- | --- |
| `ExportDirectory()` | `Exports` | names, ordinals, forwarders, `Add`, `AddForwarder`, `Remove` |
| `ImportDirectory()` | `Imports` | descriptors, thunks, `FindSymbol`, added descriptors |
| `DelayImportDirectory()` | `DelayImports` | libraries and symbols, `AddSymbol` |
| `BoundImportDirectory()` | `BoundImports` | descriptors, forwarder timestamps, `Add`, `Remove`, `Clear` |
| `ResourceDirectory()` | `Resources` | three level tree, `Find`, `Set`, `Remove`, `Enumerate` |
| `RelocationDirectory()` | `Relocations` | blocks, `Add`, `Remove`, `Find`, in-memory `Apply` |
| `Tls()` | `TlsDirectory` | callbacks, template, index, `AddCallback` |
| `Exceptions()` | `ExceptionDirectory` | runtime functions, `UnwindFor`, `UnwindChain`, `ValidateUnwindInfo`, `ParseFuncInfo`, `AddLeafFunction`, `AddFunction`, `SetFunctionRange`, handler kind, `FuncInfoRecord`, scope records |
| `LoadConfig()` | `LoadConfigDirectory` | guard CF/XFG/EH tables, SAFESEH, security cookie, code integrity, `TrailingBytes`, `ConsistencyIssues` |
| `Debug()` | `DebugDirectory` | CodeView, POGO, `Add`, `Remove` |
| `CertificatesTable()` | `Certificates` | `WIN_CERTIFICATE` chain, `Add`, `Remove`, `Clear` |
| `Clr()` | `ClrRuntime` | header, streams, decoded tables, heaps, module name, heap and table editing, `SerializeMetadata` |
| `SymbolTable()` | `CoffSymbolTable` | COFF symbols, auxiliary records, long names, string table |

## Security metadata

```cpp
wefe::LoadConfigDirectory& config = image.LoadConfig();
config.SetGuardFlags(config.GuardFlags() | wefe::Raw(wefe::GuardFlags::CfInstrumented) |
                     wefe::Raw(wefe::GuardFlags::CfFunctionTablePresent));
config.SetSecurityCookie(image.ImageBase() + 0x3000);
config.AddGuardCfFunction(rva);
config.SetGuardCfFunctionFlags(rva, 1);                  // IMAGE_GUARD_CF_FUNCTION_TABLE entry
config.AddAddressTakenIatEntry(iatRva);
config.AddLongJumpTarget(rva);
config.AddEhContinuation(rva);

const std::uint32_t stride = config.GuardFunctionTableStride(); // 4, or 8 with entry flags
for (wefe::Rva entry : config.GuardCfFunctions()) { (void)entry; }

// Read-only auxiliary structures reached through load config pointers.
const wefe::EnclaveConfiguration& enclave = config.EnclaveConfig();
const wefe::VolatileMetadata& volatileMetadata = config.VolatileMetadataInfo();
const wefe::DynamicValueRelocationTable& dynamicRelocations = config.DynamicRelocations();

// SAFESEH is an x86 mechanism. WEFE reads, preserves, validates and can edit the table when it is
// present, and does not describe it as an AMD64 mitigation.
const bool hasSafeSeh = config.SafeSehEnabled();
for (wefe::Rva handler : config.SafeSehHandlers()) { (void)handler; }
```

Every guard table has a count, a table RVA and the entry stride derived from `GuardFlags`; all guard
tables in one image share that stride. The serializer keeps the counts, table pointers and presence
bits in step with the entries, writes the stride-appropriate trailing bytes, and only rewrites the
tables that were actually edited so untouched bytes survive.

## COFF symbols

```cpp
const wefe::CoffSymbolTable& symbols = image.SymbolTable();
for (const wefe::CoffSymbol& symbol : symbols.Symbols()) {
    std::printf("%s section %d value 0x%x\n", symbol.Name.c_str(), symbol.SectionNumber,
                symbol.Value);
}
for (const std::string& name : symbols.Strings()) { (void)name; }
```

The symbol and string tables are parsed read-only and preserved. If the overlay moves, the writer
remaps `PointerToSymbolTable`; WEFE does not synthesize new COFF symbols.

## CLR metadata

```cpp
const wefe::ClrRuntime& clr = image.Clr();
if (clr.Parsed()) {
    std::printf("module %s, %u type definitions\n", clr.ModuleName().c_str(), clr.RowCount(2));
    const wefe::ByteView blob = clr.Blob(1);   // blob heap entry, as stored in a table row
    (void)blob;
}
```

`String`, `Blob`, `UserString` and `Guid` take the offsets and indexes as they are stored in table
rows, so they pair with a metadata reader of your own. Every table with a schema is decoded into
`Tables()`, and `ColumnWidth` reports the width the current row counts imply.

```cpp
wefe::ClrRuntime& clr = image.Clr();
if (clr.SetModuleName("Renamed.Module")) {
    const wefe::Bytes metadata = clr.SerializeMetadata();   // rebuilt root and streams
    (void)metadata;
    // The writer publishes it and patches the CLR header's metadata RVA and size.
    const wefe::Bytes output = image.Serialize();
}

const wefe::ClrTable* typeDefs = clr.FindTable(0x02);
if (typeDefs != nullptr) {
    for (const std::vector<std::uint32_t>& row : typeDefs->Rows) {
        (void)clr.String(row[1]);   // TypeDef name index
    }
}
```

`SetCell`, `AddRow`, `AddString`, `AddBlob` and `AddGuid` edit the model. `SerializeMetadata`
throws when a table has rows but no schema, so a partly understood table is never written back.

## P/Invoke audit

`ReadPInvokeDeclarations` joins the `ImplMap`, `MethodDef`, `ModuleRef` and `TypeDef` tables and
decodes the managed method signature. `AuditPInvokes` then resolves each module from the supplied
directories and checks the export. No DLL is loaded, so this works on files for another machine.

```cpp
wefe::PInvokeAuditOptions options;
const wefe::PInvokeTargetArch target = wefe::TargetArchitecture(image);
options.SearchDirectories = wefe::DefaultNativeSearchDirectories(target);
options.SearchDirectories.push_back("build/native");
const wefe::PInvokeReport report = wefe::AuditPInvokes(image, options);
for (const wefe::PInvokeBinding& binding : report.Bindings) {
    if (!binding.Resolved) {
        // report.Issues carries export.missing or module.missing with the managed method name.
    }
}
return report.Ok() ? 0 : 1;
```

Exports are matched case-sensitively, as the loader does. When `ExactSpelling` is false (the
`NoMangle` bit is clear), the audit also tries the `A` or `W` suffix selected by `CharSet`, after
the exact name, matching the runtime's unmangled-first search order. Ordinal imports use the
absolute export ordinal. A missing name is reported with the export that was probably meant: a
case-only difference, the opposite `A`/`W` suffix (`export.charset_mismatch`) or the closest
spellings. Forwarders are followed through the whole chain, so `kernel32!CloseThreadpool` is
verified against `ntdll!TpReleasePool`; a loop is an error, an API set with no file on disk is a
warning, and every hop is kept in `ForwarderChain`. Architecture is checked against the assembly's
target: AnyCPU accepts a native module of any width, while an x64 assembly with an x86 module is an
error.

`DefaultNativeSearchDirectories(target)` returns the directories a process of that width searches:
SysWOW64 for `X86`, System32 for `X64` and `Arm64`, and both for AnyCPU. Searching System32 for an
x86 assembly reads the 64-bit kernel32 and reports architecture errors that do not exist.
`TargetArchitecture(assembly)` exposes the detection the audit performs, and
`PInvokeAuditOptions::TargetArchitectureOverride` audits for another width.

`CheckStructLayouts` (on by default) lays out every value type reached through a signature the way
the CLR does: sequential fields aligned to `min(pack, field size)` or the explicit `FieldLayout`
offsets, static and literal fields skipped, `bool` widened to 4 bytes, `char` 2 bytes and pointers
sized for the target. The result is in `report.Structs` with per-field offsets and sizes, and
issues are raised for non-blittable structs, pointer-sized fields whose size depends on the
process, unknown field sizes and a `StructLayout(Size = ...)` smaller than the fields need.

The report separates declarations, resolved modules, bindings, structs and issues. `ErrorCount()`
counts only `PInvokeSeverity::Error`; warnings cover unreadable managed signatures, non-blittable
structs and forwarder targets that cannot be inspected. `SearchDirectories` records the path that
was searched. The CLI exposes the same data with `wefe pinvoke` and `--json`.

## Authenticode

```cpp
wefe::AuthenticodeVerifyOptions options;
options.TrustedRoots.push_back(rootDer);            // optional DER trust anchor
const wefe::AuthenticodeVerification result = wefe::VerifyAuthenticode(image, options);

result.DigestMatches;      // stored digest covers these bytes
result.SignatureVerified;  // RSA PKCS#1 v1.5 over the authenticated attributes
result.ChainVerified;      // every certificate links to a self-signed root
result.RootTrusted;        // the root matched a caller supplied anchor or thumbprint
for (const wefe::AuthenticodeCertificateInfo& certificate : result.Chain) {
    (void)certificate.Subject;
}
```

WEFE has no trust store, so root trust is decided by the caller. Timestamp countersignatures are
reported through `TimestampPresent` but their authority signature is not checked. SHA-384 and
SHA-512 signatures are reported as unsupported rather than accepted.

## Sections

```cpp
wefe::Section& section = image.AddSection(
    wefe::Section(".payload", wefe::SectionCharacteristics::InitializedData |
                                  wefe::SectionCharacteristics::Read));

const wefe::Rva rva = section.AppendData(wefe::AsBytes("hello"), 16);
section.PatchU32(rva, 42);
section.SetData(newBytes);
image.RenameSection(".payload", ".data2");
image.RemoveSection(".data2");
```

`AppendData` reserves the RVA immediately, so addresses are stable before the file is written.
Growing a section that already exists in the file requires `WriteOptions::AllowRelayout` when the
new data does not fit.

## Changing directories

```cpp
image.AddExport("Entry", 0x1000);
image.AddForwardedExport("Sleep", "KERNEL32.Sleep");
image.AddImport("USER32.dll", "MessageBoxA");
image.AddImportOrdinal("WS2_32.dll", 23);
image.AddDelayImport("DUSER.dll", "DelayShow");
image.AddRelocation(rva, wefe::RelocationType::Dir64);
image.AddResource(wefe::ResourceType::Manifest, 1, 0x0409, manifestBytes);
image.AddTlsCallback(rva);
image.PatchBytes(rva, bytes);
image.SetEntryPoint(newRva);

image.BoundImportDirectory().Add("KERNEL32.dll", 0x65432100, {0x11111111});
image.LoadConfig().AddGuardCfFunction(rva);
```

Adding an import returns the IAT slot RVA, which is what code should load from. Adding a bound
import replaces an existing descriptor for the same module rather than duplicating it.

## Writing

```cpp
wefe::WriteOptions options;
options.RecomputeChecksum = true;
options.AllowRelayout = false;

wefe::WriteResult result = image.Build(options);
for (const std::string& note : result.Notes) {
    std::printf("note: %s\n", note.c_str());
}
if (result.RelaidOut) {
    std::printf("sections were repacked\n");
}

image.SaveToFile("out.exe", options);   // shorthand for Build plus a file write
```

## Transactions

```cpp
wefe::ImageTransaction transaction = image.Transaction(); // deep snapshot

image.AddSection(wefe::Section(".probe", wefe::SectionCharacteristics::InitializedData));
image.LoadConfig().AddGuardCfFunction(rva);

if (!image.ValidateRebuild().Ok()) {
    transaction.Rollback();   // destructor does this too if neither call happened
} else {
    transaction.Commit();
}
```

Only one transaction is live at a time. `Commit` releases the snapshot, `Rollback` restores the
image that existed when `Transaction()` was called, and the destructor rolls back when neither was
called. The snapshot is a deep clone, so directory objects held across the transaction must be
obtained again after a rollback.

## Mapped images and signature state

```cpp
wefe::Bytes mapped = image.MappedImage();        // file layout expanded to image layout
wefe::PeImage loaded = wefe::PeImage::FromMappedImage(mapped, 0x140000000);

switch (image.SignatureStateOf()) {
case wefe::SignatureState::Unsigned: break;
case wefe::SignatureState::DigestMatches: break;
case wefe::SignatureState::DigestMismatch: break;
case wefe::SignatureState::InvalidatedByModification: break; // image has unsaved edits
}
```

Mapped output keeps section gaps zero filled and applies section alignment. `SignatureState` is
reported separately from structural validation: an image can be structurally valid and still carry
a signature that no longer covers its bytes.

`WriteResult::Discarded` lists anything that was dropped, for example an overlay when
`PreserveOverlay` is false. `WriteResult::Notes` explains what the writer did, including which
directories it republished and where.

## Validation

```cpp
const wefe::ValidationReport report = image.Validate();
if (!report.Ok()) {
    for (const wefe::Diagnostic& diagnostic : report.Diagnostics) {
        std::printf("%s\n", diagnostic.ToString().c_str());
    }
}
```

`ValidationOptions` lets you skip parts you do not need, for example `CheckChecksum = false` while
you are building a file and will compute the checksum later.

Each diagnostic carries a `DiagnosticKind` that names the layer it came from: `Structural`,
`Bounds`, `Mapping`, `Layout`, `Directory`, `Consistency`, `Security`, `Unsupported`,
`Modification` or `Reconstruction`. `Severity` is independent, so an `Unsupported` finding can be an
`Info` while a malformed header is an `Error`, and a `Modification` finding names unsafe edits
specifically.

`image.ValidateRebuild()` runs `Build`, reparses the produced bytes and validates them, which is the
check to use before accepting a transformation.

## Instrumentation

```cpp
wefe::Instrumenter instrumenter(image);

const wefe::Rva stub = instrumenter.EmitCode(wefe::Bytes{0xC3});
instrumenter.RegisterFunction(stub, stub + 1);
instrumenter.RegisterGuardCfFunction(stub);
instrumenter.ExportFunction("HookEntry", stub);
instrumenter.RedirectEntryPoint(stub);
```

`Instrumenter` also finds code caves, hooks functions in place, reserves IAT slots and registers
DIR64 relocations for pointers inside injected code. See
[instrumentation.md](instrumentation.md).

## Emitting machine code

`wefe::CodeWriter` covers the encodings needed for stubs and trampolines, and `wefe/x64.hpp` has the
ready made forms:

```cpp
wefe::CodeWriter code;
code.PushRax().MovRaxImm64(address).CallRax().PopRax().Ret();

wefe::Bytes jump = wefe::AbsoluteJump(targetVa);
wefe::Bytes near = wefe::RelativeJump(fromRva, toRva);
```

WEFE does not decode existing instructions. Anything that needs a length disassembler has to be
done by the caller before patching.

## Creating images

```cpp
wefe::ImageBuilder builder(wefe::Subsystem::WindowsCui);
builder.SetEntryPoint(0x1000);
builder.AddSection(".text", code, wefe::SectionCharacteristics::Code |
                                      wefe::SectionCharacteristics::Execute |
                                      wefe::SectionCharacteristics::Read);
builder.AddImport("KERNEL32.dll", wefe::BuilderImportSymbol{"ExitProcess", 0, 0, false});
builder.AddExport(wefe::BuilderExport{"Start", 0x1000, "", 1});
const wefe::Bytes image = builder.Build();
```

The builder produces a complete, loadable image. Tests use it so they do not need a compiler
toolchain or checked in binaries.

## Errors

```cpp
try {
    wefe::PeImage image = wefe::PeImage::FromFile("app.exe");
} catch (const wefe::Error& error) {
    std::printf("%s (%s)\n", error.what(), std::string(wefe::ToString(error.Code())).c_str());
}
```

`Error::Code()` returns a `wefe::ErrorCode`, `ToString` gives a stable name, and `Rva()` or
`Offset()` are filled in when the failure has a location.
