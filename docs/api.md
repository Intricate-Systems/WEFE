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
image.Optional();                // PE32+ optional header
image.Rich();                    // Rich header
image.Sections();                // const std::vector<Section>&
image.FindSection(".text");      // Section* or nullptr
image.FindSectionByRva(rva);
image.Directory(wefe::DirectoryIndex::Import);
image.DirectoryStateOf(wefe::DirectoryIndex::Tls);
image.Summary();
```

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
| `Exceptions()` | `ExceptionDirectory` | runtime functions, `UnwindFor`, `AddLeafFunction`, `AddFunction` |
| `LoadConfig()` | `LoadConfigDirectory` | guard tables, security cookie, `TrailingBytes` |
| `Debug()` | `DebugDirectory` | CodeView, POGO, `Add`, `Remove` |
| `CertificatesTable()` | `Certificates` | `WIN_CERTIFICATE` chain, `Add`, `Remove`, `Clear` |
| `Clr()` | `ClrRuntime` | header, streams, table row counts, heaps, module name |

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
rows, so they pair with a metadata reader of your own.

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
