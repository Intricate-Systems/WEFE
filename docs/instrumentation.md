# Instrumentation

`wefe::Instrumenter` handles the structural side of patching a binary: sections, imports, unwind
records, guard CF entries and exports. You decide what code to run and where it goes. WEFE makes
sure the image still describes itself correctly afterwards.

## The basic loop

```cpp
wefe::PeImage image = wefe::PeImage::FromFile("target.exe");
wefe::Instrumenter instrumenter(image);

// Emit the payload. The RVA is reserved now, so it can be referenced from other code.
const wefe::Rva stub = instrumenter.EmitCode(
    wefe::Bytes{0x48, 0x31, 0xC0, 0xC3}); // xor rax, rax; ret

// Tell the image that this RVA is a real function.
instrumenter.RegisterFunction(stub, stub + 4);
instrumenter.RegisterGuardCfFunction(stub);

// Send execution there when the image starts.
instrumenter.RedirectEntryPoint(stub);

image.SaveToFile("target.instrumented.exe", {});
```

`EmitCode` creates the injection section (`.wefeinj`) on first use and appends with the requested
alignment. The returned RVA does not change when the file is written, because the section keeps its
virtual address.

## Redirecting the entry point

```cpp
const wefe::Rva trampoline = instrumenter.RedirectEntryPoint(hookRva);
```

This is a two part operation. WEFE emits a trampoline at the end of the injection section that
jumps to the original entry point, registers the DIR64 relocation that the absolute jump needs, and
then points `AddressOfEntryPoint` at your target. Your code gets control first and can call the
returned trampoline RVA to run the original entry point when it is done.

The trampoline is a `mov rax, imm64 ; jmp rax` sequence, which works at any distance. If the image
has no entry point the call records a warning and returns 0 instead of installing anything.

## Hooking a function

```cpp
const wefe::Rva site = instrumenter.HookFunction(targetRva, hookRva);
```

`HookFunction` writes a 5-byte near jump at `targetRva` and returns the RVA it patched. That is all
it does: it does not build a trampoline for the original bytes, because doing that safely requires
knowing where the overwritten instructions end.

The site must hold at least five bytes that are safe to replace. When fewer than five bytes remain
in the section the call records a warning in `Notes()` and returns 0 rather than cutting an
instruction in half. If you need to call the original function, copy the displaced bytes into your
own trampoline first and jump back after them.

## Finding space

```cpp
if (std::optional<wefe::CodeCave> cave = instrumenter.FindCodeCave(64, 16)) {
    instrumenter.Patch(cave->Address, code);
}
```

`FindCodeCave` scans executable sections for a run of `0x00`, `0xCC` or `0x90` bytes at the
requested alignment. The result gives you the RVA, the requested size and the section name. Treat
it as a hint: a cave is only usable if the loader never writes over it and execution never falls
into it.

## New imports

```cpp
const wefe::Rva iatSlot = instrumenter.ImportSlot("USER32.dll", "MessageBoxA");
```

The slot holds the resolved address once the loader has run, so code can do
`mov rax, [rip+disp] ; call rax` using the returned RVA. The import is added through a fresh
descriptor with its own ILT and IAT, which leaves existing thunks untouched.

## Unwind data

Every non-leaf function in an AMD64 image needs an unwind record, and injected code is no exception.
The simplest case is a leaf function:

```cpp
instrumenter.RegisterFunction(begin, end);
```

For a function with a prolog that pushes registers, build the record from the pushes:

```cpp
const wefe::Bytes info = wefe::ExceptionDirectory::PushUnwindInfo({{4, 5}, {1, 3}}, 5);
instrumenter.RegisterFunction(begin, end, info);
```

For anything more involved, synthesize the `UNWIND_INFO` bytes yourself and pass them in. WEFE
appends the record to the rebuilt exception directory and patches its RVA. Records are serialized
in ascending begin address order, which is what the loader's binary search expects.

## Guard CF and exports

```cpp
instrumenter.RegisterGuardCfFunction(stub);
instrumenter.ExportFunction("WefeHook", stub);
```

Guard CF registration adds the RVA to the load configuration function table and keeps the table
sorted. If the image already uses multi-byte table entries (the stride comes from `GuardFlags`),
the new entry gets a zero flag field and the existing flags are preserved. Exporting the stub makes
it reachable from other modules and it appears in the export directory like any normal export.

Injected code that is a real function needs unwind data, as shown above. If the stub also appears
in the EH continuation table it has to be registered through `LoadConfigDirectory` directly; the
instrumenter does not guess continuation semantics for you.

## Notes and warnings

```cpp
for (const std::string& note : instrumenter.Notes().Notes) {
    std::printf("note: %s\n", note.c_str());
}
for (const std::string& warning : instrumenter.Notes().Warnings) {
    std::printf("warning: %s\n", warning.c_str());
}
```

The instrumenter also notes the environment it is working in: drivers get a reminder about IRQL and
imported routines, UEFI images get a note about boot services. `CheckConsistency()` returns the
problems that would make the write ambiguous, for example an entry point outside every section, a
writable and executable section, or a relocation whose target is not mapped.

## What WEFE does not do

WEFE does not disassemble or assemble arbitrary code. It has no instruction length decoder, so it
cannot relocate the bytes it overwrites, and it cannot find instruction boundaries for you. The
`CodeWriter` class covers the common stub encodings, and `wefe/x64.hpp` covers jumps. Everything
past that is up to the caller, which keeps this library honest about what it can guarantee.
