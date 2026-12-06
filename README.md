# WEFE

WEFE reads PE32 and PE32+ Windows images, and changes, rebuilds and checks PE32+ (AMD64) images. It
is a C++20 library with a small C ABI, and it builds and runs on Windows, Linux and macOS because it
never calls the Windows API. It understands user mode executables and DLLs, kernel drivers, native images, boot components
and UEFI applications.

```text
amd64 user-mode image, 7 sections, image base 0x140000000, entry point 0x121fb0, subsystem windows-cui
```

The API is meant for tools: unpackers, analysers, instrumentation frameworks, patch builders and
anything that has to change a binary and still hand back a file Windows will load.

## What it does

* Reads the DOS and NT headers, every section, the overlay and all 16 data directories.
* Decodes imports, delay imports, bound imports, exports and forwarders, base relocations,
  resources, TLS, AMD64 unwind data (including chained records, scope tables and fully decoded
  MSVC FuncInfo records with unwind maps, try blocks, catch handlers and IP-to-state maps), load configuration (guard CF/XFG tables, address-taken IAT, long-jump targets, EH
  continuations, SAFESEH metadata, security cookie, enclave configuration, volatile metadata and
  dynamic value relocations), debug entries including CodeView and POGO records, the certificate
  table with full Authenticode verification (digest, RSA signature and certificate chain), the Rich
  header, CLR metadata tables and COFF symbols and strings.
* Changes those structures: sections, imports, exports, resources, TLS callbacks, relocations,
  unwind records, guard CF and related tables, SAFESEH entries, debug entries, certificates, CLR
  metadata table rows and heaps, and bound imports. Edits made inside an `ImageTransaction` roll
  back cleanly when they do not work out.
* Audits P/Invoke contracts: reads every `ImplMap` row, decodes the managed signature, resolves the
  native module and checks the export name, ordinal, the whole forwarder chain and process
  architecture. The search path follows the target process, so an x86 assembly is checked against
  the SysWOW64 kernel32 instead of the 64-bit System32 one. Value types used in signatures are laid
  out the way the CLR does and fields the native side will not match are reported. It reads AnyCPU
  and x86 managed assemblies as well as 64-bit ones.
* Rebuilds a loadable file. Directories that changed are republished in a new section, the overlay
  and certificate table are kept, the checksum is recomputed when asked, and unmodified gaps and
  padding are copied through. `ValidateRebuild()` serializes, reparses and validates the result.
* Instruments existing code: finds code caves, injects sections, redirects the entry point, hooks
  functions, reserves IAT slots, registers unwind and guard data, and exports hook entry points.
* Validates images and reports what is wrong, with file offsets and RVAs for each finding.
* Converts a file to mapped-image layout and parses mapped images back.
* Ships a CLI, twelve C++ examples, a C example and a test suite that builds its own sample images.

## Layout

```text
include/wefe/   public headers, plus capi.h for the C ABI
src/            implementation, one file per subsystem
tests/          test suite with synthetic samples made by ImageBuilder
examples/       small programs for each inspection and modification feature
tools/          the wefe command line tool
fuzz/           libFuzzer harness for the parser
docs/           guides for the API, the format, instrumentation and reconstruction
```

## Building

You need CMake 3.20 or newer and a C++20 compiler. There are no external dependencies.

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build
ctest --test-dir build --output-on-failure
```

Options:

| Option | Default | Meaning |
| --- | --- | --- |
| `WEFE_BUILD_SHARED` | `OFF` | build the library as a shared library |
| `WEFE_BUILD_TESTS` | `ON` | build and register `wefe_tests` |
| `WEFE_BUILD_EXAMPLES` | `ON` | build the example programs |
| `WEFE_BUILD_TOOLS` | `ON` | build the `wefe` CLI |
| `WEFE_BUILD_FUZZERS` | `OFF` | build the libFuzzer harness (Clang only) |
| `WEFE_ENABLE_SANITIZERS` | `OFF` | build the library and tests with ASan and UBSan |

## Fuzzing

`WEFE_BUILD_FUZZERS` builds a coverage-guided libFuzzer harness for the parser. It is not part of
the normal build and the library does not depend on it. The configuration instruments the library
with `-fsanitize=fuzzer-no-link` and the harness with `-fsanitize=fuzzer`. On Windows, clang-cl links
the compiler-rt runtime by path and the fuzzer configuration selects the static CRT the runtime was
built against, so no normal build setting changes. LLVM's compiler-rt must be installed.

```sh
cmake -S . -B build-fuzz -G Ninja -DCMAKE_C_COMPILER=clang-cl -DCMAKE_CXX_COMPILER=clang-cl \
      -DWEFE_BUILD_FUZZERS=ON -DWEFE_BUILD_TESTS=OFF
cmake --build build-fuzz --target wefe_fuzz_load
build-fuzz/fuzz/wefe_fuzz_load.exe -max_total_time=60 fuzz/corpus
```

The seed corpus is committed under `fuzz/corpus`; `fuzz/generate_corpus.cpp` regenerates it and
`fuzz/README.md` describes the full workflow.

On Linux and macOS with upstream Clang the harness builds with ASan and UBSan enabled. The
deterministic mutational fuzzer in the test suite (`wefe_tests fuzz`) remains available for
toolchains without libFuzzer support.

Installing exports a CMake package:

```sh
cmake --install build --prefix /some/prefix
# find_package(WEFE CONFIG REQUIRED)
# target_link_libraries(app PRIVATE WEFE::wefe)
```

## Using the library

```cpp
#include "wefe/wefe.hpp"

wefe::PeImage image = wefe::PeImage::FromFile("app.exe");

for (const wefe::ImportLibrary& library : image.ImportDirectory().Libraries()) {
    for (const wefe::ImportSymbol& symbol : library.Symbols) {
        std::printf("%s!%s\n", library.Name.c_str(), symbol.Name.c_str());
    }
}

wefe::Instrumenter instrumenter(image);
const wefe::Rva hook = instrumenter.EmitCode(wefe::Bytes{0x31, 0xC0, 0xC3}); // xor eax, eax; ret
instrumenter.RegisterFunction(hook, hook + 3);
instrumenter.RedirectEntryPoint(hook);

wefe::WriteOptions options;
options.RecomputeChecksum = true;
image.SaveToFile("app.instrumented.exe", options);
```

Errors come back as `wefe::Error`, which carries an error code, a message and, when it makes
sense, the RVA or file offset that caused it. A damaged directory never aborts the process. It is
marked, its warning is kept, and validation reports it.

The C ABI uses opaque handles and the same error model:

```c
wefe_image* image = NULL;
wefe_error* error = NULL;
if (wefe_image_open("app.exe", &image, &error) != WEFE_OK) {
    fprintf(stderr, "%s\n", wefe_error_message(error));
    wefe_error_free(error);
}
```

## CLI

```sh
wefe info       app.exe
wefe sections   app.exe
wefe imports    app.exe
wefe exports    app.exe
wefe relocs     app.exe
wefe resources  app.exe
wefe tls        app.exe
wefe unwind     app.exe 0x1000
wefe loadconfig app.exe
wefe debug      app.exe
wefe certs      app.exe
wefe clr        app.exe
wefe pinvoke    app.dll --native-dir ./libs
wefe delay      app.exe
wefe bound      app.exe
wefe coff       app.exe
wefe validate   app.exe
```

## Documentation

* [docs/architecture.md](docs/architecture.md): how the pieces fit together.
* [docs/api.md](docs/api.md): walking through the C++ API.
* [docs/capi.md](docs/capi.md): the C ABI and who owns what.
* [docs/format.md](docs/format.md): the structures WEFE reads and writes.
* [docs/instrumentation.md](docs/instrumentation.md): injection, hooks and the rules that apply.
* [docs/reconstruction.md](docs/reconstruction.md): layout, metadata sections and preservation.
* [docs/validation.md](docs/validation.md): diagnostics and what they mean.

## Scope

WEFE reads PE32 and PE32+ images. PE32 input (including AnyCPU and x86 managed assemblies) is
read-only: the parser, CLR metadata reader and P/Invoke audit accept it, while `Serialize` and the
writer reject it with `UnsupportedFormat`. PE32+ images for AMD64 are read, edited and written.
Images for other machines are parsed with a warning but are not written. The P/Invoke audit checks
metadata, module resolution, export names and ordinals, the full forwarder chain, process
architecture and the CLR field layout of value types used in signatures. It reads field layout from
metadata and does not model per-field `MarshalAs` or `StructLayout` marshalling attributes, so a
struct with explicitly marshalled fields is reported from its metadata layout alone. WEFE does not
disassemble code: it moves
bytes and keeps the metadata in step, so anything that needs to understand instruction boundaries
belongs in a disassembler of your choice. Authenticode verification covers the digest binding, the
RSA PKCS#1 v1.5 signature over the authenticated attributes and the certificate chain up to a
self-signed root. WEFE ships no trust store: root trust is reported only for anchors the caller
supplies. Timestamp countersignatures are reported but their authority signature is not validated,
and SHA-384/SHA-512 signatures are reported as unsupported instead of being accepted.

## License

MIT. See [LICENSE](LICENSE).
