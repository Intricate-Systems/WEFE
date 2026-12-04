# WEFE

WEFE reads, changes, rebuilds and checks PE32+ (AMD64) Windows images. It is a C++20 library with a
small C ABI, and it builds and runs on Windows, Linux and macOS because it never calls the Windows
API. It understands user mode executables and DLLs, kernel drivers, native images, boot components
and UEFI applications.

```text
amd64 user-mode image, 7 sections, image base 0x140000000, entry point 0x121fb0, subsystem windows-cui
```

The API is meant for tools: unpackers, analysers, instrumentation frameworks, patch builders and
anything that has to change a binary and still hand back a file Windows will load.

## What it does

* Reads the DOS and NT headers, every section, the overlay and all 16 data directories.
* Decodes imports, delay imports, bound imports, exports and forwarders, base relocations,
  resources, TLS, AMD64 unwind data, load configuration (guard CF/XFG tables, security cookie,
  EH continuations), debug entries including CodeView and POGO records, the certificate table,
  the Rich header and CLR metadata.
* Changes those structures: sections, imports, exports, resources, TLS callbacks, relocations,
  unwind records, guard CF entries, debug entries, certificates and bound imports.
* Rebuilds a loadable file. Directories that changed are republished in a new section, the overlay
  and certificate table are kept, and the checksum is recomputed when asked.
* Instruments existing code: finds code caves, injects sections, redirects the entry point, hooks
  functions, reserves IAT slots, registers unwind and guard data, and exports hook entry points.
* Validates images and reports what is wrong, with file offsets and RVAs for each finding.
* Ships a CLI, eleven C++ examples, a C example and a test suite that builds its own sample images.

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
| `WEFE_BUILD_TESTS` | `ON` when top level | build and register `wefe_tests` |
| `WEFE_BUILD_EXAMPLES` | `OFF` | build the example programs |
| `WEFE_BUILD_TOOLS` | `OFF` | build the `wefe` CLI |
| `WEFE_BUILD_FUZZERS` | `OFF` | build the libFuzzer harness (Clang only) |
| `WEFE_ENABLE_SANITIZERS` | `OFF` | build the library and tests with ASan and UBSan |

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
wefe delay      app.exe
wefe bound      app.exe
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

WEFE handles PE32+ images for AMD64. Other machines and 32-bit images are rejected with a typed
error rather than half-parsed. WEFE does not disassemble code: it moves bytes and keeps the
metadata in step, so anything that needs to understand instruction boundaries belongs in a
disassembler of your choice.

## License

MIT. See [LICENSE](LICENSE).
