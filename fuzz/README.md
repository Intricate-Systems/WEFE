# Fuzzing WEFE

`fuzz_load.cpp` feeds arbitrary buffers through `PeImage::FromBytes`, the directory parsers,
reconstruction and validation. The target never writes files.

## Build

libFuzzer needs Clang:

```
cmake -S . -B build-fuzz -G Ninja -DCMAKE_BUILD_TYPE=RelWithDebInfo \
      -DCMAKE_C_COMPILER=clang-cl -DCMAKE_CXX_COMPILER=clang-cl \
      -DWEFE_BUILD_FUZZERS=ON -DWEFE_BUILD_TESTS=OFF -DWEFE_BUILD_EXAMPLES=OFF \
      -DWEFE_BUILD_TOOLS=OFF
cmake --build build-fuzz
```

## Corpus

`corpus/` holds the committed seed images: a console executable, a DLL, a driver, a UEFI
application and damaged headers. Regenerate them with `generate_corpus.cpp`, built against a normal
library build (the fuzzer configuration instruments the library and cannot link the generator):

```
clang-cl /nologo /std:c++20 /MD /EHsc /Iinclude fuzz/generate_corpus.cpp build/wefe.lib \
         /Fefuzz/generate_corpus.exe
fuzz/generate_corpus.exe fuzz/corpus
```

## Run

```
mkdir -p fuzz/findings
build-fuzz/fuzz/wefe_fuzz_load.exe -max_total_time=300 -rss_limit_mb=0 \
    -malloc_limit_mb=2048 -artifact_prefix=fuzz/findings/ fuzz/corpus
```

On Windows the libFuzzer runtime accounts its reserved sanitizer memory as resident, so the
process reports several gigabytes before the first input is executed; `-rss_limit_mb=0` disables
that check and `-malloc_limit_mb` still bounds a single allocation. The committed seeds parse in
about 5 MB, and a deterministic 20,000-input mutation loop stays at that level.

Any crash writes an artifact into `fuzz/findings/`. `build-fuzz/` and `fuzz/findings/` are ignored
by Git.
