add_executable(wefe_fuzz_load fuzz_load.cpp)
target_link_libraries(wefe_fuzz_load PRIVATE WEFE::wefe)
set_target_properties(wefe_fuzz_load PROPERTIES CXX_STANDARD 20 CXX_STANDARD_REQUIRED ON)

if(MSVC)
    # clang-cl drives lld-link itself when it links, so CMake's direct lld-link invocation never
    # translates -fsanitize=fuzzer. Instrument the library for coverage and link the compiler-rt
    # runtime by path instead. The runtime is built against the static CRT, which the top-level
    # fuzzer configuration selects.
    target_compile_options(wefe PRIVATE -fsanitize=fuzzer-no-link)
    target_compile_options(wefe_fuzz_load PRIVATE -fsanitize=fuzzer)

    execute_process(
        COMMAND "${CMAKE_CXX_COMPILER}" -print-resource-dir
        OUTPUT_VARIABLE WEFE_CLANG_RESOURCE_DIR
        OUTPUT_STRIP_TRAILING_WHITESPACE
        ERROR_QUIET)
    file(TO_CMAKE_PATH "${WEFE_CLANG_RESOURCE_DIR}" WEFE_CLANG_RESOURCE_DIR)
    set(WEFE_FUZZER_RUNTIME
        "${WEFE_CLANG_RESOURCE_DIR}/lib/windows/clang_rt.fuzzer-x86_64.lib")
    if(NOT EXISTS "${WEFE_FUZZER_RUNTIME}")
        message(FATAL_ERROR
            "libFuzzer runtime not found at ${WEFE_FUZZER_RUNTIME}; install compiler-rt for Clang")
    endif()
    target_link_libraries(wefe_fuzz_load PRIVATE "${WEFE_FUZZER_RUNTIME}")
    target_link_options(wefe_fuzz_load PRIVATE "/WHOLEARCHIVE:${WEFE_FUZZER_RUNTIME}")
else()
    target_compile_options(wefe PRIVATE -fsanitize=fuzzer-no-link)
    target_compile_options(wefe_fuzz_load PRIVATE -fsanitize=fuzzer,address,undefined)
    target_link_options(wefe_fuzz_load PRIVATE -fsanitize=fuzzer,address,undefined)
endif()
