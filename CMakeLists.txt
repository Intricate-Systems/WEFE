cmake_minimum_required(VERSION 3.20)

project(WEFE
    VERSION 1.0.0
    DESCRIPTION "Windows Executable Format Explorer - PE32/PE32+ binary engineering and instrumentation"
    HOMEPAGE_URL "https://github.com/Intricate-Systems/WEFE"
    LANGUAGES C CXX)

include(GNUInstallDirs)
include(CMakePackageConfigHelpers)

option(WEFE_BUILD_TESTS "Build the WEFE test suite" ON)
option(WEFE_BUILD_EXAMPLES "Build the WEFE examples" ON)
option(WEFE_BUILD_TOOLS "Build the wefe command-line tool" ON)
option(WEFE_BUILD_FUZZERS "Build libFuzzer targets (Clang only)" OFF)
option(WEFE_BUILD_SHARED "Build WEFE as a shared library" OFF)
option(WEFE_WARNINGS_AS_ERRORS "Treat compiler warnings as errors" OFF)
option(WEFE_ENABLE_SANITIZERS "Enable ASan/UBSan for supported toolchains" OFF)

# The compiler-rt libFuzzer runtime shipped with LLVM on Windows is built against the static
# MSVC runtime. Match it for fuzzer configurations only; normal builds keep the toolchain default.
if(WEFE_BUILD_FUZZERS AND MSVC)
    set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
endif()

set(WEFE_SOURCES
    src/error.cpp
    src/types.cpp
    src/text.cpp
    src/byteio.cpp
    src/hash.cpp
    src/directories.cpp
    src/coff.cpp
    src/headers.cpp
    src/section.cpp
    src/image.cpp
    src/exports.cpp
    src/imports.cpp
    src/relocations.cpp
    src/resources.cpp
    src/tls.cpp
    src/exceptions.cpp
    src/loadconfig.cpp
    src/debug.cpp
    src/certificates.cpp
    src/authenticode.cpp
    src/clr.cpp
    src/pinvoke.cpp
    src/writer.cpp
    src/validation.cpp
    src/instrumentation.cpp
    src/x64.cpp
    src/builder.cpp
    src/capi.cpp)

set(WEFE_PUBLIC_HEADERS
    include/wefe/version.hpp
    include/wefe/error.hpp
    include/wefe/types.hpp
    include/wefe/limits.hpp
    include/wefe/text.hpp
    include/wefe/byteio.hpp
    include/wefe/hash.hpp
    include/wefe/headers.hpp
    include/wefe/section.hpp
    include/wefe/directories.hpp
    include/wefe/coff.hpp
    include/wefe/image.hpp
    include/wefe/exports.hpp
    include/wefe/imports.hpp
    include/wefe/relocations.hpp
    include/wefe/resources.hpp
    include/wefe/tls.hpp
    include/wefe/exceptions.hpp
    include/wefe/loadconfig.hpp
    include/wefe/debug.hpp
    include/wefe/certificates.hpp
    include/wefe/authenticode.hpp
    include/wefe/clr.hpp
    include/wefe/pinvoke.hpp
    include/wefe/transaction.hpp
    include/wefe/x64.hpp
    include/wefe/instrumentation.hpp
    include/wefe/builder.hpp
    include/wefe/writer.hpp
    include/wefe/validation.hpp
    include/wefe/wefe.hpp
    include/wefe/capi.h)

if(WEFE_BUILD_SHARED)
    add_library(wefe SHARED ${WEFE_SOURCES} ${WEFE_PUBLIC_HEADERS})
    target_compile_definitions(wefe PUBLIC WEFE_SHARED)
    target_compile_definitions(wefe PRIVATE WEFE_BUILDING_LIBRARY)
else()
    add_library(wefe STATIC ${WEFE_SOURCES} ${WEFE_PUBLIC_HEADERS})
endif()

add_library(WEFE::wefe ALIAS wefe)

set_target_properties(wefe PROPERTIES
    CXX_STANDARD 20
    CXX_STANDARD_REQUIRED ON
    CXX_EXTENSIONS OFF
    C_STANDARD 11
    C_STANDARD_REQUIRED ON
    POSITION_INDEPENDENT_CODE ON
    EXPORT_NAME wefe
    DEBUG_POSTFIX "d")

target_include_directories(wefe
    PUBLIC
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
        $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>
    PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/src)

target_compile_definitions(wefe PRIVATE WEFE_VERSION_STRING="${PROJECT_VERSION}")

if(MSVC)
    target_compile_options(wefe PRIVATE /W4 /permissive- /Zc:__cplusplus /utf-8)
    if(WEFE_WARNINGS_AS_ERRORS)
        target_compile_options(wefe PRIVATE /WX)
    endif()
    target_compile_options(wefe PUBLIC /Zc:__cplusplus)
else()
    target_compile_options(wefe PRIVATE -Wall -Wextra -Wpedantic -Wshadow -Wconversion -Wsign-conversion)
    if(WEFE_WARNINGS_AS_ERRORS)
        target_compile_options(wefe PRIVATE -Werror)
    endif()
endif()

if(WEFE_ENABLE_SANITIZERS)
    if(MSVC)
        target_compile_options(wefe PUBLIC /fsanitize=address)
    else()
        target_compile_options(wefe PUBLIC -fsanitize=address,undefined -fno-omit-frame-pointer)
        target_link_options(wefe PUBLIC -fsanitize=address,undefined)
    endif()
endif()

if(WEFE_BUILD_TESTS)
    enable_testing()
    add_subdirectory(tests)
endif()

if(WEFE_BUILD_EXAMPLES)
    add_subdirectory(examples)
endif()

if(WEFE_BUILD_TOOLS)
    add_subdirectory(tools)
endif()

if(WEFE_BUILD_FUZZERS)
    if(NOT CMAKE_CXX_COMPILER_ID MATCHES "Clang")
        message(FATAL_ERROR "WEFE_BUILD_FUZZERS requires Clang with libFuzzer support")
    endif()
    add_subdirectory(fuzz)
endif()

install(TARGETS wefe
    EXPORT WEFETargets
    RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
    LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
    ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
    INCLUDES DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})

install(DIRECTORY include/wefe DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})

install(EXPORT WEFETargets
    FILE WEFETargets.cmake
    NAMESPACE WEFE::
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/WEFE)

configure_package_config_file(
    ${CMAKE_CURRENT_SOURCE_DIR}/cmake/WEFEConfig.cmake.in
    ${CMAKE_CURRENT_BINARY_DIR}/WEFEConfig.cmake
    INSTALL_DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/WEFE)

write_basic_package_version_file(
    ${CMAKE_CURRENT_BINARY_DIR}/WEFEConfigVersion.cmake
    VERSION ${PROJECT_VERSION}
    COMPATIBILITY SameMajorVersion)

install(FILES
    ${CMAKE_CURRENT_BINARY_DIR}/WEFEConfig.cmake
    ${CMAKE_CURRENT_BINARY_DIR}/WEFEConfigVersion.cmake
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/WEFE)
