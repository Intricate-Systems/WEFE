#pragma once

#include <cstddef>

namespace wefe::limits {

inline constexpr std::size_t MaxSections = 4096;
inline constexpr std::size_t MaxDirectoryEntries = 65536;
inline constexpr std::size_t MaxExportSymbols = 262144;
inline constexpr std::size_t MaxImportLibraries = 16384;
inline constexpr std::size_t MaxImportSymbolsPerLibrary = 65536;
inline constexpr std::size_t MaxRelocationBlocks = 262144;
inline constexpr std::size_t MaxRelocationEntries = 4194304;
inline constexpr std::size_t MaxResourceEntries = 262144;
inline constexpr std::size_t MaxResourceDepth = 8;
inline constexpr std::size_t MaxDebugEntries = 4096;
inline constexpr std::size_t MaxRuntimeFunctions = 1048576;
inline constexpr std::size_t MaxUnwindCodes = 256;
inline constexpr std::size_t MaxTlsCallbacks = 16384;
inline constexpr std::size_t MaxCertificates = 4096;
inline constexpr std::size_t MaxStringLength = 65535;
inline constexpr std::size_t MaxImageSize = 1ull << 32;
inline constexpr std::size_t MaxGenericElements = 262144;

} // namespace wefe::limits
