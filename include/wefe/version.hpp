#pragma once

#include <string_view>

#define WEFE_VERSION_MAJOR 1
#define WEFE_VERSION_MINOR 0
#define WEFE_VERSION_PATCH 0

namespace wefe {

inline constexpr std::string_view LibraryName = "WEFE";
inline constexpr std::string_view LibraryVersion = "1.0.0";
inline constexpr int VersionMajor = WEFE_VERSION_MAJOR;
inline constexpr int VersionMinor = WEFE_VERSION_MINOR;
inline constexpr int VersionPatch = WEFE_VERSION_PATCH;

inline constexpr int AbiVersion = 1;

} // namespace wefe
