#pragma once

#include <cstdint>
#include <filesystem>
#include <string>
#include <string_view>
#include <vector>

#include "wefe/headers.hpp"
#include "wefe/types.hpp"

namespace wefe {

class ClrRuntime;
class PeImage;

// Charset stored in ImplMap.MappingFlags (ECMA-335 II.23.1.12).
enum class PInvokeCharSet : std::uint8_t {
    NotSpec = 0x00,
    Ansi = 0x02,
    Unicode = 0x04,
    Auto = 0x06,
};

// Unmanaged calling convention stored in ImplMap.MappingFlags.
enum class PInvokeCallingConvention : std::uint8_t {
    NotSpec = 0x00,
    Winapi = 0x01,
    Cdecl = 0x02,
    Stdcall = 0x03,
    Thiscall = 0x04,
    Fastcall = 0x05,
    Unknown = 0xFF,
};

enum class PInvokeSeverity : std::uint8_t {
    Info,
    Warning,
    Error,
};

// Process architecture the managed assembly targets. AnyCpu means the assembly is IL-only and is
// not pinned to 32-bit, so a native module of either width can be the right one for some process.
enum class PInvokeTargetArch : std::uint8_t {
    AnyCpu,
    X86,
    X64,
    Arm64,
    Unknown,
};

[[nodiscard]] std::string_view ToString(PInvokeSeverity severity) noexcept;
[[nodiscard]] std::string_view ToString(PInvokeCharSet charset) noexcept;
[[nodiscard]] std::string_view ToString(PInvokeCallingConvention convention) noexcept;
[[nodiscard]] std::string_view ToString(PInvokeTargetArch arch) noexcept;

// One row of the ImplMap table joined with its MethodDef, ModuleRef and declaring TypeDef.
struct PInvokeDeclaration {
    std::string ManagedType;
    std::string ManagedMethod;
    std::string Module;
    std::string EntryPoint;
    std::uint32_t MappingFlags = 0;
    PInvokeCallingConvention CallingConvention = PInvokeCallingConvention::NotSpec;
    PInvokeCharSet CharSet = PInvokeCharSet::NotSpec;
    bool NoMangle = false;
    bool SupportsLastError = false;
    bool ByOrdinal = false;
    std::uint32_t Ordinal = 0;
    std::uint32_t ParameterCount = 0;
    std::string ReturnType;
    std::vector<std::string> ParameterTypes;
    bool SignatureValid = false;
    std::string SignatureError;
};

// A native module referenced by at least one declaration, resolved from the search directories.
struct PInvokeNativeModule {
    std::string Name;
    std::string Path;
    bool Found = false;
    bool Parsed = false;
    Machine MachineType = Machine::Unknown;
    std::string Error;
};

// One declaration after export lookup.
struct PInvokeBinding {
    PInvokeDeclaration Declaration;
    bool Resolved = false;
    bool ByOrdinal = false;
    std::string ResolvedExport;
    bool Forwarded = false;
    std::string ForwarderTarget;
    bool ArchitectureCompatible = true;
    std::string ModulePath;
    std::string Note;
};

struct PInvokeIssue {
    std::string Code;
    PInvokeSeverity Severity = PInvokeSeverity::Error;
    std::string Message;
    std::string Module;
    std::string ManagedMethod;
};

struct PInvokeAuditOptions {
    // Directories searched in order for the native modules named by DllImport/LibraryImport.
    std::vector<std::filesystem::path> SearchDirectories;
    // Follow one level of export forwarders (KERNELBASE.Sleep, api-ms-win-...!Foo) to check the
    // target module when it is available in the search directories.
    bool FollowForwarders = true;
    // Report a declaration as incompatible when its native module cannot load in the assembly's
    // target process architecture.
    bool CheckArchitecture = true;
};

struct PInvokeReport {
    PInvokeTargetArch TargetArchitecture = PInvokeTargetArch::Unknown;
    std::vector<PInvokeDeclaration> Declarations;
    std::vector<PInvokeBinding> Bindings;
    std::vector<PInvokeNativeModule> Modules;
    std::vector<PInvokeIssue> Issues;

    [[nodiscard]] std::size_t ErrorCount() const noexcept;
    [[nodiscard]] std::size_t WarningCount() const noexcept;
    [[nodiscard]] bool Ok() const noexcept { return ErrorCount() == 0; }
};

// Reads every ImplMap row and resolves its managed method, declaring type and signature. A field
// forward (MemberForwarded pointing at a Field) is skipped because it is not a P/Invoke call.
[[nodiscard]] std::vector<PInvokeDeclaration> ReadPInvokeDeclarations(const ClrRuntime& clr);

// Resolves every declaration against the native modules in options.SearchDirectories. The audit is
// read-only and never loads a DLL: exports are parsed from the file image.
[[nodiscard]] PInvokeReport AuditPInvokes(const PeImage& assembly,
                                          const PInvokeAuditOptions& options = {});

} // namespace wefe
