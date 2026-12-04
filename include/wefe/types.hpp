#pragma once

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace wefe {

using Rva = std::uint32_t;
using FileOffset = std::uint64_t;
using Va = std::uint64_t;
using Bytes = std::vector<std::uint8_t>;

inline constexpr Rva InvalidRva = 0;

enum class DirectoryIndex : std::uint32_t {
    Export = 0,
    Import = 1,
    Resource = 2,
    Exception = 3,
    Security = 4,
    BaseRelocation = 5,
    Debug = 6,
    Architecture = 7,
    GlobalPointer = 8,
    Tls = 9,
    LoadConfig = 10,
    BoundImport = 11,
    ImportAddressTable = 12,
    DelayImport = 13,
    ClrRuntime = 14,
    Reserved = 15,
};

inline constexpr std::uint32_t DirectoryCount = 16;

[[nodiscard]] constexpr std::uint32_t DirectoryOrdinal(DirectoryIndex index) noexcept {
    return static_cast<std::uint32_t>(index);
}

[[nodiscard]] std::string_view ToString(DirectoryIndex index) noexcept;

enum class Machine : std::uint16_t {
    Unknown = 0x0000,
    I386 = 0x014C,
    R4000 = 0x0166,
    Arm = 0x01C0,
    Thumb = 0x01C2,
    ArmNt = 0x01C4,
    Ia64 = 0x0200,
    Amd64 = 0x8664,
    Arm64 = 0xAA64,
    Arm64Ec = 0xA641,
    Arm64X = 0xA64E,
    ChpeX86 = 0x3A64,
    RiscV64 = 0x5064,
    LoongArch64 = 0x6264,
};

[[nodiscard]] std::string_view ToString(Machine machine) noexcept;

enum class Subsystem : std::uint16_t {
    Unknown = 0,
    Native = 1,
    WindowsGui = 2,
    WindowsCui = 3,
    Os2Cui = 5,
    PosixCui = 7,
    NativeWindows = 8,
    WindowsCeGui = 9,
    EfiApplication = 10,
    EfiBootServiceDriver = 11,
    EfiRuntimeDriver = 12,
    EfiRom = 13,
    Xbox = 14,
    WindowsBootApplication = 16,
};

[[nodiscard]] std::string_view ToString(Subsystem subsystem) noexcept;

enum class ImageKind : std::uint8_t {
    Unknown,
    UserMode,
    KernelDriver,
    Uefi,
    Native,
    Boot,
};

[[nodiscard]] std::string_view ToString(ImageKind kind) noexcept;

enum class SectionCharacteristics : std::uint32_t {
    None = 0x00000000,
    Code = 0x00000020,
    InitializedData = 0x00000040,
    UninitializedData = 0x00000080,
    Info = 0x00000200,
    Remove = 0x00000800,
    Comdat = 0x00001000,
    NoDeferSpeculativeException = 0x00004000,
    GpRelative = 0x00008000,
    ExtendedRelocations = 0x01000000,
    Discardable = 0x02000000,
    NotCached = 0x04000000,
    NotPaged = 0x08000000,
    Shared = 0x10000000,
    Execute = 0x20000000,
    Read = 0x40000000,
    Write = 0x80000000,
};

[[nodiscard]] constexpr SectionCharacteristics operator|(SectionCharacteristics a, SectionCharacteristics b) noexcept {
    return static_cast<SectionCharacteristics>(static_cast<std::uint32_t>(a) | static_cast<std::uint32_t>(b));
}

[[nodiscard]] constexpr SectionCharacteristics operator&(SectionCharacteristics a, SectionCharacteristics b) noexcept {
    return static_cast<SectionCharacteristics>(static_cast<std::uint32_t>(a) & static_cast<std::uint32_t>(b));
}

constexpr SectionCharacteristics& operator|=(SectionCharacteristics& a, SectionCharacteristics b) noexcept {
    a = a | b;
    return a;
}

constexpr SectionCharacteristics& operator&=(SectionCharacteristics& a, SectionCharacteristics b) noexcept {
    a = a & b;
    return a;
}

[[nodiscard]] constexpr bool HasFlag(SectionCharacteristics value, SectionCharacteristics flag) noexcept {
    return (static_cast<std::uint32_t>(value) & static_cast<std::uint32_t>(flag)) != 0;
}

[[nodiscard]] constexpr std::uint32_t Raw(SectionCharacteristics value) noexcept {
    return static_cast<std::uint32_t>(value);
}

inline constexpr SectionCharacteristics DefaultCodeSection =
    SectionCharacteristics::Code | SectionCharacteristics::Execute | SectionCharacteristics::Read;
inline constexpr SectionCharacteristics DefaultDataSection =
    SectionCharacteristics::InitializedData | SectionCharacteristics::Read | SectionCharacteristics::Write;
inline constexpr SectionCharacteristics DefaultReadOnlyDataSection =
    SectionCharacteristics::InitializedData | SectionCharacteristics::Read;

[[nodiscard]] std::string ToString(SectionCharacteristics characteristics);

enum class FileCharacteristics : std::uint16_t {
    None = 0,
    RelocationsStripped = 0x0001,
    ExecutableImage = 0x0002,
    LineNumbersStripped = 0x0004,
    LocalSymbolsStripped = 0x0008,
    AggressiveWorkingSetTrim = 0x0010,
    LargeAddressAware = 0x0020,
    BytesReversedLow = 0x0080,
    Machine32Bit = 0x0100,
    DebugStripped = 0x0200,
    RemovableRunFromSwap = 0x0400,
    NetRunFromSwap = 0x0800,
    System = 0x1000,
    Dll = 0x2000,
    UpSystemOnly = 0x4000,
    BytesReversedHigh = 0x8000,
};

constexpr FileCharacteristics operator|(FileCharacteristics a, FileCharacteristics b) noexcept {
    return static_cast<FileCharacteristics>(static_cast<std::uint16_t>(a) | static_cast<std::uint16_t>(b));
}

[[nodiscard]] constexpr bool HasFlag(FileCharacteristics value, FileCharacteristics flag) noexcept {
    return (static_cast<std::uint16_t>(value) & static_cast<std::uint16_t>(flag)) != 0;
}

[[nodiscard]] std::string ToString(FileCharacteristics characteristics);

enum class DllCharacteristics : std::uint16_t {
    None = 0,
    HighEntropyVa = 0x0020,
    DynamicBase = 0x0040,
    ForceIntegrity = 0x0080,
    NxCompat = 0x0100,
    NoIsolation = 0x0200,
    NoSeh = 0x0400,
    NoBind = 0x0800,
    AppContainer = 0x1000,
    WdmDriver = 0x2000,
    GuardCf = 0x4000,
    TerminalServerAware = 0x8000,
};

constexpr DllCharacteristics operator|(DllCharacteristics a, DllCharacteristics b) noexcept {
    return static_cast<DllCharacteristics>(static_cast<std::uint16_t>(a) | static_cast<std::uint16_t>(b));
}

[[nodiscard]] constexpr bool HasFlag(DllCharacteristics value, DllCharacteristics flag) noexcept {
    return (static_cast<std::uint16_t>(value) & static_cast<std::uint16_t>(flag)) != 0;
}

[[nodiscard]] std::string ToString(DllCharacteristics characteristics);

enum class RelocationType : std::uint8_t {
    Absolute = 0,
    High = 1,
    Low = 2,
    HighLow = 3,
    HighAdj = 4,
    MipsJumpAddress = 5,
    ThumbMov32 = 7,
    MipsJumpAddress16 = 9,
    Dir64 = 10,
};

[[nodiscard]] std::string_view ToString(RelocationType type) noexcept;

enum class ResourceType : std::uint32_t {
    Cursor = 1,
    Bitmap = 2,
    Icon = 3,
    Menu = 4,
    Dialog = 5,
    StringTable = 6,
    FontDirectory = 7,
    Font = 8,
    Accelerator = 9,
    RawData = 10,
    MessageTable = 11,
    GroupCursor = 12,
    GroupIcon = 14,
    Version = 16,
    DialogInclude = 17,
    PlugAndPlay = 19,
    Vxd = 20,
    AnimatedCursor = 21,
    AnimatedIcon = 22,
    Html = 23,
    Manifest = 24,
};

[[nodiscard]] std::string_view ToString(ResourceType type) noexcept;

enum class DebugType : std::uint32_t {
    Unknown = 0,
    Coff = 1,
    CodeView = 2,
    FramePointerOmission = 3,
    Misc = 4,
    Exception = 5,
    Fixup = 6,
    OmapToSource = 7,
    OmapFromSource = 8,
    Borland = 9,
    Reserved10 = 10,
    Clsid = 11,
    VcFeature = 12,
    Pogo = 13,
    Iltcg = 14,
    Mpx = 15,
    Repro = 16,
    EmbeddedPortablePdb = 17,
    Spgo = 18,
    PdbChecksum = 19,
    ExtendedDllCharacteristics = 20,
};

[[nodiscard]] std::string_view ToString(DebugType type) noexcept;

enum class GuardFlags : std::uint32_t {
    None = 0,
    Instrumented = 0x00000100,
    WriteIntegrityChecks = 0x00000200,
    CfInstrumented = 0x00000400,
    CfwInstrumented = 0x00000800,
    CfFunctionTablePresent = 0x00001000,
    SecurityCookieUnused = 0x00002000,
    ProtectDelayLoadIat = 0x00004000,
    DelayLoadIatSection = 0x00008000,
    ExportSuppressionInfoPresent = 0x00010000,
    CfEnableExportSuppression = 0x00020000,
    CfFunctionTableSorted = 0x00040000,
    GuardCfCheckFunctionPointerPresent = 0x00080000,
    GuardCfDispatchFunctionPointerPresent = 0x00100000,
    GuardRfEnable = 0x00200000,
    GuardRfStrict = 0x00400000,
    GuardRfIgnoreSectionList = 0x00800000,
    GuardCfFunctionTableAligned = 0x01000000,
    XfgEnable = 0x02000000,
    XfgStrict = 0x04000000,
    XfgTableDispatchEnable = 0x08000000,
    GuardEhContinuationTablePresent = 0x10000000,
    GuardXfgTableDispatchPresent = 0x20000000,
    CfwFailFast = 0x40000000,
    UserSuppliedSectionListPresent = 0x80000000,
};

[[nodiscard]] constexpr std::uint32_t Raw(GuardFlags value) noexcept {
    return static_cast<std::uint32_t>(value);
}

[[nodiscard]] constexpr bool HasFlag(std::uint32_t value, GuardFlags flag) noexcept {
    return (value & Raw(flag)) != 0;
}

} // namespace wefe
