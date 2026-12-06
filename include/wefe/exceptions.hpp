#pragma once

#include <array>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include "wefe/directories.hpp"
#include "wefe/types.hpp"

namespace wefe {

class PeImage;

struct RuntimeFunction {
    Rva BeginAddress = 0;
    Rva EndAddress = 0;
    Rva UnwindInfoAddress = 0;

    friend bool operator==(const RuntimeFunction&, const RuntimeFunction&) = default;
};

enum class UnwindOpcode : std::uint8_t {
    PushNonVolatile = 0,
    AllocateLarge = 1,
    AllocateSmall = 2,
    SetFramePointer = 3,
    SaveNonVolatile = 4,
    SaveNonVolatileFar = 5,
    Epilog = 6,
    SpareCode = 7,
    SaveXmm128 = 8,
    SaveXmm128Far = 9,
    PushMachineFrame = 10,
};

[[nodiscard]] std::string_view ToString(UnwindOpcode opcode) noexcept;

struct UnwindCode {
    std::uint8_t CodeOffset = 0;
    UnwindOpcode Opcode = UnwindOpcode::PushNonVolatile;
    std::uint8_t OpInfo = 0;
    std::uint32_t Extra = 0;
};

struct ScopeTableEntry {
    std::uint32_t BeginAddress = 0;
    std::uint32_t EndAddress = 0;
    std::uint32_t HandlerAddress = 0;
    std::uint32_t JumpTarget = 0;
};

enum class UnwindFlags : std::uint8_t {
    None = 0,
    ExceptionHandler = 0x1,
    TerminationHandler = 0x2,
    ChainInfo = 0x4,
};

// The language-specific data that follows an exception handler address. The AMD64 ABI leaves its
// contents to the handler, so WEFE recognises the two shapes that are documented and preserves
// everything else byte for byte.
enum class HandlerDataKind : std::uint8_t {
    None,
    CScopeTable,
    MsvcFuncInfo,
    Opaque,
};

[[nodiscard]] std::string_view ToString(HandlerDataKind kind) noexcept;

[[nodiscard]] constexpr bool HasFlag(UnwindFlags value, UnwindFlags flag) noexcept {
    return (static_cast<std::uint8_t>(value) & static_cast<std::uint8_t>(flag)) != 0;
}

// Decoded MSVC C++ exception data (FuncInfo). AMD64 stores the referenced tables as RVAs.
struct MsvcUnwindMapEntry {
    std::int32_t ToState = -1;
    Rva Action = 0;
};

// One catch clause. Adjectives bits 0x01-0x08 mark const, volatile, unaligned and reference
// catches; the remaining bits are compiler private and preserved as read.
struct MsvcHandler {
    std::uint32_t Adjectives = 0;
    // TypeDescriptor RVA, zero for a catch-all clause.
    Rva TypeRva = 0;
    std::int32_t CatchObjectOffset = 0;
    Rva HandlerRva = 0;
};

struct MsvcTryBlock {
    std::int32_t TryLow = -1;
    std::int32_t TryHigh = -1;
    std::int32_t CatchHigh = -1;
    std::vector<MsvcHandler> Handlers;
};

struct MsvcIpToState {
    Rva Ip = 0;
    std::int32_t State = -1;
};

struct MsvcFuncInfo {
    Rva FunctionRva = 0;
    std::uint32_t Magic = 0;
    std::int32_t MaxState = -1;
    std::vector<MsvcUnwindMapEntry> UnwindMap;
    std::vector<MsvcTryBlock> TryBlocks;
    std::vector<MsvcIpToState> IpToStateMap;
    // Exception specification list (magic 0x19930521 and later).
    Rva ESTypeList = 0;
    // Only present in magic 0x19930522 and later.
    std::uint32_t EHFlags = 0;
    std::vector<std::string> Issues;
};

struct UnwindInfo {
    std::uint8_t Version = 1;
    UnwindFlags Flags = UnwindFlags::None;
    std::uint8_t SizeOfProlog = 0;
    std::uint8_t FrameRegister = 0;
    std::uint8_t FrameOffset = 0;
    std::vector<UnwindCode> Codes;

    std::optional<RuntimeFunction> ChainedFunction;
    Rva HandlerRva = 0;
    Rva HandlerDataRva = 0;
    // For MSVC C++ EH this is the FuncInfo that HandlerDataRva points at. Zero when the handler
    // data is inline or its shape is not recognised.
    Rva FuncInfoRva = 0;
    HandlerDataKind HandlerKind = HandlerDataKind::None;
    std::uint32_t ScopeTableMagic = 0;
    std::vector<ScopeTableEntry> Scopes;
    // First sixteen bytes of an MSVC FuncInfo record (magic, state count, unwind map and try map
    // displacements). Compiler revisions extend this structure, so the rest stays in HandlerData.
    std::array<std::uint32_t, 4> FuncInfoHeader{};
    // Fully decoded FuncInfo record when HandlerKind is MsvcFuncInfo.
    std::optional<MsvcFuncInfo> FuncInfoRecord;
    Bytes HandlerData;

    [[nodiscard]] bool HasExceptionHandler() const noexcept {
        return HasFlag(Flags, UnwindFlags::ExceptionHandler);
    }

    [[nodiscard]] bool HasTerminationHandler() const noexcept {
        return HasFlag(Flags, UnwindFlags::TerminationHandler);
    }

    [[nodiscard]] bool Chained() const noexcept { return HasFlag(Flags, UnwindFlags::ChainInfo); }
};

class ExceptionDirectory {
public:
    ExceptionDirectory() = default;

    [[nodiscard]] static ExceptionDirectory Parse(const PeImage& image);

    [[nodiscard]] const DirectoryStatus& Status() const noexcept { return m_Status; }

    [[nodiscard]] bool Present() const noexcept { return m_Status.Present; }

    [[nodiscard]] bool Parsed() const noexcept { return m_Status.Parsed; }

    [[nodiscard]] bool Modified() const noexcept { return m_Status.Modified; }

    [[nodiscard]] const std::string& Warning() const noexcept { return m_Status.Warning; }

    [[nodiscard]] const std::vector<RuntimeFunction>& Functions() const noexcept { return m_Functions; }

    [[nodiscard]] std::size_t Count() const noexcept { return m_Functions.size(); }

    [[nodiscard]] const RuntimeFunction* FindFunction(Rva address) const;

    [[nodiscard]] std::optional<UnwindInfo> ParseUnwindInfo(const PeImage& image, Rva unwindRva) const;

    [[nodiscard]] std::optional<UnwindInfo> UnwindFor(const PeImage& image, Rva address) const;

    // Decodes an MSVC FuncInfo record, including its unwind map, try blocks, handlers and IP to
    // state map. The tables are read as image-relative RVAs, which is how AMD64 encodes them.
    [[nodiscard]] std::optional<MsvcFuncInfo> ParseFuncInfo(const PeImage& image, Rva rva) const;

    // Walks chained unwind records starting at `address`, bounded to avoid cycles.
    [[nodiscard]] std::vector<UnwindInfo> UnwindChain(const PeImage& image, Rva address) const;

    // Structural checks for one unwind record: version, slot arithmetic, code ordering, prologue
    // bounds, chained record ranges, handler and scope references.
    [[nodiscard]] std::vector<std::string> ValidateUnwindInfo(const PeImage& image,
                                                             Rva unwindRva) const;

    [[nodiscard]] static std::vector<std::string> ValidateUnwindCodes(const UnwindInfo& info);

    // Registers a leaf function (no prolog, no unwind codes) with an unwind record WEFE emits.
    RuntimeFunction& AddLeafFunction(Rva begin, Rva end);

    // Registers a function described by caller-supplied UNWIND_INFO bytes.
    RuntimeFunction& AddFunction(Rva begin, Rva end, Bytes unwindInfo);

    bool RemoveFunction(Rva begin);

    bool SetFunctionRange(Rva begin, Rva end);

    [[nodiscard]] std::vector<std::string> ConsistencyIssues() const;

    [[nodiscard]] DirectoryBlob Serialize() const;

    // Canonical leaf UNWIND_INFO record.
    [[nodiscard]] static Bytes LeafUnwindInfo();

    // Canonical UNWIND_INFO for a prolog that only pushes non-volatile registers.
    [[nodiscard]] static Bytes PushUnwindInfo(const std::vector<std::pair<std::uint8_t, std::uint8_t>>& pushes,
                                              std::uint8_t prologSize, std::uint8_t frameRegister = 0,
                                              std::uint8_t frameOffset = 0);

    void MarkModified();

private:
    struct GeneratedUnwind {
        RuntimeFunction Function;
        Bytes Info;
    };

    DirectoryStatus m_Status;
    std::vector<RuntimeFunction> m_Functions;
    std::vector<GeneratedUnwind> m_Generated;
};

} // namespace wefe
