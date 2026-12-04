#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include "wefe/directories.hpp"
#include "wefe/types.hpp"

namespace wefe {

class PeImage;

struct CodeIntegrity {
    std::uint16_t Flags = 0;
    std::uint16_t Catalog = 0;
    std::uint32_t CatalogOffset = 0;
    std::uint32_t Reserved = 0;
};

class LoadConfigDirectory {
public:
    LoadConfigDirectory() = default;

    [[nodiscard]] static LoadConfigDirectory Parse(const PeImage& image);

    [[nodiscard]] const DirectoryStatus& Status() const noexcept { return m_Status; }

    [[nodiscard]] bool Present() const noexcept { return m_Status.Present; }

    [[nodiscard]] bool Parsed() const noexcept { return m_Status.Parsed; }

    [[nodiscard]] bool Modified() const noexcept { return m_Status.Modified; }

    [[nodiscard]] const std::string& Warning() const noexcept { return m_Status.Warning; }

    // Number of structure bytes the image advertises (used to detect partial load configs).
    [[nodiscard]] std::uint32_t StructureSize() const noexcept { return m_Size; }

    [[nodiscard]] std::uint32_t TimeDateStamp() const noexcept { return m_TimeDateStamp; }

    [[nodiscard]] std::uint32_t GlobalFlagsClear() const noexcept { return m_GlobalFlagsClear; }

    [[nodiscard]] std::uint32_t GlobalFlagsSet() const noexcept { return m_GlobalFlagsSet; }

    [[nodiscard]] Va SecurityCookie() const noexcept { return m_SecurityCookie; }

    [[nodiscard]] std::optional<Rva> SecurityCookieRva(Va imageBase) const noexcept;

    [[nodiscard]] std::uint32_t GuardFlags() const noexcept { return m_GuardFlags; }

    [[nodiscard]] bool GuardCfEnabled() const noexcept;

    [[nodiscard]] Va GuardCfCheckFunctionPointer() const noexcept { return m_GuardCfCheckFunctionPointer; }

    [[nodiscard]] Va GuardCfDispatchFunctionPointer() const noexcept { return m_GuardCfDispatchFunctionPointer; }

    [[nodiscard]] Va GuardCFFunctionTable() const noexcept { return m_GuardCFFunctionTable; }

    [[nodiscard]] std::uint64_t GuardCFFunctionCount() const noexcept { return m_GuardCFFunctionCount; }

    [[nodiscard]] const std::vector<Rva>& GuardCfFunctions() const noexcept { return m_GuardCfFunctions; }

    [[nodiscard]] const std::vector<Rva>& AddressTakenIatEntries() const noexcept {
        return m_AddressTakenIatEntries;
    }

    [[nodiscard]] const std::vector<Rva>& LongJumpTargets() const noexcept { return m_LongJumpTargets; }

    [[nodiscard]] const std::vector<Rva>& EhContinuations() const noexcept { return m_EhContinuations; }

    [[nodiscard]] const CodeIntegrity& CodeIntegrityInfo() const noexcept { return m_CodeIntegrity; }

    [[nodiscard]] Va EnclaveConfigurationPointer() const noexcept { return m_EnclaveConfigurationPointer; }

    [[nodiscard]] Va VolatileMetadataPointer() const noexcept { return m_VolatileMetadataPointer; }

    [[nodiscard]] Va DynamicValueRelocTable() const noexcept { return m_DynamicValueRelocTable; }

    [[nodiscard]] Va GuardXfgCheckFunctionPointer() const noexcept { return m_GuardXfgCheckFunctionPointer; }

    [[nodiscard]] Va GuardXfgDispatchFunctionPointer() const noexcept {
        return m_GuardXfgDispatchFunctionPointer;
    }

    [[nodiscard]] Va GuardXfgTableDispatchFunctionPointer() const noexcept {
        return m_GuardXfgTableDispatchFunctionPointer;
    }

    [[nodiscard]] Va GuardMemcpyFunctionPointer() const noexcept { return m_GuardMemcpyFunctionPointer; }

    // Prefers the table size mask when the image uses multi-byte guard table entries.
    [[nodiscard]] std::uint32_t GuardFunctionTableStride() const noexcept;

    void AddGuardCfFunction(Rva rva);

    bool RemoveGuardCfFunction(Rva rva);

    void AddAddressTakenIatEntry(Rva rva);

    void AddLongJumpTarget(Rva rva);

    void AddEhContinuation(Rva rva);

    void SetGuardFlags(std::uint32_t flags);

    void MarkModified();

    [[nodiscard]] DirectoryBlob Serialize() const;

    [[nodiscard]] std::vector<std::string> ConsistencyIssues() const;

    // Bytes the image stored after the fields WEFE understands. They are carried through
    // serialization untouched so newer structure revisions survive a rebuild.
    [[nodiscard]] const Bytes& TrailingBytes() const noexcept { return m_Trailing; }

    [[nodiscard]] static constexpr std::uint32_t KnownStructureSize() noexcept { return 0x140; }

private:
    DirectoryStatus m_Status;
    std::uint32_t m_Size = 0;
    std::uint32_t m_TimeDateStamp = 0;
    std::uint16_t m_MajorVersion = 0;
    std::uint16_t m_MinorVersion = 0;
    std::uint32_t m_GlobalFlagsClear = 0;
    std::uint32_t m_GlobalFlagsSet = 0;
    std::uint32_t m_CriticalSectionDefaultTimeout = 0;
    std::uint64_t m_DeCommitFreeBlockThreshold = 0;
    std::uint64_t m_DeCommitTotalFreeThreshold = 0;
    Va m_LockPrefixTable = 0;
    std::uint64_t m_MaximumAllocationSize = 0;
    std::uint64_t m_VirtualMemoryThreshold = 0;
    std::uint64_t m_ProcessAffinityMask = 0;
    std::uint32_t m_ProcessHeapFlags = 0;
    std::uint16_t m_CSDVersion = 0;
    std::uint16_t m_DependentLoadFlags = 0;
    Va m_EditList = 0;
    Va m_SecurityCookie = 0;
    Va m_SEHandlerTable = 0;
    std::uint64_t m_SEHandlerCount = 0;
    Va m_GuardCfCheckFunctionPointer = 0;
    Va m_GuardCfDispatchFunctionPointer = 0;
    Va m_GuardCFFunctionTable = 0;
    std::uint64_t m_GuardCFFunctionCount = 0;
    std::uint32_t m_GuardFlags = 0;
    CodeIntegrity m_CodeIntegrity;
    Va m_GuardAddressTakenIatEntryTable = 0;
    std::uint64_t m_GuardAddressTakenIatEntryCount = 0;
    Va m_GuardLongJumpTargetTable = 0;
    std::uint64_t m_GuardLongJumpTargetCount = 0;
    Va m_DynamicValueRelocTable = 0;
    Va m_CHPEMetadataPointer = 0;
    Va m_GuardRfFailureRoutine = 0;
    Va m_GuardRfFailureRoutineFunctionPointer = 0;
    std::uint32_t m_DynamicValueRelocTableOffset = 0;
    std::uint16_t m_DynamicValueRelocTableSection = 0;
    std::uint16_t m_Reserved2 = 0;
    Va m_GuardRfVerifyStackPointerFunctionPointer = 0;
    std::uint32_t m_HotPatchTableOffset = 0;
    std::uint32_t m_Reserved3 = 0;
    Va m_EnclaveConfigurationPointer = 0;
    Va m_VolatileMetadataPointer = 0;
    Va m_GuardEhContinuationTable = 0;
    std::uint64_t m_GuardEhContinuationCount = 0;
    Va m_GuardXfgCheckFunctionPointer = 0;
    Va m_GuardXfgDispatchFunctionPointer = 0;
    Va m_GuardXfgTableDispatchFunctionPointer = 0;
    Va m_CastGuardOsDeterminedFailureMode = 0;
    Va m_GuardMemcpyFunctionPointer = 0;

    std::vector<Rva> m_GuardCfFunctions;
    std::vector<Rva> m_AddressTakenIatEntries;
    std::vector<Rva> m_LongJumpTargets;
    std::vector<Rva> m_EhContinuations;
    Bytes m_Trailing;
};

} // namespace wefe
