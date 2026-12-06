#pragma once

#include <array>
#include <cstdint>
#include <map>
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

// IMAGE_ENCLAVE_IMPORT64: identities of the images an enclave may import from.
struct EnclaveImport {
    std::uint32_t MatchType = 0;
    std::uint32_t MinimumSecurityVersion = 0;
    std::array<std::uint8_t, 32> UniqueOrAuthorId{};
    std::array<std::uint8_t, 16> FamilyId{};
    std::array<std::uint8_t, 16> ImageId{};
    Rva ImportName = 0;
    std::uint32_t Reserved = 0;
};

// IMAGE_ENCLAVE_CONFIG64, reached through EnclaveConfigurationPointer.
struct EnclaveConfiguration {
    bool Present = false;
    bool Parsed = false;
    std::string Warning;
    std::uint32_t Size = 0;
    std::uint32_t MinimumRequiredConfigSize = 0;
    std::uint32_t PolicyFlags = 0;
    std::uint32_t NumberOfImports = 0;
    Rva ImportList = 0;
    std::uint32_t ImportEntrySize = 0;
    std::array<std::uint8_t, 16> FamilyId{};
    std::array<std::uint8_t, 16> ImageId{};
    std::uint32_t ImageVersion = 0;
    std::uint32_t SecurityVersion = 0;
    std::uint64_t EnclaveSize = 0;
    std::uint32_t NumberOfThreads = 0;
    std::uint32_t EnclaveFlags = 0;
    std::vector<EnclaveImport> Imports;
};

struct VolatileRange {
    Rva Address = 0;
    std::uint32_t Size = 0;

    friend bool operator==(const VolatileRange&, const VolatileRange&) = default;
};

// IMAGE_VOLATILE_METADATA, reached through VolatileMetadataPointer.
struct VolatileMetadata {
    bool Present = false;
    bool Parsed = false;
    std::string Warning;
    std::uint32_t Size = 0;
    std::uint16_t MinimumVersion = 0;
    std::uint16_t MaximumVersion = 0;
    Rva AccessTableRva = 0;
    std::uint32_t AccessTableSize = 0;
    Rva InfoRangeTableRva = 0;
    std::uint32_t InfoRangeTableSize = 0;
    std::vector<Rva> AccessTable;
    std::vector<VolatileRange> InfoRanges;
};

struct DynamicRelocationBlock {
    std::uint64_t Symbol = 0;
    Bytes Fixups;
};

// IMAGE_DYNAMIC_RELOCATION_TABLE (DVRT, retpoline metadata) header and its v1 blocks.
struct DynamicValueRelocationTable {
    bool Present = false;
    bool Parsed = false;
    std::string Warning;
    std::uint32_t Version = 0;
    std::uint32_t Size = 0;
    std::vector<DynamicRelocationBlock> Blocks;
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
    // A load config synthesized by an edit reports the canonical structure size.
    [[nodiscard]] std::uint32_t StructureSize() const noexcept;

    [[nodiscard]] std::uint32_t TimeDateStamp() const noexcept { return m_TimeDateStamp; }

    [[nodiscard]] std::uint32_t GlobalFlagsClear() const noexcept { return m_GlobalFlagsClear; }

    [[nodiscard]] std::uint32_t GlobalFlagsSet() const noexcept { return m_GlobalFlagsSet; }

    [[nodiscard]] Va SecurityCookie() const noexcept { return m_SecurityCookie; }

    [[nodiscard]] std::optional<Rva> SecurityCookieRva(Va imageBase) const noexcept;

    void SetSecurityCookie(Va cookie) noexcept {
        m_SecurityCookie = cookie;
        MarkModified();
    }

    // SAFESEH is x86-only metadata. On PE32+ AMD64 images these fields are structurally present
    // but unused by the loader; WEFE parses, preserves and validates them without pretending they
    // provide an AMD64 mitigation.
    [[nodiscard]] Va SafeSehTable() const noexcept { return m_SEHandlerTable; }

    [[nodiscard]] std::uint64_t SafeSehCount() const noexcept {
        return m_SafeSehModified ? m_SafeSehHandlers.size() : m_SEHandlerCount;
    }

    [[nodiscard]] bool SafeSehEnabled() const noexcept {
        if (m_SafeSehModified) {
            return !m_SafeSehHandlers.empty();
        }
        return m_SEHandlerTable != 0 && m_SEHandlerCount != 0;
    }

    // Handler RVAs decoded from the SAFESEH table when the table could be read.
    [[nodiscard]] const std::vector<Rva>& SafeSehHandlers() const noexcept { return m_SafeSehHandlers; }

    void AddSafeSehHandler(Rva rva);

    bool RemoveSafeSehHandler(Rva rva);

    [[nodiscard]] std::uint32_t GuardFlags() const noexcept { return m_GuardFlags; }

    [[nodiscard]] bool GuardCfEnabled() const noexcept;

    [[nodiscard]] Va GuardCfCheckFunctionPointer() const noexcept { return m_GuardCfCheckFunctionPointer; }

    [[nodiscard]] Va GuardCfDispatchFunctionPointer() const noexcept { return m_GuardCfDispatchFunctionPointer; }

    [[nodiscard]] Va GuardCFFunctionTable() const noexcept { return m_GuardCFFunctionTable; }

    [[nodiscard]] std::uint64_t GuardCFFunctionCount() const noexcept { return m_GuardCFFunctionCount; }

    [[nodiscard]] const std::vector<Rva>& GuardCfFunctions() const noexcept { return m_GuardCfFunctions; }

    // Flag bytes stored after each guard function RVA when the table uses multi-byte entries.
    // Zero for the common four-byte layout.
    [[nodiscard]] const std::vector<std::uint32_t>& GuardCfFunctionFlags() const noexcept {
        return m_GuardCfFunctionFlags;
    }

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

    // Latest field in the 0x148 revision of IMAGE_LOAD_CONFIG_DIRECTORY64.
    [[nodiscard]] Va UmaFunctionPointers() const noexcept { return m_UmaFunctionPointers; }

    [[nodiscard]] const EnclaveConfiguration& EnclaveConfig() const noexcept { return m_Enclave; }

    [[nodiscard]] const VolatileMetadata& VolatileMetadataInfo() const noexcept {
        return m_VolatileMetadata;
    }

    [[nodiscard]] const DynamicValueRelocationTable& DynamicRelocations() const noexcept {
        return m_DynamicRelocations;
    }

    // Prefers the table size mask when the image uses multi-byte guard table entries.
    [[nodiscard]] std::uint32_t GuardFunctionTableStride() const noexcept;

    void AddGuardCfFunction(Rva rva);

    void SetGuardCfFunctionFlags(Rva rva, std::uint32_t flags);

    bool RemoveGuardCfFunction(Rva rva);

    void AddAddressTakenIatEntry(Rva rva);

    bool RemoveAddressTakenIatEntry(Rva rva);

    void AddLongJumpTarget(Rva rva);

    bool RemoveLongJumpTarget(Rva rva);

    void AddEhContinuation(Rva rva);

    bool RemoveEhContinuation(Rva rva);

    void SetGuardFlags(std::uint32_t flags);

    void SetGuardFunctionPointers(Va checkFunction, Va dispatchFunction);

    void SetCodeIntegrity(const CodeIntegrity& integrity);

    void MarkModified();

    [[nodiscard]] DirectoryBlob Serialize() const;

    [[nodiscard]] std::vector<std::string> ConsistencyIssues() const;

    // Bytes the image stored after the fields WEFE understands (after UmaFunctionPointers when
    // the 0x148 revision is present). They are carried through serialization untouched so newer
    // structure revisions survive a rebuild.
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
    Va m_UmaFunctionPointers = 0;

    std::uint32_t m_TrailingOffset = KnownStructureSize();

    EnclaveConfiguration m_Enclave;
    VolatileMetadata m_VolatileMetadata;
    DynamicValueRelocationTable m_DynamicRelocations;

    std::vector<Rva> m_GuardCfFunctions;
    std::vector<std::uint32_t> m_GuardCfFunctionFlags;
    std::map<Rva, std::uint32_t> m_AddressTakenIatEntryFlags;
    std::map<Rva, std::uint32_t> m_LongJumpTargetFlags;
    std::map<Rva, std::uint32_t> m_EhContinuationFlags;
    std::vector<Rva> m_AddressTakenIatEntries;
    std::vector<Rva> m_LongJumpTargets;
    std::vector<Rva> m_EhContinuations;
    std::vector<Rva> m_SafeSehHandlers;
    bool m_SafeSehModified = false;
    bool m_GuardCfTouched = false;
    bool m_GuardAuxTouched = false;
    Bytes m_Trailing;
};

} // namespace wefe
