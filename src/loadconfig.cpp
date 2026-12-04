#include "wefe/loadconfig.hpp"

#include <algorithm>

#include "wefe/image.hpp"
#include "wefe/limits.hpp"
#include "wefe/text.hpp"

namespace wefe {

namespace {

inline constexpr std::uint32_t GuardCfFunctionTablePresent = 0x00001000;
inline constexpr std::uint32_t GuardCfInstrumented = 0x00000400;
inline constexpr std::uint32_t GuardCfFunctionTableSizeMask = 0xF0000000u;

class FieldReader {
public:
    FieldReader(const Reader& reader, std::uint32_t available)
        : m_Reader(reader), m_Available(available) {}

    [[nodiscard]] bool Has(std::uint32_t offset, std::uint32_t length) const {
        return offset + length <= m_Available;
    }

    [[nodiscard]] std::uint16_t U16(std::uint32_t offset, std::uint16_t fallback = 0) const {
        return Has(offset, 2) ? m_Reader.U16(offset) : fallback;
    }

    [[nodiscard]] std::uint32_t U32(std::uint32_t offset, std::uint32_t fallback = 0) const {
        return Has(offset, 4) ? m_Reader.U32(offset) : fallback;
    }

    [[nodiscard]] std::uint64_t U64(std::uint32_t offset, std::uint64_t fallback = 0) const {
        return Has(offset, 8) ? m_Reader.U64(offset) : fallback;
    }

private:
    const Reader& m_Reader;
    std::uint32_t m_Available;
};

std::vector<Rva> ReadGuardTable(const PeImage& image, Va tableVa, std::uint64_t count,
                                std::uint32_t stride, std::vector<std::string>& warnings) {
    std::vector<Rva> values;
    if (tableVa == 0 || count == 0) {
        return values;
    }
    const Va imageBase = image.ImageBase();
    if (tableVa < imageBase) {
        warnings.push_back("guard table address is below the image base");
        return values;
    }
    if (count > limits::MaxGenericElements) {
        warnings.push_back("guard table entry count exceeds limit");
        return values;
    }
    if (stride < 4) {
        stride = 4;
    }
    const Rva tableRva = static_cast<Rva>(tableVa - imageBase);
    const std::optional<ByteView> bytes =
        image.TryReadRva(tableRva, count * static_cast<std::uint64_t>(stride));
    if (!bytes.has_value()) {
        warnings.push_back("guard table lies outside the image");
        return values;
    }
    const Reader reader(*bytes, "guard table");
    values.reserve(static_cast<std::size_t>(count));
    for (std::uint64_t index = 0; index < count; ++index) {
        values.push_back(reader.U32(index * stride) & 0x0FFFFFFFu);
    }
    return values;
}

} // namespace

LoadConfigDirectory LoadConfigDirectory::Parse(const PeImage& image) {
    LoadConfigDirectory config;
    const DataDirectory& directory = image.Directory(DirectoryIndex::LoadConfig);
    if (!directory.Present()) {
        return config;
    }
    config.m_Status.Present = true;

    const std::optional<ByteView> region = image.TryReadRva(directory.Address, directory.Size);
    if (!region.has_value() || region->size() < 4) {
        config.m_Status.MarkUnparsed("load config directory lies outside the image");
        return config;
    }

    const Reader reader(*region, "load config directory");
    config.m_Size = reader.U32(0);
    const std::uint32_t available =
        std::min<std::uint32_t>(config.m_Size, static_cast<std::uint32_t>(region->size()));
    if (config.m_Size == 0) {
        config.m_Status.Warning = "load config directory declares size 0";
    }
    const FieldReader fields(reader, available);

    config.m_TimeDateStamp = fields.U32(0x04);
    config.m_MajorVersion = fields.U16(0x08);
    config.m_MinorVersion = fields.U16(0x0A);
    config.m_GlobalFlagsClear = fields.U32(0x0C);
    config.m_GlobalFlagsSet = fields.U32(0x10);
    config.m_CriticalSectionDefaultTimeout = fields.U32(0x14);
    config.m_DeCommitFreeBlockThreshold = fields.U64(0x18);
    config.m_DeCommitTotalFreeThreshold = fields.U64(0x20);
    config.m_LockPrefixTable = fields.U64(0x28);
    config.m_MaximumAllocationSize = fields.U64(0x30);
    config.m_VirtualMemoryThreshold = fields.U64(0x38);
    config.m_ProcessAffinityMask = fields.U64(0x40);
    config.m_ProcessHeapFlags = fields.U32(0x48);
    config.m_CSDVersion = fields.U16(0x4C);
    config.m_DependentLoadFlags = fields.U16(0x4E);
    config.m_EditList = fields.U64(0x50);
    config.m_SecurityCookie = fields.U64(0x58);
    config.m_SEHandlerTable = fields.U64(0x60);
    config.m_SEHandlerCount = fields.U64(0x68);
    config.m_GuardCfCheckFunctionPointer = fields.U64(0x70);
    config.m_GuardCfDispatchFunctionPointer = fields.U64(0x78);
    config.m_GuardCFFunctionTable = fields.U64(0x80);
    config.m_GuardCFFunctionCount = fields.U64(0x88);
    config.m_GuardFlags = fields.U32(0x90);
    config.m_CodeIntegrity.Flags = fields.U16(0x94);
    config.m_CodeIntegrity.Catalog = fields.U16(0x96);
    config.m_CodeIntegrity.CatalogOffset = fields.U32(0x98);
    config.m_CodeIntegrity.Reserved = fields.U32(0x9C);
    config.m_GuardAddressTakenIatEntryTable = fields.U64(0xA0);
    config.m_GuardAddressTakenIatEntryCount = fields.U64(0xA8);
    config.m_GuardLongJumpTargetTable = fields.U64(0xB0);
    config.m_GuardLongJumpTargetCount = fields.U64(0xB8);
    config.m_DynamicValueRelocTable = fields.U64(0xC0);
    config.m_CHPEMetadataPointer = fields.U64(0xC8);
    config.m_GuardRfFailureRoutine = fields.U64(0xD0);
    config.m_GuardRfFailureRoutineFunctionPointer = fields.U64(0xD8);
    config.m_DynamicValueRelocTableOffset = fields.U32(0xE0);
    config.m_DynamicValueRelocTableSection = fields.U16(0xE4);
    config.m_Reserved2 = fields.U16(0xE6);
    config.m_GuardRfVerifyStackPointerFunctionPointer = fields.U64(0xE8);
    config.m_HotPatchTableOffset = fields.U32(0xF0);
    config.m_Reserved3 = fields.U32(0xF4);
    config.m_EnclaveConfigurationPointer = fields.U64(0xF8);
    config.m_VolatileMetadataPointer = fields.U64(0x100);
    config.m_GuardEhContinuationTable = fields.U64(0x108);
    config.m_GuardEhContinuationCount = fields.U64(0x110);
    config.m_GuardXfgCheckFunctionPointer = fields.U64(0x118);
    config.m_GuardXfgDispatchFunctionPointer = fields.U64(0x120);
    config.m_GuardXfgTableDispatchFunctionPointer = fields.U64(0x128);
    config.m_CastGuardOsDeterminedFailureMode = fields.U64(0x130);
    config.m_GuardMemcpyFunctionPointer = fields.U64(0x138);

    if (available > KnownStructureSize()) {
        config.m_Trailing.assign(region->begin() + KnownStructureSize(),
                                 region->begin() + available);
    }

    const std::uint32_t stride = config.GuardFunctionTableStride();
    std::vector<std::string> warnings;
    config.m_GuardCfFunctions = ReadGuardTable(image, config.m_GuardCFFunctionTable,
                                               config.m_GuardCFFunctionCount, stride, warnings);
    config.m_AddressTakenIatEntries =
        ReadGuardTable(image, config.m_GuardAddressTakenIatEntryTable,
                       config.m_GuardAddressTakenIatEntryCount, 4, warnings);
    config.m_LongJumpTargets = ReadGuardTable(image, config.m_GuardLongJumpTargetTable,
                                              config.m_GuardLongJumpTargetCount, 4, warnings);
    config.m_EhContinuations = ReadGuardTable(image, config.m_GuardEhContinuationTable,
                                              config.m_GuardEhContinuationCount, 4, warnings);
    for (const std::string& warning : warnings) {
        if (config.m_Status.Warning.empty()) {
            config.m_Status.Warning = warning;
        } else {
            config.m_Status.Warning += "; " + warning;
        }
    }

    config.m_Status.MarkParsed();
    return config;
}

std::optional<Rva> LoadConfigDirectory::SecurityCookieRva(Va imageBase) const noexcept {
    if (m_SecurityCookie == 0 || m_SecurityCookie < imageBase) {
        return std::nullopt;
    }
    return static_cast<Rva>(m_SecurityCookie - imageBase);
}

bool LoadConfigDirectory::GuardCfEnabled() const noexcept {
    return (m_GuardFlags & (GuardCfInstrumented | GuardCfFunctionTablePresent)) != 0;
}

std::uint32_t LoadConfigDirectory::GuardFunctionTableStride() const noexcept {
    const std::uint32_t extra = (m_GuardFlags & GuardCfFunctionTableSizeMask) >> 28;
    return 4 + extra;
}

void LoadConfigDirectory::AddGuardCfFunction(Rva rva) {
    if (std::find(m_GuardCfFunctions.begin(), m_GuardCfFunctions.end(), rva) != m_GuardCfFunctions.end()) {
        return;
    }
    m_GuardCfFunctions.push_back(rva);
    std::sort(m_GuardCfFunctions.begin(), m_GuardCfFunctions.end());
    MarkModified();
}

bool LoadConfigDirectory::RemoveGuardCfFunction(Rva rva) {
    const auto iterator = std::find(m_GuardCfFunctions.begin(), m_GuardCfFunctions.end(), rva);
    if (iterator == m_GuardCfFunctions.end()) {
        return false;
    }
    m_GuardCfFunctions.erase(iterator);
    MarkModified();
    return true;
}

void LoadConfigDirectory::AddAddressTakenIatEntry(Rva rva) {
    m_AddressTakenIatEntries.push_back(rva);
    std::sort(m_AddressTakenIatEntries.begin(), m_AddressTakenIatEntries.end());
    MarkModified();
}

void LoadConfigDirectory::AddLongJumpTarget(Rva rva) {
    m_LongJumpTargets.push_back(rva);
    std::sort(m_LongJumpTargets.begin(), m_LongJumpTargets.end());
    MarkModified();
}

void LoadConfigDirectory::AddEhContinuation(Rva rva) {
    m_EhContinuations.push_back(rva);
    std::sort(m_EhContinuations.begin(), m_EhContinuations.end());
    MarkModified();
}

void LoadConfigDirectory::SetGuardFlags(std::uint32_t flags) {
    m_GuardFlags = flags;
    MarkModified();
}

void LoadConfigDirectory::MarkModified() {
    m_Status.Present = true;
    m_Status.Parsed = true;
    m_Status.MarkModified();
}

std::vector<std::string> LoadConfigDirectory::ConsistencyIssues() const {
    std::vector<std::string> issues;
    if (m_Size < 0x40 || m_Size > KnownStructureSize()) {
        issues.push_back("load config structure size 0x" + Hex(m_Size) + " is unusual");
    }
    if (GuardCfEnabled() && m_GuardCFFunctionTable == 0) {
        issues.push_back("guard cf is enabled but the function table is missing");
    }
    if (!GuardCfEnabled() && !m_GuardCfFunctions.empty()) {
        issues.push_back("guard function entries exist but guard cf is not enabled");
    }
    if (m_GuardCFFunctionCount != m_GuardCfFunctions.size() && m_GuardCFFunctionTable != 0) {
        issues.push_back("guard cf function count does not match the parsed table");
    }
    if (m_SecurityCookie == 0) {
        issues.push_back("image has no security cookie");
    }
    return issues;
}

DirectoryBlob LoadConfigDirectory::Serialize() const {
    DirectoryBlob blob;
    const std::uint32_t size = static_cast<std::uint32_t>(KnownStructureSize() + m_Trailing.size());
    blob.Data.resize(size, 0);

    blob.PutU32(0x00, size);
    blob.PutU32(0x04, m_TimeDateStamp);
    blob.PutU16(0x08, m_MajorVersion);
    blob.PutU16(0x0A, m_MinorVersion);
    blob.PutU32(0x0C, m_GlobalFlagsClear);
    blob.PutU32(0x10, m_GlobalFlagsSet);
    blob.PutU32(0x14, m_CriticalSectionDefaultTimeout);
    blob.PutU64(0x18, m_DeCommitFreeBlockThreshold);
    blob.PutU64(0x20, m_DeCommitTotalFreeThreshold);
    blob.PutU64(0x28, m_LockPrefixTable);
    blob.PutU64(0x30, m_MaximumAllocationSize);
    blob.PutU64(0x38, m_VirtualMemoryThreshold);
    blob.PutU64(0x40, m_ProcessAffinityMask);
    blob.PutU32(0x48, m_ProcessHeapFlags);
    blob.PutU16(0x4C, m_CSDVersion);
    blob.PutU16(0x4E, m_DependentLoadFlags);
    blob.PutU64(0x50, m_EditList);
    blob.PutU64(0x58, m_SecurityCookie);
    blob.PutU64(0x60, m_SEHandlerTable);
    blob.PutU64(0x68, m_SEHandlerCount);
    blob.PutU64(0x70, m_GuardCfCheckFunctionPointer);
    blob.PutU64(0x78, m_GuardCfDispatchFunctionPointer);
    blob.PutU64(0x80, m_GuardCFFunctionTable);
    blob.PutU64(0x88, m_GuardCFFunctionCount);
    blob.PutU32(0x90, m_GuardFlags);
    blob.PutU16(0x94, m_CodeIntegrity.Flags);
    blob.PutU16(0x96, m_CodeIntegrity.Catalog);
    blob.PutU32(0x98, m_CodeIntegrity.CatalogOffset);
    blob.PutU32(0x9C, m_CodeIntegrity.Reserved);
    blob.PutU64(0xA0, m_GuardAddressTakenIatEntryTable);
    blob.PutU64(0xA8, m_GuardAddressTakenIatEntryCount);
    blob.PutU64(0xB0, m_GuardLongJumpTargetTable);
    blob.PutU64(0xB8, m_GuardLongJumpTargetCount);
    blob.PutU64(0xC0, m_DynamicValueRelocTable);
    blob.PutU64(0xC8, m_CHPEMetadataPointer);
    blob.PutU64(0xD0, m_GuardRfFailureRoutine);
    blob.PutU64(0xD8, m_GuardRfFailureRoutineFunctionPointer);
    blob.PutU32(0xE0, m_DynamicValueRelocTableOffset);
    blob.PutU16(0xE4, m_DynamicValueRelocTableSection);
    blob.PutU16(0xE6, m_Reserved2);
    blob.PutU64(0xE8, m_GuardRfVerifyStackPointerFunctionPointer);
    blob.PutU32(0xF0, m_HotPatchTableOffset);
    blob.PutU32(0xF4, m_Reserved3);
    blob.PutU64(0xF8, m_EnclaveConfigurationPointer);
    blob.PutU64(0x100, m_VolatileMetadataPointer);
    blob.PutU64(0x108, m_GuardEhContinuationTable);
    blob.PutU64(0x110, m_GuardEhContinuationCount);
    blob.PutU64(0x118, m_GuardXfgCheckFunctionPointer);
    blob.PutU64(0x120, m_GuardXfgDispatchFunctionPointer);
    blob.PutU64(0x128, m_GuardXfgTableDispatchFunctionPointer);
    blob.PutU64(0x130, m_CastGuardOsDeterminedFailureMode);
    blob.PutU64(0x138, m_GuardMemcpyFunctionPointer);
    if (!m_Trailing.empty()) {
        blob.PutBytes(KnownStructureSize(), AsBytes(m_Trailing));
    }

    if (!m_GuardCfFunctions.empty()) {
        blob.AlignTo(16);
        const std::uint64_t offset = blob.Data.size();
        for (const Rva rva : m_GuardCfFunctions) {
            blob.AppendU32(rva);
        }
        blob.PutU64(0x80, offset);
        blob.AddVaPatch(0x80);
        blob.PutU64(0x88, m_GuardCfFunctions.size());
    }
    if (!m_AddressTakenIatEntries.empty()) {
        blob.AlignTo(8);
        const std::uint64_t offset = blob.Data.size();
        for (const Rva rva : m_AddressTakenIatEntries) {
            blob.AppendU32(rva);
        }
        blob.PutU64(0xA0, offset);
        blob.AddVaPatch(0xA0);
        blob.PutU64(0xA8, m_AddressTakenIatEntries.size());
    }
    if (!m_LongJumpTargets.empty()) {
        blob.AlignTo(8);
        const std::uint64_t offset = blob.Data.size();
        for (const Rva rva : m_LongJumpTargets) {
            blob.AppendU32(rva);
        }
        blob.PutU64(0xB0, offset);
        blob.AddVaPatch(0xB0);
        blob.PutU64(0xB8, m_LongJumpTargets.size());
    }
    if (!m_EhContinuations.empty()) {
        blob.AlignTo(8);
        const std::uint64_t offset = blob.Data.size();
        for (const Rva rva : m_EhContinuations) {
            blob.AppendU32(rva);
        }
        blob.PutU64(0x108, offset);
        blob.AddVaPatch(0x108);
        blob.PutU64(0x110, m_EhContinuations.size());
    }

    // Pointer fields that remain inside known image locations are preserved verbatim (no patch),
    // because their targets are not moved by WEFE.
    return blob;
}

} // namespace wefe
