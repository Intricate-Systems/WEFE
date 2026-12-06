#include "wefe/loadconfig.hpp"

#include <algorithm>

#include "wefe/image.hpp"
#include "wefe/limits.hpp"
#include "wefe/text.hpp"

namespace wefe {

namespace {

inline constexpr std::uint32_t GuardCfFunctionTablePresent = 0x00000400;
inline constexpr std::uint32_t GuardCfInstrumented = 0x00000100;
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
                                std::uint32_t stride, std::vector<std::string>& warnings,
                                std::vector<std::uint32_t>* flags = nullptr) {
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
    if (flags != nullptr) {
        flags->assign(static_cast<std::size_t>(count), 0);
    }
    for (std::uint64_t index = 0; index < count; ++index) {
        // Guard table entries are full 32-bit RVAs; do not mask off high bits.
        values.push_back(reader.U32(index * stride));
        if (flags != nullptr) {
            std::uint32_t extra = 0;
            for (std::uint32_t byte = 4; byte < stride; ++byte) {
                extra |= static_cast<std::uint32_t>(reader.U8(index * stride + byte))
                         << ((byte - 4) * 8);
            }
            (*flags)[static_cast<std::size_t>(index)] = extra;
        }
    }
    return values;
}

std::optional<Rva> PointerToRva(const PeImage& image, Va pointer) {
    if (pointer == 0 || pointer < image.ImageBase()) {
        return std::nullopt;
    }
    return static_cast<Rva>(pointer - image.ImageBase());
}

EnclaveConfiguration ParseEnclave(const PeImage& image, Va pointer) {
    EnclaveConfiguration enclave;
    if (pointer == 0) {
        return enclave;
    }
    enclave.Present = true;
    const std::optional<Rva> rva = PointerToRva(image, pointer);
    if (!rva.has_value()) {
        enclave.Warning = "enclave configuration address is below the image base";
        return enclave;
    }
    const std::optional<ByteView> header = image.TryReadRva(*rva, 4);
    if (!header.has_value()) {
        enclave.Warning = "enclave configuration lies outside the image";
        return enclave;
    }
    const Reader sizeReader(*header, "enclave configuration");
    enclave.Size = sizeReader.U32(0);
    if (enclave.Size < 4) {
        enclave.Warning = "enclave configuration size is invalid";
        return enclave;
    }
    const std::optional<ByteView> region = image.TryReadRva(*rva, enclave.Size);
    if (!region.has_value()) {
        enclave.Warning = "enclave configuration extends past the image";
        return enclave;
    }
    const Reader reader(*region, "enclave configuration");
    const auto has = [&enclave](std::uint32_t offset, std::uint32_t length) {
        return static_cast<std::uint64_t>(offset) + length <= enclave.Size;
    };
    if (has(0x04, 4)) enclave.MinimumRequiredConfigSize = reader.U32(0x04);
    if (has(0x08, 4)) enclave.PolicyFlags = reader.U32(0x08);
    if (has(0x0C, 4)) enclave.NumberOfImports = reader.U32(0x0C);
    if (has(0x10, 4)) enclave.ImportList = reader.U32(0x10);
    if (has(0x14, 4)) enclave.ImportEntrySize = reader.U32(0x14);
    if (has(0x18, 16)) std::copy_n(region->begin() + 0x18, 16, enclave.FamilyId.begin());
    if (has(0x28, 16)) std::copy_n(region->begin() + 0x28, 16, enclave.ImageId.begin());
    if (has(0x38, 4)) enclave.ImageVersion = reader.U32(0x38);
    if (has(0x3C, 4)) enclave.SecurityVersion = reader.U32(0x3C);
    if (has(0x40, 8)) enclave.EnclaveSize = reader.U64(0x40);
    if (has(0x48, 4)) enclave.NumberOfThreads = reader.U32(0x48);
    if (has(0x4C, 4)) enclave.EnclaveFlags = reader.U32(0x4C);
    if (enclave.Size < 0x50) {
        enclave.Warning = "enclave configuration is smaller than the PE32+ structure";
    }
    enclave.Parsed = true;

    if (enclave.NumberOfImports == 0 || enclave.ImportList == 0) {
        return enclave;
    }
    if (enclave.NumberOfImports > limits::MaxGenericElements) {
        enclave.Warning = "enclave import count exceeds limit";
        return enclave;
    }
    if (enclave.ImportEntrySize < 0x50) {
        enclave.Warning = "enclave import entry size is smaller than IMAGE_ENCLAVE_IMPORT64";
        return enclave;
    }
    const std::uint64_t importBytes = static_cast<std::uint64_t>(enclave.NumberOfImports) *
                                      enclave.ImportEntrySize;
    const std::optional<ByteView> imports = image.TryReadRva(enclave.ImportList, importBytes);
    if (!imports.has_value()) {
        enclave.Warning = "enclave import list lies outside the image";
        return enclave;
    }
    const Reader importReader(*imports, "enclave import list");
    enclave.Imports.reserve(enclave.NumberOfImports);
    for (std::uint32_t index = 0; index < enclave.NumberOfImports; ++index) {
        const std::uint64_t base = static_cast<std::uint64_t>(index) * enclave.ImportEntrySize;
        EnclaveImport entry;
        entry.MatchType = importReader.U32(base);
        entry.MinimumSecurityVersion = importReader.U32(base + 4);
        for (std::uint32_t byte = 0; byte < 32; ++byte) {
            entry.UniqueOrAuthorId[byte] = importReader.U8(base + 8 + byte);
        }
        for (std::uint32_t byte = 0; byte < 16; ++byte) {
            entry.FamilyId[byte] = importReader.U8(base + 40 + byte);
            entry.ImageId[byte] = importReader.U8(base + 56 + byte);
        }
        entry.ImportName = importReader.U32(base + 72);
        entry.Reserved = importReader.U32(base + 76);
        enclave.Imports.push_back(entry);
    }
    return enclave;
}

VolatileMetadata ParseVolatileMetadata(const PeImage& image, Va pointer) {
    VolatileMetadata metadata;
    if (pointer == 0) {
        return metadata;
    }
    metadata.Present = true;
    const std::optional<Rva> rva = PointerToRva(image, pointer);
    if (!rva.has_value()) {
        metadata.Warning = "volatile metadata address is below the image base";
        return metadata;
    }
    const std::optional<ByteView> header = image.TryReadRva(*rva, 24);
    if (!header.has_value()) {
        metadata.Warning = "volatile metadata header lies outside the image";
        return metadata;
    }
    const Reader reader(*header, "volatile metadata");
    metadata.Size = reader.U32(0);
    metadata.MinimumVersion = reader.U16(4);
    metadata.MaximumVersion = reader.U16(6);
    metadata.AccessTableRva = reader.U32(8);
    metadata.AccessTableSize = reader.U32(12);
    metadata.InfoRangeTableRva = reader.U32(16);
    metadata.InfoRangeTableSize = reader.U32(20);
    if (metadata.Size < 24) {
        metadata.Warning = "volatile metadata size is smaller than the header";
    }
    metadata.Parsed = true;

    if (metadata.AccessTableSize != 0) {
        if (metadata.AccessTableSize % 4 != 0) {
            metadata.Warning = "volatile access table size is not a multiple of four";
        }
        const std::uint64_t count = metadata.AccessTableSize / 4;
        if (count > limits::MaxGenericElements) {
            metadata.Warning = "volatile access table count exceeds limit";
        } else if (const std::optional<ByteView> table =
                       image.TryReadRva(metadata.AccessTableRva, count * 4);
                   table.has_value()) {
            const Reader access(*table, "volatile access table");
            metadata.AccessTable.reserve(static_cast<std::size_t>(count));
            for (std::uint64_t index = 0; index < count; ++index) {
                metadata.AccessTable.push_back(access.U32(index * 4));
            }
        } else {
            metadata.Warning = "volatile access table lies outside the image";
        }
    }
    if (metadata.InfoRangeTableSize != 0) {
        if (metadata.InfoRangeTableSize % 8 != 0) {
            metadata.Warning = "volatile range table size is not a multiple of eight";
        }
        const std::uint64_t count = metadata.InfoRangeTableSize / 8;
        if (count > limits::MaxGenericElements) {
            metadata.Warning = "volatile range table count exceeds limit";
        } else if (const std::optional<ByteView> table =
                       image.TryReadRva(metadata.InfoRangeTableRva, count * 8);
                   table.has_value()) {
            const Reader ranges(*table, "volatile range table");
            metadata.InfoRanges.reserve(static_cast<std::size_t>(count));
            for (std::uint64_t index = 0; index < count; ++index) {
                VolatileRange range;
                range.Address = ranges.U32(index * 8);
                range.Size = ranges.U32(index * 8 + 4);
                metadata.InfoRanges.push_back(range);
            }
        } else {
            metadata.Warning = "volatile range table lies outside the image";
        }
    }
    return metadata;
}

DynamicValueRelocationTable ParseDynamicRelocations(const PeImage& image, Va pointer) {
    DynamicValueRelocationTable table;
    if (pointer == 0) {
        return table;
    }
    table.Present = true;
    const std::optional<Rva> rva = PointerToRva(image, pointer);
    if (!rva.has_value()) {
        table.Warning = "dynamic relocation table address is below the image base";
        return table;
    }
    const std::optional<ByteView> header = image.TryReadRva(*rva, 8);
    if (!header.has_value()) {
        table.Warning = "dynamic relocation table header lies outside the image";
        return table;
    }
    const Reader reader(*header, "dynamic relocation table");
    table.Version = reader.U32(0);
    table.Size = reader.U32(4);
    table.Parsed = true;
    if (table.Version != 1) {
        table.Warning = "unsupported dynamic relocation table version";
        return table;
    }
    if (table.Size == 0) {
        return table;
    }
    const std::optional<ByteView> payload = image.TryReadRva(*rva + 8, table.Size);
    if (!payload.has_value()) {
        table.Warning = "dynamic relocation table extends past the image";
        return table;
    }
    const Reader blocks(*payload, "dynamic relocation blocks");
    std::uint64_t offset = 0;
    while (offset + 12 <= table.Size) {
        const std::uint64_t symbol = blocks.U64(offset);
        const std::uint32_t fixupSize = blocks.U32(offset + 8);
        if (fixupSize > table.Size - offset - 12) {
            table.Warning = "dynamic relocation block extends past the table";
            break;
        }
        DynamicRelocationBlock block;
        block.Symbol = symbol;
        block.Fixups.assign(payload->begin() + static_cast<std::ptrdiff_t>(offset + 12),
                            payload->begin() + static_cast<std::ptrdiff_t>(offset + 12 + fixupSize));
        table.Blocks.push_back(std::move(block));
        offset += 12 + fixupSize;
        if (table.Blocks.size() >= limits::MaxGenericElements) {
            table.Warning = "dynamic relocation block count exceeds limit";
            break;
        }
    }
    return table;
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
    config.m_UmaFunctionPointers = fields.U64(0x140);

    config.m_TrailingOffset = available >= 0x148 ? 0x148 : KnownStructureSize();
    if (available > config.m_TrailingOffset) {
        config.m_Trailing.assign(region->begin() + config.m_TrailingOffset,
                                 region->begin() + available);
    }

    const std::uint32_t stride = config.GuardFunctionTableStride();
    std::vector<std::string> warnings;
    config.m_GuardCfFunctions = ReadGuardTable(image, config.m_GuardCFFunctionTable,
                                               config.m_GuardCFFunctionCount, stride, warnings,
                                               &config.m_GuardCfFunctionFlags);
    std::vector<std::uint32_t> iatFlags;
    config.m_AddressTakenIatEntries =
        ReadGuardTable(image, config.m_GuardAddressTakenIatEntryTable,
                       config.m_GuardAddressTakenIatEntryCount, stride, warnings, &iatFlags);
    std::vector<std::uint32_t> longJumpFlags;
    config.m_LongJumpTargets = ReadGuardTable(image, config.m_GuardLongJumpTargetTable,
                                              config.m_GuardLongJumpTargetCount, stride, warnings,
                                              &longJumpFlags);
    std::vector<std::uint32_t> ehFlags;
    config.m_EhContinuations = ReadGuardTable(image, config.m_GuardEhContinuationTable,
                                              config.m_GuardEhContinuationCount, stride, warnings,
                                              &ehFlags);
    const auto indexFlags = [](const std::vector<Rva>& entries,
                               const std::vector<std::uint32_t>& flags,
                               std::map<Rva, std::uint32_t>& out) {
        for (std::size_t index = 0; index < entries.size() && index < flags.size(); ++index) {
            out[entries[index]] = flags[index];
        }
    };
    indexFlags(config.m_AddressTakenIatEntries, iatFlags, config.m_AddressTakenIatEntryFlags);
    indexFlags(config.m_LongJumpTargets, longJumpFlags, config.m_LongJumpTargetFlags);
    indexFlags(config.m_EhContinuations, ehFlags, config.m_EhContinuationFlags);
    if (config.m_SEHandlerTable != 0 && config.m_SEHandlerCount != 0) {
        const Va imageBase = image.ImageBase();
        if (config.m_SEHandlerTable < imageBase) {
            warnings.push_back("safeseh table address is below the image base");
        } else if (config.m_SEHandlerCount > limits::MaxGenericElements) {
            warnings.push_back("safeseh handler count exceeds limit");
        } else {
            const Rva tableRva = static_cast<Rva>(config.m_SEHandlerTable - imageBase);
            const std::optional<ByteView> bytes = image.TryReadRva(
                tableRva, config.m_SEHandlerCount * 4);
            if (!bytes.has_value()) {
                warnings.push_back("safeseh table lies outside the image");
            } else {
                const Reader tableReader(*bytes, "safeseh table");
                config.m_SafeSehHandlers.reserve(
                    static_cast<std::size_t>(config.m_SEHandlerCount));
                for (std::uint64_t index = 0; index < config.m_SEHandlerCount; ++index) {
                    config.m_SafeSehHandlers.push_back(tableReader.U32(index * 4));
                }
            }
        }
    }
    config.m_Enclave = ParseEnclave(image, config.m_EnclaveConfigurationPointer);
    config.m_VolatileMetadata =
        ParseVolatileMetadata(image, config.m_VolatileMetadataPointer);
    config.m_DynamicRelocations =
        ParseDynamicRelocations(image, config.m_DynamicValueRelocTable);
    for (const auto* auxiliary : {&config.m_Enclave.Warning, &config.m_VolatileMetadata.Warning,
                                  &config.m_DynamicRelocations.Warning}) {
        if (!auxiliary->empty()) {
            warnings.push_back(*auxiliary);
        }
    }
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

std::uint32_t LoadConfigDirectory::StructureSize() const noexcept {
    if (m_Size != 0) {
        return m_Size;
    }
    if (m_Status.Modified) {
        return m_TrailingOffset + static_cast<std::uint32_t>(m_Trailing.size());
    }
    return 0;
}

std::optional<Rva> LoadConfigDirectory::SecurityCookieRva(Va imageBase) const noexcept {
    if (m_SecurityCookie == 0 || m_SecurityCookie < imageBase) {
        return std::nullopt;
    }
    return static_cast<Rva>(m_SecurityCookie - imageBase);
}

bool LoadConfigDirectory::GuardCfEnabled() const noexcept {
    return (m_GuardFlags & (GuardCfInstrumented |
                            Raw(GuardFlags::CfwInstrumented) | GuardCfFunctionTablePresent)) != 0;
}

std::uint32_t LoadConfigDirectory::GuardFunctionTableStride() const noexcept {
    const std::uint32_t extra = (m_GuardFlags & GuardCfFunctionTableSizeMask) >> 28;
    return 4 + extra;
}

void LoadConfigDirectory::AddGuardCfFunction(Rva rva) {
    if (std::find(m_GuardCfFunctions.begin(), m_GuardCfFunctions.end(), rva) != m_GuardCfFunctions.end()) {
        return;
    }
    m_GuardCfFunctionFlags.resize(m_GuardCfFunctions.size(), 0);
    std::vector<std::pair<Rva, std::uint32_t>> entries;
    entries.reserve(m_GuardCfFunctions.size() + 1);
    for (std::size_t index = 0; index < m_GuardCfFunctions.size(); ++index) {
        entries.emplace_back(m_GuardCfFunctions[index], m_GuardCfFunctionFlags[index]);
    }
    entries.emplace_back(rva, 0);
    std::sort(entries.begin(), entries.end());
    m_GuardCfFunctions.clear();
    m_GuardCfFunctionFlags.clear();
    for (const auto& [address, flags] : entries) {
        m_GuardCfFunctions.push_back(address);
        m_GuardCfFunctionFlags.push_back(flags);
    }
    m_GuardCfTouched = true;
    MarkModified();
}

void LoadConfigDirectory::SetGuardCfFunctionFlags(Rva rva, std::uint32_t flags) {
    for (std::size_t index = 0; index < m_GuardCfFunctions.size(); ++index) {
        if (m_GuardCfFunctions[index] == rva) {
            m_GuardCfFunctionFlags.resize(m_GuardCfFunctions.size(), 0);
            m_GuardCfFunctionFlags[index] = flags;
            m_GuardCfTouched = true;
            MarkModified();
            return;
        }
    }
}

bool LoadConfigDirectory::RemoveGuardCfFunction(Rva rva) {
    for (std::size_t index = 0; index < m_GuardCfFunctions.size(); ++index) {
        if (m_GuardCfFunctions[index] == rva) {
            m_GuardCfFunctions.erase(m_GuardCfFunctions.begin() +
                                     static_cast<std::ptrdiff_t>(index));
            if (index < m_GuardCfFunctionFlags.size()) {
                m_GuardCfFunctionFlags.erase(m_GuardCfFunctionFlags.begin() +
                                             static_cast<std::ptrdiff_t>(index));
            }
            m_GuardCfTouched = true;
            MarkModified();
            return true;
        }
    }
    return false;
}

void LoadConfigDirectory::AddAddressTakenIatEntry(Rva rva) {
    if (std::find(m_AddressTakenIatEntries.begin(), m_AddressTakenIatEntries.end(), rva) !=
        m_AddressTakenIatEntries.end()) {
        return;
    }
    m_AddressTakenIatEntries.push_back(rva);
    std::sort(m_AddressTakenIatEntries.begin(), m_AddressTakenIatEntries.end());
    m_GuardAuxTouched = true;
    MarkModified();
}

bool LoadConfigDirectory::RemoveAddressTakenIatEntry(Rva rva) {
    const auto iterator = std::find(m_AddressTakenIatEntries.begin(),
                                    m_AddressTakenIatEntries.end(), rva);
    if (iterator == m_AddressTakenIatEntries.end()) {
        return false;
    }
    m_AddressTakenIatEntries.erase(iterator);
    m_GuardAuxTouched = true;
    MarkModified();
    return true;
}

void LoadConfigDirectory::AddLongJumpTarget(Rva rva) {
    if (std::find(m_LongJumpTargets.begin(), m_LongJumpTargets.end(), rva) !=
        m_LongJumpTargets.end()) {
        return;
    }
    m_LongJumpTargets.push_back(rva);
    std::sort(m_LongJumpTargets.begin(), m_LongJumpTargets.end());
    m_GuardAuxTouched = true;
    MarkModified();
}

bool LoadConfigDirectory::RemoveLongJumpTarget(Rva rva) {
    const auto iterator = std::find(m_LongJumpTargets.begin(), m_LongJumpTargets.end(), rva);
    if (iterator == m_LongJumpTargets.end()) {
        return false;
    }
    m_LongJumpTargets.erase(iterator);
    m_GuardAuxTouched = true;
    MarkModified();
    return true;
}

void LoadConfigDirectory::AddEhContinuation(Rva rva) {
    if (std::find(m_EhContinuations.begin(), m_EhContinuations.end(), rva) !=
        m_EhContinuations.end()) {
        return;
    }
    m_EhContinuations.push_back(rva);
    std::sort(m_EhContinuations.begin(), m_EhContinuations.end());
    m_GuardAuxTouched = true;
    MarkModified();
}

bool LoadConfigDirectory::RemoveEhContinuation(Rva rva) {
    const auto iterator = std::find(m_EhContinuations.begin(), m_EhContinuations.end(), rva);
    if (iterator == m_EhContinuations.end()) {
        return false;
    }
    m_EhContinuations.erase(iterator);
    m_GuardAuxTouched = true;
    MarkModified();
    return true;
}

void LoadConfigDirectory::AddSafeSehHandler(Rva rva) {
    if (std::find(m_SafeSehHandlers.begin(), m_SafeSehHandlers.end(), rva) !=
        m_SafeSehHandlers.end()) {
        return;
    }
    m_SafeSehHandlers.push_back(rva);
    std::sort(m_SafeSehHandlers.begin(), m_SafeSehHandlers.end());
    m_SafeSehModified = true;
    MarkModified();
}

bool LoadConfigDirectory::RemoveSafeSehHandler(Rva rva) {
    const auto iterator = std::find(m_SafeSehHandlers.begin(), m_SafeSehHandlers.end(), rva);
    if (iterator == m_SafeSehHandlers.end()) {
        return false;
    }
    m_SafeSehHandlers.erase(iterator);
    m_SafeSehModified = true;
    MarkModified();
    return true;
}

void LoadConfigDirectory::SetGuardFlags(std::uint32_t flags) {
    const std::uint32_t oldStride = GuardFunctionTableStride();
    const std::uint32_t newStride =
        4 + ((flags & GuardCfFunctionTableSizeMask) >> 28);
    if (oldStride != newStride) {
        // The entry size is shared by every guard table, so existing tables have to be rewritten
        // at the new stride instead of leaving their bytes at the old width.
        if (!m_GuardCfFunctions.empty()) {
            m_GuardCfTouched = true;
        }
        if (!m_AddressTakenIatEntries.empty() || !m_LongJumpTargets.empty() ||
            !m_EhContinuations.empty()) {
            m_GuardAuxTouched = true;
        }
    }
    m_GuardFlags = flags;
    MarkModified();
}

void LoadConfigDirectory::SetGuardFunctionPointers(Va checkFunction, Va dispatchFunction) {
    m_GuardCfCheckFunctionPointer = checkFunction;
    m_GuardCfDispatchFunctionPointer = dispatchFunction;
    MarkModified();
}

void LoadConfigDirectory::SetCodeIntegrity(const CodeIntegrity& integrity) {
    m_CodeIntegrity = integrity;
    MarkModified();
}

void LoadConfigDirectory::MarkModified() {
    m_Status.Present = true;
    m_Status.Parsed = true;
    m_Status.MarkModified();
}

std::vector<std::string> LoadConfigDirectory::ConsistencyIssues() const {
    std::vector<std::string> issues;
    if (m_Size != 0 && m_Size < 0x40) {
        issues.push_back("load config structure size 0x" + Hex(m_Size) + " is unusual");
    }
    if (GuardCfEnabled() && m_GuardCFFunctionTable == 0) {
        issues.push_back("guard cf is enabled but the function table is missing");
    }
    if (!GuardCfEnabled() && !m_GuardCfFunctions.empty()) {
        issues.push_back("guard function entries exist but guard cf is not enabled");
    }
    if (m_GuardCFFunctionTable != 0 &&
        (m_GuardFlags & GuardCfFunctionTablePresent) == 0) {
        issues.push_back("guard cf function table is present but its flag is clear");
    }
    if ((m_GuardFlags & Raw(GuardFlags::GuardEhContinuationTablePresent)) != 0 &&
        m_GuardEhContinuationTable == 0 && m_GuardEhContinuationCount != 0) {
        issues.push_back("guard eh continuation table flag is set but the table is missing");
    }
    if ((m_GuardFlags & Raw(GuardFlags::XfgEnable)) != 0 && m_GuardXfgCheckFunctionPointer == 0) {
        issues.push_back("xfg is enabled but the check function pointer is missing");
    }
    if ((m_GuardFlags & Raw(GuardFlags::RfEnable)) != 0 && m_GuardRfFailureRoutine == 0) {
        issues.push_back("guard rf is enabled but the failure routine is missing");
    }
    if ((m_SEHandlerTable == 0) != (m_SEHandlerCount == 0)) {
        issues.push_back("safeseh table pointer and count are inconsistent");
    }
    if (m_SEHandlerCount != 0 && !m_SafeSehHandlers.empty() &&
        m_SEHandlerCount != m_SafeSehHandlers.size()) {
        issues.push_back("safeseh handler count does not match the parsed table");
    }
    if (!std::is_sorted(m_SafeSehHandlers.begin(), m_SafeSehHandlers.end())) {
        issues.push_back("safeseh handler table is not sorted");
    }
    if (!std::is_sorted(m_AddressTakenIatEntries.begin(), m_AddressTakenIatEntries.end())) {
        issues.push_back("guard address-taken iat table is not sorted");
    }
    if (!std::is_sorted(m_LongJumpTargets.begin(), m_LongJumpTargets.end())) {
        issues.push_back("guard long-jump target table is not sorted");
    }
    if (!std::is_sorted(m_EhContinuations.begin(), m_EhContinuations.end())) {
        issues.push_back("guard eh continuation table is not sorted");
    }
    const auto checkTablePair = [&issues](const char* name, Va table, std::uint64_t count) {
        if ((table == 0) != (count == 0)) {
            issues.push_back(std::string(name) + " table pointer and count are inconsistent");
        }
        if (table != 0 && (table & 3u) != 0) {
            issues.push_back(std::string(name) + " table address is not 4-byte aligned");
        }
    };
    checkTablePair("guard cf function", m_GuardCFFunctionTable, m_GuardCFFunctionCount);
    checkTablePair("guard address-taken iat", m_GuardAddressTakenIatEntryTable,
                   m_GuardAddressTakenIatEntryCount);
    checkTablePair("guard long-jump target", m_GuardLongJumpTargetTable,
                   m_GuardLongJumpTargetCount);
    checkTablePair("guard eh continuation", m_GuardEhContinuationTable,
                   m_GuardEhContinuationCount);
    const auto checkCount = [&issues](const char* name, std::uint64_t declared,
                                      const std::vector<Rva>& decoded) {
        if (!decoded.empty() && declared != decoded.size()) {
            issues.push_back(std::string(name) + " count does not match the parsed table");
        }
    };
    checkCount("guard cf function", m_GuardCFFunctionCount, m_GuardCfFunctions);
    checkCount("guard address-taken iat", m_GuardAddressTakenIatEntryCount,
               m_AddressTakenIatEntries);
    checkCount("guard long-jump target", m_GuardLongJumpTargetCount, m_LongJumpTargets);
    checkCount("guard eh continuation", m_GuardEhContinuationCount, m_EhContinuations);
    const auto checkDuplicates = [&issues](const char* name, const std::vector<Rva>& entries) {
        if (std::adjacent_find(entries.begin(), entries.end()) != entries.end()) {
            issues.push_back(std::string(name) + " table contains duplicate entries");
        }
    };
    checkDuplicates("guard cf function", m_GuardCfFunctions);
    checkDuplicates("guard address-taken iat", m_AddressTakenIatEntries);
    checkDuplicates("guard long-jump target", m_LongJumpTargets);
    checkDuplicates("guard eh continuation", m_EhContinuations);
    checkDuplicates("safeseh handler", m_SafeSehHandlers);
    if (!m_GuardCfFunctions.empty() &&
        m_GuardCfFunctionFlags.size() != m_GuardCfFunctions.size()) {
        issues.push_back("guard cf function flags do not match the parsed table");
    }
    if (m_GuardLongJumpTargetTable != 0 &&
        !HasFlag(m_GuardFlags, GuardFlags::CfLongJumpTablePresent)) {
        issues.push_back("long-jump table is present but its flag is clear");
    }
    if (m_GuardEhContinuationTable != 0 &&
        !HasFlag(m_GuardFlags, GuardFlags::GuardEhContinuationTablePresent)) {
        issues.push_back("guard eh continuation table is present but its flag is clear");
    }
    if (m_Enclave.Present && !m_Enclave.Warning.empty()) {
        issues.push_back("enclave configuration: " + m_Enclave.Warning);
    }
    if (m_VolatileMetadata.Present && !m_VolatileMetadata.Warning.empty()) {
        issues.push_back("volatile metadata: " + m_VolatileMetadata.Warning);
    }
    if (m_DynamicRelocations.Present && !m_DynamicRelocations.Warning.empty()) {
        issues.push_back("dynamic relocation table: " + m_DynamicRelocations.Warning);
    }
    if (m_SecurityCookie == 0) {
        issues.push_back("image has no security cookie");
    }
    return issues;
}

DirectoryBlob LoadConfigDirectory::Serialize() const {
    DirectoryBlob blob;
    std::uint32_t size = m_TrailingOffset + static_cast<std::uint32_t>(m_Trailing.size());
    if (m_Size > size) {
        // A newer load config revision: keep the declared size and the untouched tail.
        size = m_Size;
    }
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
        blob.PutBytes(m_TrailingOffset, AsBytes(m_Trailing));
    }
    if (size >= 0x148) {
        blob.PutU64(0x140, m_UmaFunctionPointers);
    }

    std::vector<std::pair<Rva, std::uint32_t>> guardEntries;
    guardEntries.reserve(m_GuardCfFunctions.size());
    for (std::size_t index = 0; index < m_GuardCfFunctions.size(); ++index) {
        const std::uint32_t flags = index < m_GuardCfFunctionFlags.size()
                                        ? m_GuardCfFunctionFlags[index]
                                        : 0;
        guardEntries.emplace_back(m_GuardCfFunctions[index], flags);
    }
    std::sort(guardEntries.begin(), guardEntries.end());
    std::uint32_t guardFlags = m_GuardFlags;

    if (m_GuardCfTouched) {
        if (!guardEntries.empty()) {
            blob.AlignTo(16);
            const std::uint64_t offset = blob.Data.size();
            const std::uint32_t stride = GuardFunctionTableStride();
            for (const auto& [rva, flags] : guardEntries) {
                blob.AppendU32(rva);
                for (std::uint32_t byte = 4; byte < stride; ++byte) {
                    blob.AppendU8(static_cast<std::uint8_t>((flags >> ((byte - 4) * 8)) & 0xFF));
                }
            }
            blob.PutU64(0x80, offset);
            blob.AddVaPatch(0x80);
            blob.PutU64(0x88, guardEntries.size());
            guardFlags |= GuardCfFunctionTablePresent;
        } else {
            blob.PutU64(0x80, 0);
            blob.PutU64(0x88, 0);
            guardFlags &= ~GuardCfFunctionTablePresent;
        }
    }
    if (m_GuardAuxTouched) {
        // All guard tables share the stride encoded in GuardFlags, including the flag bytes that
        // follow each RVA in a multi-byte table.
        const std::uint32_t entryStride = GuardFunctionTableStride();
        const auto appendGuardEntry = [&blob, entryStride](Rva rva, std::uint32_t flags) {
            blob.AppendU32(rva);
            for (std::uint32_t byte = 4; byte < entryStride; ++byte) {
                blob.AppendU8(static_cast<std::uint8_t>((flags >> ((byte - 4) * 8)) & 0xFF));
            }
        };
        const auto preservedFlags = [](const std::map<Rva, std::uint32_t>& flags, Rva rva) {
            const auto iterator = flags.find(rva);
            return iterator == flags.end() ? 0u : iterator->second;
        };
        if (!m_AddressTakenIatEntries.empty()) {
            blob.AlignTo(8);
            const std::uint64_t offset = blob.Data.size();
            for (const Rva rva : m_AddressTakenIatEntries) {
                appendGuardEntry(rva, preservedFlags(m_AddressTakenIatEntryFlags, rva));
            }
            blob.PutU64(0xA0, offset);
            blob.AddVaPatch(0xA0);
            blob.PutU64(0xA8, m_AddressTakenIatEntries.size());
        } else {
            blob.PutU64(0xA0, 0);
            blob.PutU64(0xA8, 0);
        }
        if (!m_LongJumpTargets.empty()) {
            blob.AlignTo(8);
            const std::uint64_t offset = blob.Data.size();
            for (const Rva rva : m_LongJumpTargets) {
                appendGuardEntry(rva, preservedFlags(m_LongJumpTargetFlags, rva));
            }
            blob.PutU64(0xB0, offset);
            blob.AddVaPatch(0xB0);
            blob.PutU64(0xB8, m_LongJumpTargets.size());
        } else {
            blob.PutU64(0xB0, 0);
            blob.PutU64(0xB8, 0);
        }
        if (!m_EhContinuations.empty()) {
            blob.AlignTo(8);
            const std::uint64_t offset = blob.Data.size();
            for (const Rva rva : m_EhContinuations) {
                appendGuardEntry(rva, preservedFlags(m_EhContinuationFlags, rva));
            }
            blob.PutU64(0x108, offset);
            blob.AddVaPatch(0x108);
            blob.PutU64(0x110, m_EhContinuations.size());
            guardFlags |= Raw(GuardFlags::GuardEhContinuationTablePresent);
        } else {
            blob.PutU64(0x108, 0);
            blob.PutU64(0x110, 0);
            guardFlags &= ~Raw(GuardFlags::GuardEhContinuationTablePresent);
        }
    }

    if (m_SafeSehModified) {
        if (!m_SafeSehHandlers.empty()) {
            blob.AlignTo(4);
            const std::uint64_t offset = blob.Data.size();
            for (const Rva rva : m_SafeSehHandlers) {
                const std::uint64_t slot = blob.AppendU32(rva);
                blob.AddRvaToVaPatch(static_cast<std::size_t>(slot));
            }
            blob.PutU64(0x60, offset);
            blob.AddVaPatch(0x60);
            blob.PutU64(0x68, m_SafeSehHandlers.size());
        } else {
            blob.PutU64(0x60, 0);
            blob.PutU64(0x68, 0);
        }
    }

    blob.PutU32(0x90, guardFlags);

    // Pointer fields that remain inside known image locations are preserved verbatim (no patch),
    // because their targets are not moved by WEFE.
    return blob;
}

} // namespace wefe
