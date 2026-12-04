#pragma once

#include <cstdint>
#include <string>
#include <vector>

#include "wefe/directories.hpp"
#include "wefe/headers.hpp"
#include "wefe/types.hpp"

namespace wefe {

class PeImage;

struct ClrHeader {
    std::uint32_t Size = 0;
    std::uint16_t MajorRuntimeVersion = 0;
    std::uint16_t MinorRuntimeVersion = 0;
    DataDirectory Metadata;
    std::uint32_t Flags = 0;
    std::uint32_t EntryPointToken = 0;
    DataDirectory Resources;
    DataDirectory StrongNameSignature;
    DataDirectory CodeManagerTable;
    DataDirectory VTableFixups;
    DataDirectory ExportAddressTableJumps;
    DataDirectory ManagedNativeHeader;
};

struct ClrStream {
    std::string Name;
    std::uint32_t Offset = 0;
    std::uint32_t Size = 0;
};

// Width in bytes of the indexes stored in metadata table rows.
struct ClrHeapSizes {
    std::uint8_t String = 2;
    std::uint8_t Guid = 2;
    std::uint8_t Blob = 2;
};

class ClrRuntime {
public:
    ClrRuntime() = default;

    [[nodiscard]] static ClrRuntime Parse(const PeImage& image);

    [[nodiscard]] const DirectoryStatus& Status() const noexcept { return m_Status; }

    [[nodiscard]] bool Present() const noexcept { return m_Status.Present; }

    [[nodiscard]] bool Parsed() const noexcept { return m_Status.Parsed; }

    [[nodiscard]] const std::string& Warning() const noexcept { return m_Status.Warning; }

    [[nodiscard]] const ClrHeader& Header() const noexcept { return m_Header; }

    [[nodiscard]] const std::string& MetadataVersion() const noexcept { return m_MetadataVersion; }

    [[nodiscard]] const std::vector<ClrStream>& Streams() const noexcept { return m_Streams; }

    [[nodiscard]] const ClrStream* FindStream(std::string_view name) const;

    [[nodiscard]] const Bytes& Metadata() const noexcept { return m_Metadata; }

    [[nodiscard]] const Bytes& StreamData(std::string_view name) const;

    [[nodiscard]] bool IsManaged() const noexcept { return m_Status.Parsed; }

    [[nodiscard]] bool IsIlOnly() const noexcept { return (m_Header.Flags & 0x1) != 0; }

    [[nodiscard]] bool IsStrongNameSigned() const noexcept { return m_Header.StrongNameSignature.Present(); }

    [[nodiscard]] bool HasTableStream() const noexcept { return !m_TableRowCounts.empty(); }

    [[nodiscard]] const ClrHeapSizes& Heaps() const noexcept { return m_Heaps; }

    // Row counts for all 64 metadata tables, indexed by table number (ECMA-335 II.22).
    [[nodiscard]] const std::vector<std::uint32_t>& TableRowCounts() const noexcept {
        return m_TableRowCounts;
    }

    [[nodiscard]] std::uint32_t RowCount(std::uint8_t table) const noexcept;

    // Module name taken from the Module table, empty when the table stream is not readable.
    [[nodiscard]] const std::string& ModuleName() const noexcept { return m_ModuleName; }

    // Heap accessors. Offsets and indexes are the values stored in table rows.
    [[nodiscard]] std::string String(std::uint32_t offset) const;

    [[nodiscard]] ByteView Blob(std::uint32_t offset) const;

    [[nodiscard]] std::string UserString(std::uint32_t offset) const;

    [[nodiscard]] Bytes Guid(std::uint32_t index) const;

    [[nodiscard]] std::vector<std::string> ConsistencyIssues() const;

private:
    void ReadTableStream(const Bytes& stream);

    DirectoryStatus m_Status;
    ClrHeader m_Header;
    std::string m_MetadataVersion;
    std::vector<ClrStream> m_Streams;
    Bytes m_Metadata;
    std::vector<Bytes> m_StreamPayloads;
    ClrHeapSizes m_Heaps;
    std::vector<std::uint32_t> m_TableRowCounts;
    std::string m_ModuleName;
};

} // namespace wefe
