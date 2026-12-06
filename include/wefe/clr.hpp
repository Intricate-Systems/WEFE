#pragma once

#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <string_view>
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

// Column types used by the ECMA-335 metadata tables. Values are stored as the raw little-endian
// number, so coded indexes keep their tag in the low bits.
enum class ClrColumnKind : std::uint8_t {
    U8,
    U16,
    U32,
    String,
    Guid,
    Blob,
    Table,
    Coded,
};

enum class ClrCodedIndex : std::uint8_t {
    TypeDefOrRef,
    HasConstant,
    HasCustomAttribute,
    HasFieldMarshal,
    HasDeclSecurity,
    MemberRefParent,
    HasSemantics,
    MethodDefOrRef,
    MemberForwarded,
    Implementation,
    CustomAttributeType,
    ResolutionScope,
    TypeOrMethodDef,
    HasCustomDebugInformation,
};

struct ClrColumn {
    const char* Name = "";
    ClrColumnKind Kind = ClrColumnKind::U32;
    // Target table for ClrColumnKind::Table.
    std::uint8_t Table = 0;
    // Coded index definition for ClrColumnKind::Coded.
    ClrCodedIndex Coded = ClrCodedIndex::TypeDefOrRef;
};

struct ClrTableSchema {
    const char* Name = "";
    std::vector<ClrColumn> Columns;
};

// Schema of an ECMA-335 metadata table (0x00-0x2C and the portable PDB tables 0x30-0x37).
// Returns nullptr for the unused numbers.
[[nodiscard]] const ClrTableSchema* ClrSchema(std::uint8_t table) noexcept;

struct ClrCodedTarget {
    std::uint8_t Table = 0;
    std::uint32_t Row = 0;
};

[[nodiscard]] std::uint32_t EncodeClrCodedIndex(ClrCodedIndex coded, std::uint8_t table,
                                                std::uint32_t row);
[[nodiscard]] std::optional<ClrCodedTarget> DecodeClrCodedIndex(ClrCodedIndex coded,
                                                                std::uint32_t value) noexcept;

struct ClrTable {
    std::uint8_t Index = 0;
    // One entry per row, one value per schema column.
    std::vector<std::vector<std::uint32_t>> Rows;
};

class ClrRuntime {
public:
    ClrRuntime() = default;

    [[nodiscard]] static ClrRuntime Parse(const PeImage& image);

    [[nodiscard]] const DirectoryStatus& Status() const noexcept { return m_Status; }

    [[nodiscard]] bool Present() const noexcept { return m_Status.Present; }

    [[nodiscard]] bool Parsed() const noexcept { return m_Status.Parsed; }

    [[nodiscard]] bool Modified() const noexcept { return m_Status.Modified; }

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

    // ---- decoded tables ------------------------------------------------------------------

    // Decoded rows of every table that has a schema and at least one row.
    [[nodiscard]] const std::vector<ClrTable>& Tables() const noexcept { return m_Tables; }

    [[nodiscard]] const ClrTable* FindTable(std::uint8_t table) const;

    // Width in bytes of one column, derived from the row counts as ECMA-335 II.22 requires.
    [[nodiscard]] std::uint32_t ColumnWidth(std::uint8_t table, std::uint32_t column) const;

    [[nodiscard]] std::uint64_t SortedMask() const noexcept { return m_SortedMask; }

    // ---- table and heap editing ----------------------------------------------------------

    // Appends a string to the #Strings heap and returns its offset. Identical text is reused.
    std::uint32_t AddString(std::string_view text);

    // Appends a blob to the #Blob heap and returns its offset.
    std::uint32_t AddBlob(ByteView data);

    // Appends a 16-byte GUID to the #GUID heap and returns its one-based index.
    std::uint32_t AddGuid(ByteView guid);

    // Sets one cell of a decoded table. Returns false when the row or column does not exist.
    bool SetCell(std::uint8_t table, std::uint32_t row, std::uint32_t column, std::uint32_t value);

    // Appends a zero-filled row and returns its index.
    std::uint32_t AddRow(std::uint8_t table);

    // Rewrites the Module table name, appending the text to the #Strings heap.
    bool SetModuleName(std::string_view name);

    // Rebuilds the metadata root with the current tables and heaps. Throws Error when the image
    // has no readable metadata or carries a table without a known schema.
    [[nodiscard]] Bytes SerializeMetadata() const;

    // Marks the metadata as edited so the writer republishes it and patches the CLR header.
    void MarkModified();

private:
    void ReadTableStream(const Bytes& stream);
    void ReadTables(const Bytes& stream, std::size_t tableBase);
    [[nodiscard]] bool TableFitsSchema(std::uint8_t table) const noexcept;

    DirectoryStatus m_Status;
    ClrHeader m_Header;
    std::string m_MetadataVersion;
    std::vector<ClrStream> m_Streams;
    Bytes m_Metadata;
    std::vector<Bytes> m_StreamPayloads;
    ClrHeapSizes m_Heaps;
    std::vector<std::uint32_t> m_TableRowCounts;
    std::string m_ModuleName;
    std::vector<std::string> m_Issues;

    std::vector<ClrTable> m_Tables;
    std::uint64_t m_ValidMask = 0;
    std::uint64_t m_SortedMask = 0;
    std::uint32_t m_TableReserved = 0;
    std::uint8_t m_HeapSizesByte = 0;
    std::uint8_t m_TableMajorVersion = 2;
    std::uint8_t m_TableMinorVersion = 0;
    std::string m_TableStreamName = "#~";

    // Heap payloads, grown in place by the editing helpers.
    Bytes m_StringHeap;
    Bytes m_UserStringHeap;
    Bytes m_GuidHeap;
    Bytes m_BlobHeap;
    Bytes m_MetadataVersionRaw;
    std::uint16_t m_MetadataFlags = 0;
    std::map<std::string, std::uint32_t> m_StringIndex;
};

} // namespace wefe
