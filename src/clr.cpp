#include "wefe/clr.hpp"

#include <algorithm>
#include <array>
#include <cstring>
#include <optional>
#include <string>
#include <utility>

#include "wefe/error.hpp"
#include "wefe/image.hpp"
#include "wefe/limits.hpp"
#include "wefe/text.hpp"

namespace wefe {

namespace {

inline constexpr std::size_t ClrHeaderSize = 72;
inline constexpr std::uint32_t MetadataSignature = 0x424A5342u; // "BSJB"
inline constexpr std::uint32_t MaxTableRows = 0x00FFFFFFu;

// Compact length prefix used by the blob and user string heaps.
std::optional<std::pair<std::uint32_t, std::size_t>> ReadCompressedLength(ByteView data,
                                                                         std::size_t offset) {
    if (offset >= data.size()) {
        return std::nullopt;
    }
    const std::uint8_t first = data[offset];
    if ((first & 0x80) == 0) {
        return std::make_pair(static_cast<std::uint32_t>(first), std::size_t{1});
    }
    if ((first & 0xC0) == 0x80) {
        if (offset + 1 >= data.size()) {
            return std::nullopt;
        }
        const std::uint32_t value = (static_cast<std::uint32_t>(first & 0x3F) << 8) | data[offset + 1];
        return std::make_pair(value, std::size_t{2});
    }
    if ((first & 0xE0) == 0xC0) {
        if (offset + 3 >= data.size()) {
            return std::nullopt;
        }
        const std::uint32_t value = (static_cast<std::uint32_t>(first & 0x1F) << 24) |
                                    (static_cast<std::uint32_t>(data[offset + 1]) << 16) |
                                    (static_cast<std::uint32_t>(data[offset + 2]) << 8) |
                                    data[offset + 3];
        return std::make_pair(value, std::size_t{4});
    }
    return std::nullopt;
}

void AppendCompressedLength(Bytes& out, std::uint32_t value) {
    if (value < 0x80) {
        out.push_back(static_cast<std::uint8_t>(value));
    } else if (value < 0x4000) {
        out.push_back(static_cast<std::uint8_t>(0x80 | (value >> 8)));
        out.push_back(static_cast<std::uint8_t>(value & 0xFF));
    } else {
        out.push_back(static_cast<std::uint8_t>(0xC0 | ((value >> 24) & 0x1F)));
        out.push_back(static_cast<std::uint8_t>((value >> 16) & 0xFF));
        out.push_back(static_cast<std::uint8_t>((value >> 8) & 0xFF));
        out.push_back(static_cast<std::uint8_t>(value & 0xFF));
    }
}

std::string Utf16ToUtf8(ByteView data) {
    std::string text;
    text.reserve(data.size() / 2);
    for (std::size_t index = 0; index + 1 < data.size(); index += 2) {
        std::uint32_t code = static_cast<std::uint32_t>(data[index]) |
                             (static_cast<std::uint32_t>(data[index + 1]) << 8);
        if (code >= 0xD800 && code <= 0xDBFF && index + 3 < data.size()) {
            const std::uint32_t low = static_cast<std::uint32_t>(data[index + 2]) |
                                      (static_cast<std::uint32_t>(data[index + 3]) << 8);
            if (low >= 0xDC00 && low <= 0xDFFF) {
                code = 0x10000 + ((code - 0xD800) << 10) + (low - 0xDC00);
                index += 2;
            }
        }
        if (code < 0x80) {
            text.push_back(static_cast<char>(code));
        } else if (code < 0x800) {
            text.push_back(static_cast<char>(0xC0 | (code >> 6)));
            text.push_back(static_cast<char>(0x80 | (code & 0x3F)));
        } else if (code < 0x10000) {
            text.push_back(static_cast<char>(0xE0 | (code >> 12)));
            text.push_back(static_cast<char>(0x80 | ((code >> 6) & 0x3F)));
            text.push_back(static_cast<char>(0x80 | (code & 0x3F)));
        } else {
            text.push_back(static_cast<char>(0xF0 | (code >> 18)));
            text.push_back(static_cast<char>(0x80 | ((code >> 12) & 0x3F)));
            text.push_back(static_cast<char>(0x80 | ((code >> 6) & 0x3F)));
            text.push_back(static_cast<char>(0x80 | (code & 0x3F)));
        }
    }
    return text;
}

std::uint32_t ReadUnsigned(ByteView data, std::size_t width) {
    std::uint32_t value = 0;
    for (std::size_t index = 0; index < width; ++index) {
        value |= static_cast<std::uint32_t>(data[index]) << (index * 8);
    }
    return value;
}

void AppendUnsigned(Bytes& out, std::uint32_t value, std::size_t width) {
    for (std::size_t index = 0; index < width; ++index) {
        out.push_back(static_cast<std::uint8_t>((value >> (index * 8)) & 0xFF));
    }
}

// ---- ECMA-335 table schemas ------------------------------------------------------------

struct CodedSpec {
    std::uint8_t Bits = 2;
    std::vector<std::uint8_t> Tables;
};

const CodedSpec& CodedSpecification(ClrCodedIndex coded) {
    static const std::array<CodedSpec, 14> specs{{
        // TypeDefOrRef
        {2, {0x02, 0x01, 0x1B}},
        // HasConstant
        {2, {0x04, 0x08, 0x17}},
        // HasCustomAttribute
        {5, {0x06, 0x04, 0x01, 0x02, 0x08, 0x09, 0x0A, 0x00, 0x0E, 0x17, 0x14, 0x11,
             0x1A, 0x1B, 0x20, 0x23, 0x26, 0x27, 0x28, 0x2A, 0x2C, 0x2B}},
        // HasFieldMarshal
        {1, {0x04, 0x08}},
        // HasDeclSecurity
        {2, {0x02, 0x06, 0x20}},
        // MemberRefParent
        {3, {0x02, 0x01, 0x1A, 0x06, 0x1B}},
        // HasSemantics
        {1, {0x14, 0x17}},
        // MethodDefOrRef
        {1, {0x06, 0x0A}},
        // MemberForwarded
        {1, {0x04, 0x06}},
        // Implementation
        {2, {0x26, 0x23, 0x27}},
        // CustomAttributeType
        {3, {0x06, 0x0A}},
        // ResolutionScope
        {2, {0x00, 0x1A, 0x23, 0x01}},
        // TypeOrMethodDef
        {1, {0x02, 0x06}},
        // HasCustomDebugInformation
        {5, {0x06, 0x04, 0x01, 0x02, 0x08, 0x09, 0x0A, 0x00, 0x0E, 0x17, 0x14, 0x11,
             0x1A, 0x1B, 0x20, 0x23, 0x26, 0x27, 0x28, 0x2A, 0x2C, 0x2B, 0x30, 0x32,
             0x33, 0x34, 0x35}},
    }};
    const std::size_t index = static_cast<std::size_t>(coded);
    return specs[index < specs.size() ? index : 0];
}

const std::vector<ClrTableSchema>& Schemas() {
    const auto column = [](const char* name, ClrColumnKind kind) {
        ClrColumn column;
        column.Name = name;
        column.Kind = kind;
        return column;
    };
    const auto tableColumn = [](const char* name, std::uint8_t table) {
        ClrColumn column;
        column.Name = name;
        column.Kind = ClrColumnKind::Table;
        column.Table = table;
        return column;
    };
    const auto codedColumn = [](const char* name, ClrCodedIndex coded) {
        ClrColumn column;
        column.Name = name;
        column.Kind = ClrColumnKind::Coded;
        column.Coded = coded;
        return column;
    };
    const auto schema = [](const char* name, std::initializer_list<ClrColumn> columns) {
        ClrTableSchema result;
        result.Name = name;
        result.Columns.assign(columns.begin(), columns.end());
        return result;
    };

    static const std::vector<ClrTableSchema> schemas = [&]() {
        std::vector<ClrTableSchema> out(64);
        out[0x00] = schema("Module", {column("Generation", ClrColumnKind::U16),
                                      column("Name", ClrColumnKind::String),
                                      column("Mvid", ClrColumnKind::Guid),
                                      column("EncId", ClrColumnKind::Guid),
                                      column("EncBaseId", ClrColumnKind::Guid)});
        out[0x01] = schema("TypeRef", {codedColumn("ResolutionScope", ClrCodedIndex::ResolutionScope),
                                       column("Name", ClrColumnKind::String),
                                       column("Namespace", ClrColumnKind::String)});
        out[0x02] = schema("TypeDef", {column("Flags", ClrColumnKind::U32),
                                       column("Name", ClrColumnKind::String),
                                       column("Namespace", ClrColumnKind::String),
                                       codedColumn("Extends", ClrCodedIndex::TypeDefOrRef),
                                       tableColumn("FieldList", 0x04),
                                       tableColumn("MethodList", 0x06)});
        out[0x03] = schema("FieldPtr", {tableColumn("Field", 0x04)});
        out[0x04] = schema("Field", {column("Flags", ClrColumnKind::U16),
                                     column("Name", ClrColumnKind::String),
                                     column("Signature", ClrColumnKind::Blob)});
        out[0x05] = schema("MethodPtr", {tableColumn("Method", 0x06)});
        out[0x06] = schema("MethodDef", {column("RVA", ClrColumnKind::U32),
                                         column("ImplFlags", ClrColumnKind::U16),
                                         column("Flags", ClrColumnKind::U16),
                                         column("Name", ClrColumnKind::String),
                                         column("Signature", ClrColumnKind::Blob),
                                         tableColumn("ParamList", 0x08)});
        out[0x07] = schema("ParamPtr", {tableColumn("Param", 0x08)});
        out[0x08] = schema("Param", {column("Flags", ClrColumnKind::U16),
                                     column("Sequence", ClrColumnKind::U16),
                                     column("Name", ClrColumnKind::String)});
        out[0x09] = schema("InterfaceImpl", {tableColumn("Class", 0x02),
                                             codedColumn("Interface", ClrCodedIndex::TypeDefOrRef)});
        out[0x0A] = schema("MemberRef", {codedColumn("Class", ClrCodedIndex::MemberRefParent),
                                         column("Name", ClrColumnKind::String),
                                         column("Signature", ClrColumnKind::Blob)});
        out[0x0B] = schema("Constant", {column("Type", ClrColumnKind::U16),
                                        codedColumn("Parent", ClrCodedIndex::HasConstant),
                                        column("Value", ClrColumnKind::Blob)});
        out[0x0C] = schema("CustomAttribute",
                           {codedColumn("Parent", ClrCodedIndex::HasCustomAttribute),
                            codedColumn("Type", ClrCodedIndex::CustomAttributeType),
                            column("Value", ClrColumnKind::Blob)});
        out[0x0D] = schema("FieldMarshal", {codedColumn("Parent", ClrCodedIndex::HasFieldMarshal),
                                            column("NativeType", ClrColumnKind::Blob)});
        out[0x0E] = schema("DeclSecurity", {column("Action", ClrColumnKind::U16),
                                            codedColumn("Parent", ClrCodedIndex::HasDeclSecurity),
                                            column("PermissionSet", ClrColumnKind::Blob)});
        out[0x0F] = schema("ClassLayout", {column("PackingSize", ClrColumnKind::U16),
                                           column("ClassSize", ClrColumnKind::U32),
                                           tableColumn("Parent", 0x02)});
        out[0x10] = schema("FieldLayout", {column("Offset", ClrColumnKind::U32),
                                           tableColumn("Field", 0x04)});
        out[0x11] = schema("StandAloneSig", {column("Signature", ClrColumnKind::Blob)});
        out[0x12] = schema("EventMap", {tableColumn("Parent", 0x02), tableColumn("EventList", 0x14)});
        out[0x13] = schema("EventPtr", {tableColumn("Event", 0x14)});
        out[0x14] = schema("Event", {column("EventFlags", ClrColumnKind::U16),
                                     column("Name", ClrColumnKind::String),
                                     codedColumn("EventType", ClrCodedIndex::TypeDefOrRef)});
        out[0x15] = schema("PropertyMap", {tableColumn("Parent", 0x02),
                                           tableColumn("PropertyList", 0x17)});
        out[0x16] = schema("PropertyPtr", {tableColumn("Property", 0x17)});
        out[0x17] = schema("Property", {column("Flags", ClrColumnKind::U16),
                                        column("Name", ClrColumnKind::String),
                                        column("Type", ClrColumnKind::Blob)});
        out[0x18] = schema("MethodSemantics", {column("Semantics", ClrColumnKind::U16),
                                               tableColumn("Method", 0x06),
                                               codedColumn("Association", ClrCodedIndex::HasSemantics)});
        out[0x19] = schema("MethodImpl", {tableColumn("Class", 0x02),
                                          codedColumn("MethodBody", ClrCodedIndex::MethodDefOrRef),
                                          codedColumn("MethodDeclaration", ClrCodedIndex::MethodDefOrRef)});
        out[0x1A] = schema("ModuleRef", {column("Name", ClrColumnKind::String)});
        out[0x1B] = schema("TypeSpec", {column("Signature", ClrColumnKind::Blob)});
        out[0x1C] = schema("ImplMap", {column("MappingFlags", ClrColumnKind::U16),
                                       codedColumn("MemberForwarded", ClrCodedIndex::MemberForwarded),
                                       column("ImportName", ClrColumnKind::String),
                                       tableColumn("ImportScope", 0x1A)});
        out[0x1D] = schema("FieldRVA", {column("RVA", ClrColumnKind::U32),
                                        tableColumn("Field", 0x04)});
        out[0x1E] = schema("ENCLog", {column("Token", ClrColumnKind::U32),
                                      column("FuncCode", ClrColumnKind::U32)});
        out[0x1F] = schema("ENCMap", {column("Token", ClrColumnKind::U32)});
        out[0x20] = schema("Assembly", {column("HashAlgId", ClrColumnKind::U32),
                                        column("MajorVersion", ClrColumnKind::U16),
                                        column("MinorVersion", ClrColumnKind::U16),
                                        column("BuildNumber", ClrColumnKind::U16),
                                        column("RevisionNumber", ClrColumnKind::U16),
                                        column("Flags", ClrColumnKind::U32),
                                        column("PublicKey", ClrColumnKind::Blob),
                                        column("Name", ClrColumnKind::String),
                                        column("Culture", ClrColumnKind::String)});
        out[0x21] = schema("AssemblyProcessor", {column("Processor", ClrColumnKind::U32)});
        out[0x22] = schema("AssemblyOS", {column("OSPlatformId", ClrColumnKind::U32),
                                          column("OSMajorVersion", ClrColumnKind::U32),
                                          column("OSMinorVersion", ClrColumnKind::U32)});
        out[0x23] = schema("AssemblyRef", {column("MajorVersion", ClrColumnKind::U16),
                                           column("MinorVersion", ClrColumnKind::U16),
                                           column("BuildNumber", ClrColumnKind::U16),
                                           column("RevisionNumber", ClrColumnKind::U16),
                                           column("Flags", ClrColumnKind::U32),
                                           column("PublicKeyOrToken", ClrColumnKind::Blob),
                                           column("Name", ClrColumnKind::String),
                                           column("Culture", ClrColumnKind::String),
                                           column("HashValue", ClrColumnKind::Blob)});
        out[0x24] = schema("AssemblyRefProcessor", {column("Processor", ClrColumnKind::U32),
                                                    tableColumn("AssemblyRef", 0x23)});
        out[0x25] = schema("AssemblyRefOS", {column("OSPlatformId", ClrColumnKind::U32),
                                             column("OSMajorVersion", ClrColumnKind::U32),
                                             column("OSMinorVersion", ClrColumnKind::U32),
                                             tableColumn("AssemblyRef", 0x23)});
        out[0x26] = schema("File", {column("Flags", ClrColumnKind::U32),
                                    column("Name", ClrColumnKind::String),
                                    column("HashValue", ClrColumnKind::Blob)});
        out[0x27] = schema("ExportedType", {column("Flags", ClrColumnKind::U32),
                                            column("TypeDefId", ClrColumnKind::U32),
                                            column("TypeName", ClrColumnKind::String),
                                            column("TypeNamespace", ClrColumnKind::String),
                                            codedColumn("Implementation", ClrCodedIndex::Implementation)});
        out[0x28] = schema("ManifestResource",
                           {column("Offset", ClrColumnKind::U32),
                            column("Flags", ClrColumnKind::U32),
                            column("Name", ClrColumnKind::String),
                            codedColumn("Implementation", ClrCodedIndex::Implementation)});
        out[0x29] = schema("NestedClass", {tableColumn("NestedClass", 0x02),
                                           tableColumn("EnclosingClass", 0x02)});
        out[0x2A] = schema("GenericParam", {column("Number", ClrColumnKind::U16),
                                            column("Flags", ClrColumnKind::U16),
                                            codedColumn("Owner", ClrCodedIndex::TypeOrMethodDef),
                                            column("Name", ClrColumnKind::String)});
        out[0x2B] = schema("MethodSpec", {codedColumn("Method", ClrCodedIndex::MethodDefOrRef),
                                          column("Instantiation", ClrColumnKind::Blob)});
        out[0x2C] = schema("GenericParamConstraint",
                           {tableColumn("Owner", 0x2A),
                            codedColumn("Constraint", ClrCodedIndex::TypeDefOrRef)});
        out[0x30] = schema("Document", {column("Name", ClrColumnKind::Blob),
                                        column("HashAlgorithm", ClrColumnKind::Guid),
                                        column("Hash", ClrColumnKind::Blob),
                                        column("Language", ClrColumnKind::Guid)});
        out[0x31] = schema("MethodDebugInformation",
                           {tableColumn("Document", 0x30),
                            column("SequencePoints", ClrColumnKind::Blob)});
        out[0x32] = schema("LocalScope", {tableColumn("Method", 0x06),
                                          tableColumn("ImportScope", 0x35),
                                          tableColumn("VariableList", 0x33),
                                          tableColumn("ConstantList", 0x34),
                                          column("StartOffset", ClrColumnKind::U32),
                                          column("Length", ClrColumnKind::U32)});
        out[0x33] = schema("LocalVariable", {column("Attributes", ClrColumnKind::U16),
                                             column("Index", ClrColumnKind::U16),
                                             column("Name", ClrColumnKind::String)});
        out[0x34] = schema("LocalConstant", {column("Name", ClrColumnKind::String),
                                             column("Signature", ClrColumnKind::Blob)});
        out[0x35] = schema("ImportScope", {tableColumn("Parent", 0x35),
                                           column("Imports", ClrColumnKind::Blob)});
        out[0x36] = schema("StateMachineMethod", {tableColumn("MoveNextMethod", 0x06),
                                                  tableColumn("KickoffMethod", 0x06)});
        out[0x37] = schema("CustomDebugInformation",
                           {codedColumn("Parent", ClrCodedIndex::HasCustomDebugInformation),
                            column("Kind", ClrColumnKind::Guid),
                            column("Value", ClrColumnKind::Blob)});
        return out;
    }();
    return schemas;
}

} // namespace

const ClrTableSchema* ClrSchema(std::uint8_t table) noexcept {
    if (table >= 64) {
        return nullptr;
    }
    const ClrTableSchema& schema = Schemas()[table];
    return schema.Columns.empty() ? nullptr : &schema;
}

std::uint32_t EncodeClrCodedIndex(ClrCodedIndex coded, std::uint8_t table, std::uint32_t row) {
    const CodedSpec& spec = CodedSpecification(coded);
    for (std::size_t index = 0; index < spec.Tables.size(); ++index) {
        if (spec.Tables[index] == table) {
            return (row << spec.Bits) | static_cast<std::uint32_t>(index);
        }
    }
    throw Error(ErrorCode::InvalidArgument,
                "table 0x" + Hex(table, 2) + " is not part of the requested coded index");
}

std::optional<ClrCodedTarget> DecodeClrCodedIndex(ClrCodedIndex coded, std::uint32_t value) noexcept {
    const CodedSpec& spec = CodedSpecification(coded);
    const std::uint32_t tag = value & ((1u << spec.Bits) - 1u);
    if (tag >= spec.Tables.size()) {
        return std::nullopt;
    }
    return ClrCodedTarget{spec.Tables[tag], value >> spec.Bits};
}

ClrRuntime ClrRuntime::Parse(const PeImage& image) {
    ClrRuntime clr;
    const DataDirectory& directory = image.Directory(DirectoryIndex::ClrRuntime);
    if (!directory.Present()) {
        return clr;
    }
    clr.m_Status.Present = true;

    if (directory.Size < ClrHeaderSize) {
        clr.m_Status.MarkUnparsed("clr header is too small");
        return clr;
    }

    const std::optional<ByteView> bytes = image.TryReadRva(directory.Address, ClrHeaderSize);
    if (!bytes.has_value()) {
        clr.m_Status.MarkUnparsed("clr header lies outside the image");
        return clr;
    }
    const Reader reader(*bytes, "clr header");
    clr.m_Header.Size = reader.U32(0);
    clr.m_Header.MajorRuntimeVersion = reader.U16(4);
    clr.m_Header.MinorRuntimeVersion = reader.U16(6);
    clr.m_Header.Metadata.Address = reader.U32(8);
    clr.m_Header.Metadata.Size = reader.U32(12);
    clr.m_Header.Flags = reader.U32(16);
    clr.m_Header.EntryPointToken = reader.U32(20);
    clr.m_Header.Resources.Address = reader.U32(24);
    clr.m_Header.Resources.Size = reader.U32(28);
    clr.m_Header.StrongNameSignature.Address = reader.U32(32);
    clr.m_Header.StrongNameSignature.Size = reader.U32(36);
    clr.m_Header.CodeManagerTable.Address = reader.U32(40);
    clr.m_Header.CodeManagerTable.Size = reader.U32(44);
    clr.m_Header.VTableFixups.Address = reader.U32(48);
    clr.m_Header.VTableFixups.Size = reader.U32(52);
    clr.m_Header.ExportAddressTableJumps.Address = reader.U32(56);
    clr.m_Header.ExportAddressTableJumps.Size = reader.U32(60);
    clr.m_Header.ManagedNativeHeader.Address = reader.U32(64);
    clr.m_Header.ManagedNativeHeader.Size = reader.U32(68);

    if (clr.m_Header.Metadata.Size == 0) {
        clr.m_Status.Warning = "clr header has no metadata directory";
        clr.m_Status.MarkParsed();
        return clr;
    }

    const std::optional<ByteView> metadata =
        image.TryReadRva(clr.m_Header.Metadata.Address, clr.m_Header.Metadata.Size);
    if (!metadata.has_value()) {
        clr.m_Status.MarkUnparsed("clr metadata lies outside the image");
        return clr;
    }
    clr.m_Metadata.assign(metadata->begin(), metadata->end());

    const Reader root(AsBytes(clr.m_Metadata), "clr metadata root");
    if (root.Size() < 16 || root.U32(0) != MetadataSignature) {
        clr.m_Status.Warning = "clr metadata root signature is missing";
        clr.m_Status.MarkParsed();
        return clr;
    }

    const std::uint32_t versionLength = root.U32(12);
    if (versionLength > root.Size() - 16 || versionLength > 256) {
        clr.m_Status.Warning = "clr metadata version string has an invalid length";
        clr.m_Status.MarkParsed();
        return clr;
    }
    clr.m_MetadataVersionRaw.assign(root.Data().begin() + 16,
                                    root.Data().begin() + 16 + versionLength);
    clr.m_MetadataVersion = std::string(reinterpret_cast<const char*>(root.Data().data() + 16),
                                        versionLength > 0 ? versionLength - 1 : 0);
    // The version string is padded to a four byte boundary before the flags and stream count.
    const std::uint64_t versionEnd = 16 + static_cast<std::uint64_t>(versionLength);
    const std::uint64_t streamHeaderBase = AlignUp<std::uint64_t>(versionEnd, 4) + 4;
    if (streamHeaderBase + 4 > root.Size()) {
        clr.m_Status.Warning = "clr metadata stream table is truncated";
        clr.m_Status.MarkParsed();
        return clr;
    }
    clr.m_MetadataFlags = root.U16(streamHeaderBase - 4);
    const std::uint16_t streamCount = root.U16(streamHeaderBase - 2);
    if (streamCount > 32) {
        clr.m_Status.Warning = "clr metadata stream count is unusual";
    }

    std::uint64_t cursor = streamHeaderBase;
    for (std::uint16_t index = 0; index < streamCount; ++index) {
        if (cursor + 8 > root.Size()) {
            clr.m_Status.Warning = "clr stream header is truncated";
            break;
        }
        ClrStream stream;
        stream.Offset = root.U32(cursor);
        stream.Size = root.U32(cursor + 4);
        cursor += 8;

        std::string name;
        while (cursor < root.Size()) {
            const char character = static_cast<char>(root.U8(cursor));
            ++cursor;
            if (character == '\0') {
                break;
            }
            if (name.size() < 32) {
                name.push_back(character);
            }
        }
        cursor = AlignUp<std::uint64_t>(cursor, 4);
        stream.Name = name;

        if (stream.Offset <= root.Size() && stream.Size <= root.Size() - stream.Offset) {
            clr.m_StreamPayloads.emplace_back(root.Data().begin() + stream.Offset,
                                              root.Data().begin() + stream.Offset + stream.Size);
        } else {
            clr.m_StreamPayloads.emplace_back();
            clr.m_Status.Warning = "clr stream '" + name + "' lies outside the metadata";
        }
        clr.m_Streams.push_back(std::move(stream));
    }

    // Structural checks over the stream directory. A metadata file with overlapping or
    // out-of-bounds streams cannot be interpreted reliably, and duplicate names make the heap
    // accessors ambiguous.
    for (std::size_t index = 0; index < clr.m_Streams.size(); ++index) {
        const ClrStream& stream = clr.m_Streams[index];
        if (stream.Name.empty()) {
            clr.m_Issues.push_back("clr metadata stream has an empty name");
        }
        for (std::size_t other = 0; other < index; ++other) {
            if (clr.m_Streams[other].Name == stream.Name) {
                clr.m_Issues.push_back("clr metadata stream '" + stream.Name + "' is duplicated");
            }
        }
        if (static_cast<std::uint64_t>(stream.Offset) + stream.Size > root.Size()) {
            clr.m_Issues.push_back("clr stream '" + stream.Name + "' lies outside the metadata");
        }
    }
    std::vector<const ClrStream*> ordered;
    ordered.reserve(clr.m_Streams.size());
    for (const ClrStream& stream : clr.m_Streams) {
        if (static_cast<std::uint64_t>(stream.Offset) + stream.Size <= root.Size()) {
            ordered.push_back(&stream);
        }
    }
    std::sort(ordered.begin(), ordered.end(), [](const ClrStream* left, const ClrStream* right) {
        return left->Offset < right->Offset;
    });
    for (std::size_t index = 1; index < ordered.size(); ++index) {
        const std::uint64_t previousEnd = static_cast<std::uint64_t>(ordered[index - 1]->Offset) +
                                          ordered[index - 1]->Size;
        if (previousEnd > ordered[index]->Offset) {
            clr.m_Issues.push_back("clr streams '" + ordered[index - 1]->Name + "' and '" +
                                   ordered[index]->Name + "' overlap");
        }
    }
    const auto checkDirectory = [&image, &clr](const char* name, const DataDirectory& directory) {
        if (!directory.Present()) {
            return;
        }
        if (!image.TryReadRva(directory.Address, directory.Size).has_value()) {
            clr.m_Issues.push_back(std::string("clr ") + name + " directory lies outside the image");
        }
    };
    checkDirectory("resources", clr.m_Header.Resources);
    checkDirectory("strong name signature", clr.m_Header.StrongNameSignature);
    checkDirectory("vtable fixups", clr.m_Header.VTableFixups);
    checkDirectory("managed native header", clr.m_Header.ManagedNativeHeader);
    if (clr.m_Header.Size > directory.Size) {
        clr.m_Issues.push_back("clr header declares more bytes than the data directory entry");
    }

    // The heap accessors and the editor work from copies, so a grown heap never mutates the
    // original metadata blob.
    clr.m_StringHeap = clr.StreamData("#Strings");
    clr.m_UserStringHeap = clr.StreamData("#US");
    clr.m_GuidHeap = clr.StreamData("#GUID");
    clr.m_BlobHeap = clr.StreamData("#Blob");
    if (clr.m_StringHeap.empty()) {
        clr.m_StringHeap.push_back(0);
    }
    for (std::size_t offset = 0; offset < clr.m_StringHeap.size();) {
        const std::size_t begin = offset;
        while (offset < clr.m_StringHeap.size() && clr.m_StringHeap[offset] != 0) {
            ++offset;
        }
        const std::string text(reinterpret_cast<const char*>(clr.m_StringHeap.data() + begin),
                               offset - begin);
        if (!clr.m_StringIndex.contains(text)) {
            clr.m_StringIndex.emplace(text, static_cast<std::uint32_t>(begin));
        }
        ++offset;
    }

    for (std::size_t index = 0; index < clr.m_Streams.size(); ++index) {
        const std::string& name = clr.m_Streams[index].Name;
        if (name == "#~" || name == "#-") {
            clr.m_TableStreamName = name;
            clr.ReadTableStream(clr.m_StreamPayloads[index]);
            break;
        }
    }

    clr.m_Status.MarkParsed();
    return clr;
}

void ClrRuntime::ReadTableStream(const Bytes& stream) {
    if (stream.size() < 24) {
        m_Issues.push_back("clr table stream is too small for its header");
        return;
    }
    const Reader reader(AsBytes(stream), "clr table stream");
    m_TableReserved = reader.U32(0);
    m_TableMajorVersion = reader.U8(4);
    m_TableMinorVersion = reader.U8(5);
    const std::uint8_t heapSizes = reader.U8(6);
    m_HeapSizesByte = heapSizes;
    m_Heaps.String = (heapSizes & 0x01) != 0 ? 4 : 2;
    m_Heaps.Guid = (heapSizes & 0x02) != 0 ? 4 : 2;
    m_Heaps.Blob = (heapSizes & 0x04) != 0 ? 4 : 2;
    if ((heapSizes & 0x40) != 0) {
        m_Issues.push_back("clr table stream declares extra data that WEFE does not decode");
    }

    const std::uint64_t valid = reader.U64(8);
    m_ValidMask = valid;
    m_SortedMask = reader.U64(16);
    std::size_t cursor = 24;
    std::vector<std::uint32_t> counts(64, 0);
    for (std::uint8_t table = 0; table < 64; ++table) {
        if (((valid >> table) & 1) == 0) {
            continue;
        }
        if (cursor + 4 > stream.size()) {
            m_Issues.push_back("clr table stream is truncated in the row count array");
            return;
        }
        counts[table] = reader.U32(cursor);
        cursor += 4;
    }
    m_TableRowCounts = std::move(counts);

    // Table rows start right after the row count array, aligned to four bytes.
    const std::size_t tableBase = static_cast<std::size_t>(AlignUp<std::uint64_t>(cursor, 4));
    ReadTables(stream, tableBase);

    if (m_TableRowCounts[0] == 0) {
        return;
    }
    const ClrTable* module = FindTable(0);
    if (module == nullptr || module->Rows.empty() || module->Rows[0].size() < 2) {
        m_Issues.push_back("clr module table row lies outside the table stream");
        return;
    }
    const std::uint32_t nameIndex = module->Rows[0][1];
    m_ModuleName = String(nameIndex);
    if (m_ModuleName.empty() && nameIndex != 0) {
        m_Issues.push_back("clr module name index lies outside the #Strings heap");
    }
}

void ClrRuntime::ReadTables(const Bytes& stream, std::size_t tableBase) {
    std::size_t cursor = tableBase;
    for (std::uint8_t table = 0; table < 64; ++table) {
        const std::uint32_t rows = RowCount(table);
        if (rows == 0) {
            continue;
        }
        const ClrTableSchema* schema = ClrSchema(table);
        if (schema == nullptr) {
            m_Issues.push_back("clr table " + std::to_string(table) +
                               " has rows but no known schema");
            return;
        }
        if (rows > MaxTableRows) {
            m_Issues.push_back("clr table " + std::to_string(table) + " declares too many rows");
            return;
        }
        ClrTable decoded;
        decoded.Index = table;
        decoded.Rows.reserve(rows);
        for (std::uint32_t row = 0; row < rows; ++row) {
            std::vector<std::uint32_t> values;
            values.reserve(schema->Columns.size());
            for (std::uint32_t column = 0; column < schema->Columns.size(); ++column) {
                const std::uint32_t width = ColumnWidth(table, column);
                if (width == 0 || cursor + width > stream.size()) {
                    m_Issues.push_back("clr table " + std::to_string(table) +
                                       " rows are truncated");
                    m_Tables.clear();
                    m_TableRowCounts[table] = 0;
                    return;
                }
                values.push_back(ReadUnsigned(ByteView(stream.data() + cursor, width), width));
                cursor += width;
            }
            decoded.Rows.push_back(std::move(values));
        }
        m_Tables.push_back(std::move(decoded));
    }
}

std::uint32_t ClrRuntime::RowCount(std::uint8_t table) const noexcept {
    return table < m_TableRowCounts.size() ? m_TableRowCounts[table] : 0;
}

const ClrTable* ClrRuntime::FindTable(std::uint8_t table) const {
    for (const ClrTable& entry : m_Tables) {
        if (entry.Index == table) {
            return &entry;
        }
    }
    return nullptr;
}

std::uint32_t ClrRuntime::ColumnWidth(std::uint8_t table, std::uint32_t column) const {
    const ClrTableSchema* schema = ClrSchema(table);
    if (schema == nullptr || column >= schema->Columns.size()) {
        return 0;
    }
    const ClrColumn& spec = schema->Columns[column];
    switch (spec.Kind) {
    case ClrColumnKind::U8: return 1;
    case ClrColumnKind::U16: return 2;
    case ClrColumnKind::U32: return 4;
    case ClrColumnKind::String: return m_Heaps.String;
    case ClrColumnKind::Guid: return m_Heaps.Guid;
    case ClrColumnKind::Blob: return m_Heaps.Blob;
    case ClrColumnKind::Table: return RowCount(spec.Table) > 0xFFFF ? 4 : 2;
    case ClrColumnKind::Coded: {
        const CodedSpec& coded = CodedSpecification(spec.Coded);
        std::uint32_t maximum = 0;
        for (const std::uint8_t target : coded.Tables) {
            maximum = std::max(maximum, RowCount(target));
        }
        return maximum < (1u << (16 - coded.Bits)) ? 2 : 4;
    }
    }
    return 0;
}

std::string ClrRuntime::String(std::uint32_t offset) const {
    if (offset >= m_StringHeap.size()) {
        return {};
    }
    const char* begin = reinterpret_cast<const char*>(m_StringHeap.data() + offset);
    const std::size_t available = m_StringHeap.size() - offset;
    std::size_t length = 0;
    while (length < available && begin[length] != '\0') {
        ++length;
    }
    if (length == available) {
        return {};
    }
    return std::string(begin, length);
}

ByteView ClrRuntime::Blob(std::uint32_t offset) const {
    const std::optional<std::pair<std::uint32_t, std::size_t>> length =
        ReadCompressedLength(AsBytes(m_BlobHeap), offset);
    if (!length.has_value()) {
        return {};
    }
    const std::size_t begin = offset + length->second;
    if (begin > m_BlobHeap.size() || length->first > m_BlobHeap.size() - begin) {
        return {};
    }
    return ByteView(m_BlobHeap.data() + begin, length->first);
}

std::string ClrRuntime::UserString(std::uint32_t offset) const {
    const std::optional<std::pair<std::uint32_t, std::size_t>> length =
        ReadCompressedLength(AsBytes(m_UserStringHeap), offset);
    if (!length.has_value() || length->first == 0) {
        return {};
    }
    const std::size_t begin = offset + length->second;
    // The stored length covers the UTF-16 payload plus its trailing terminal byte.
    const std::uint32_t payload = length->first - 1;
    if (begin > m_UserStringHeap.size() || payload > m_UserStringHeap.size() - begin) {
        return {};
    }
    return Utf16ToUtf8(ByteView(m_UserStringHeap.data() + begin, payload));
}

Bytes ClrRuntime::Guid(std::uint32_t index) const {
    if (index == 0) {
        return {};
    }
    // #GUID indexes are one based and every entry is sixteen bytes.
    const std::uint64_t offset = static_cast<std::uint64_t>(index - 1) * 16;
    if (offset + 16 > m_GuidHeap.size()) {
        return {};
    }
    return Bytes(m_GuidHeap.begin() + static_cast<std::ptrdiff_t>(offset),
                 m_GuidHeap.begin() + static_cast<std::ptrdiff_t>(offset) + 16);
}

const ClrStream* ClrRuntime::FindStream(std::string_view name) const {
    for (const ClrStream& stream : m_Streams) {
        if (stream.Name == name) {
            return &stream;
        }
    }
    return nullptr;
}

const Bytes& ClrRuntime::StreamData(std::string_view name) const {
    static const Bytes empty;
    for (std::size_t index = 0; index < m_Streams.size(); ++index) {
        if (m_Streams[index].Name == name) {
            return m_StreamPayloads[index];
        }
    }
    return empty;
}

std::vector<std::string> ClrRuntime::ConsistencyIssues() const {
    std::vector<std::string> issues = m_Issues;
    if (m_Header.Size < ClrHeaderSize) {
        issues.push_back("clr header size is smaller than the PE32+ structure");
    }
    if (m_Metadata.empty()) {
        issues.push_back("clr image has no metadata");
    }
    if (IsStrongNameSigned() && m_Header.StrongNameSignature.Size < 32) {
        issues.push_back("strong name signature is too small");
    }
    if (FindStream("#~") == nullptr && FindStream("#-") == nullptr) {
        issues.push_back("clr metadata has no table stream");
    }
    for (const ClrTable& table : m_Tables) {
        const ClrTableSchema* schema = ClrSchema(table.Index);
        if (schema != nullptr && !table.Rows.empty() &&
            table.Rows.front().size() != schema->Columns.size()) {
            issues.push_back("clr table " + std::to_string(table.Index) +
                             " has rows with the wrong number of columns");
        }
    }
    return issues;
}

// ---- editing ---------------------------------------------------------------------------

std::uint32_t ClrRuntime::AddString(std::string_view text) {
    const std::string key(text);
    const auto existing = m_StringIndex.find(key);
    if (existing != m_StringIndex.end()) {
        return existing->second;
    }
    const auto offset = static_cast<std::uint32_t>(m_StringHeap.size());
    m_StringHeap.insert(m_StringHeap.end(), text.begin(), text.end());
    m_StringHeap.push_back(0);
    m_StringIndex.emplace(key, offset);
    MarkModified();
    return offset;
}

std::uint32_t ClrRuntime::AddBlob(ByteView data) {
    const auto offset = static_cast<std::uint32_t>(m_BlobHeap.size());
    AppendCompressedLength(m_BlobHeap, static_cast<std::uint32_t>(data.size()));
    m_BlobHeap.insert(m_BlobHeap.end(), data.begin(), data.end());
    MarkModified();
    return offset;
}

std::uint32_t ClrRuntime::AddGuid(ByteView guid) {
    if (guid.size() != 16) {
        throw Error(ErrorCode::InvalidArgument, "a metadata GUID must be exactly sixteen bytes");
    }
    m_GuidHeap.insert(m_GuidHeap.end(), guid.begin(), guid.end());
    MarkModified();
    return static_cast<std::uint32_t>(m_GuidHeap.size() / 16);
}

bool ClrRuntime::SetCell(std::uint8_t table, std::uint32_t row, std::uint32_t column,
                         std::uint32_t value) {
    for (ClrTable& entry : m_Tables) {
        if (entry.Index != table) {
            continue;
        }
        if (row >= entry.Rows.size() || column >= entry.Rows[row].size()) {
            return false;
        }
        const ClrTableSchema* schema = ClrSchema(table);
        const ClrColumnKind kind = schema->Columns[column].Kind;
        if (kind == ClrColumnKind::U8 && value > 0xFF) {
            return false;
        }
        if (kind == ClrColumnKind::U16 && value > 0xFFFF) {
            return false;
        }
        entry.Rows[row][column] = value;
        MarkModified();
        return true;
    }
    return false;
}

std::uint32_t ClrRuntime::AddRow(std::uint8_t table) {
    const ClrTableSchema* schema = ClrSchema(table);
    if (m_TableRowCounts.size() < 64) {
        m_TableRowCounts.assign(64, 0);
    }
    if (schema == nullptr) {
        throw Error(ErrorCode::UnsupportedFormat,
                    "metadata table " + std::to_string(table) + " has no known schema");
    }
    for (ClrTable& entry : m_Tables) {
        if (entry.Index == table) {
            entry.Rows.emplace_back(schema->Columns.size(), 0);
            m_TableRowCounts[table] = static_cast<std::uint32_t>(entry.Rows.size());
            m_ValidMask |= 1ull << table;
            MarkModified();
            return static_cast<std::uint32_t>(entry.Rows.size() - 1);
        }
    }
    ClrTable entry;
    entry.Index = table;
    entry.Rows.emplace_back(schema->Columns.size(), 0);
    m_Tables.push_back(std::move(entry));
    m_TableRowCounts[table] = 1;
    m_ValidMask |= 1ull << table;
    MarkModified();
    return 0;
}

bool ClrRuntime::SetModuleName(std::string_view name) {
    const ClrTable* module = FindTable(0);
    if (module == nullptr || module->Rows.empty()) {
        return false;
    }
    const std::uint32_t index = AddString(name);
    for (ClrTable& entry : m_Tables) {
        if (entry.Index == 0) {
            entry.Rows[0][1] = index;
        }
    }
    m_ModuleName = std::string(name);
    MarkModified();
    return true;
}

bool ClrRuntime::TableFitsSchema(std::uint8_t table) const noexcept {
    const std::uint32_t rows = RowCount(table);
    if (rows == 0) {
        return true;
    }
    const ClrTableSchema* schema = ClrSchema(table);
    if (schema == nullptr) {
        return false;
    }
    const ClrTable* decoded = FindTable(table);
    return decoded != nullptr && decoded->Rows.size() == rows &&
           decoded->Rows.front().size() == schema->Columns.size();
}

void ClrRuntime::MarkModified() {
    m_Status.Present = true;
    m_Status.Parsed = true;
    m_Status.MarkModified();
}

namespace {

// The tables stream: header, row counts and the rows themselves.
Bytes SerializeTableStream(const ClrRuntime& clr) {
    Bytes out;
    Writer writer(out);
    writer.AppendU32(0);
    writer.AppendU8(2);  // major version
    writer.AppendU8(0);  // minor version
    std::uint8_t heapSizes = 0;
    if (clr.Heaps().String == 4) {
        heapSizes |= 0x01;
    }
    if (clr.Heaps().Guid == 4) {
        heapSizes |= 0x02;
    }
    if (clr.Heaps().Blob == 4) {
        heapSizes |= 0x04;
    }
    writer.AppendU8(heapSizes);
    writer.AppendU8(0); // reserved

    std::uint64_t valid = 0;
    for (std::uint8_t table = 0; table < 64; ++table) {
        if (clr.RowCount(table) != 0) {
            valid |= 1ull << table;
        }
    }
    writer.AppendU64(valid);
    writer.AppendU64(clr.SortedMask());
    for (std::uint8_t table = 0; table < 64; ++table) {
        if ((valid >> table) & 1) {
            writer.AppendU32(clr.RowCount(table));
        }
    }
    writer.AlignTo(4);

    for (const ClrTable& table : clr.Tables()) {
        const ClrTableSchema* schema = ClrSchema(table.Index);
        if (schema == nullptr) {
            continue;
        }
        for (const std::vector<std::uint32_t>& row : table.Rows) {
            for (std::uint32_t column = 0; column < schema->Columns.size(); ++column) {
                AppendUnsigned(out, column < row.size() ? row[column] : 0u,
                               clr.ColumnWidth(table.Index, column));
            }
        }
    }
    return out;
}

} // namespace

Bytes ClrRuntime::SerializeMetadata() const {
    if (m_Metadata.empty() || !m_Status.Parsed) {
        throw Error(ErrorCode::InvalidState, "image has no readable clr metadata to rebuild");
    }
    if (FindStream("#~") == nullptr && FindStream("#-") == nullptr) {
        throw Error(ErrorCode::InvalidState, "clr metadata has no table stream to rebuild");
    }
    for (std::uint8_t table = 0; table < 64; ++table) {
        if (!TableFitsSchema(table)) {
            throw Error(ErrorCode::UnsupportedFormat,
                        "clr table " + std::to_string(table) +
                            " cannot be rebuilt because its schema or rows are incomplete");
        }
    }

    const Bytes tableStream = SerializeTableStream(*this);

    struct OutStream {
        std::string Name;
        Bytes Data;
    };
    std::vector<OutStream> streams;
    streams.reserve(m_Streams.size() + 1);
    bool wroteTableStream = false;
    for (std::size_t index = 0; index < m_Streams.size(); ++index) {
        OutStream stream;
        stream.Name = m_Streams[index].Name;
        if (stream.Name == m_TableStreamName) {
            stream.Data = tableStream;
            wroteTableStream = true;
        } else if (stream.Name == "#Strings") {
            stream.Data = m_StringHeap;
        } else if (stream.Name == "#US") {
            stream.Data = m_UserStringHeap;
        } else if (stream.Name == "#GUID") {
            stream.Data = m_GuidHeap;
        } else if (stream.Name == "#Blob") {
            stream.Data = m_BlobHeap;
        } else {
            stream.Data = m_StreamPayloads[index];
        }
        streams.push_back(std::move(stream));
    }
    if (!wroteTableStream) {
        OutStream stream;
        stream.Name = m_TableStreamName;
        stream.Data = tableStream;
        streams.push_back(std::move(stream));
    }
    if (FindStream("#Strings") == nullptr) {
        OutStream stream;
        stream.Name = "#Strings";
        stream.Data = m_StringHeap;
        streams.push_back(std::move(stream));
    }

    Bytes header;
    Writer writer(header);
    writer.AppendU32(MetadataSignature);
    writer.AppendU16(1); // major
    writer.AppendU16(1); // minor
    writer.AppendU32(0); // reserved
    const std::uint32_t versionLength =
        static_cast<std::uint32_t>(AlignUp<std::uint64_t>(m_MetadataVersionRaw.size(), 4));
    writer.AppendU32(versionLength);
    writer.AppendBytes(AsBytes(m_MetadataVersionRaw));
    writer.AlignTo(4);
    writer.AppendU16(m_MetadataFlags);
    writer.AppendU16(static_cast<std::uint16_t>(streams.size()));
    std::vector<std::size_t> offsetFields;
    offsetFields.reserve(streams.size());
    for (const OutStream& stream : streams) {
        offsetFields.push_back(header.size());
        writer.AppendU32(0); // offset, patched once the payloads are laid out
        writer.AppendU32(static_cast<std::uint32_t>(stream.Data.size()));
        writer.AppendBytes(AsBytes(stream.Name));
        writer.AppendU8(0);
        writer.AlignTo(4);
    }

    // Stream payloads follow the header; every offset is aligned to four bytes.
    for (std::size_t index = 0; index < streams.size(); ++index) {
        writer.AlignTo(4);
        const auto offset = static_cast<std::uint32_t>(header.size());
        writer.PutU32(offsetFields[index], offset);
        writer.AppendBytes(AsBytes(streams[index].Data));
    }
    return header;
}

} // namespace wefe
