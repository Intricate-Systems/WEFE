#include "wefe/pinvoke.hpp"

#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <system_error>
#include <utility>

#include "wefe/byteio.hpp"
#include "wefe/clr.hpp"
#include "wefe/error.hpp"
#include "wefe/exports.hpp"
#include "wefe/image.hpp"
#include "wefe/text.hpp"

namespace wefe {
namespace {

// ---- metadata signature decoding -------------------------------------------------------------

class BlobReader {
public:
    explicit BlobReader(ByteView data) : m_Data(data) {}

    [[nodiscard]] bool U8(std::uint8_t& value) {
        if (m_Position >= m_Data.size()) {
            return false;
        }
        value = m_Data[m_Position++];
        return true;
    }

    // ECMA-335 II.23.2 compressed unsigned integer.
    [[nodiscard]] bool Compressed(std::uint32_t& value) {
        std::uint8_t first = 0;
        if (!U8(first)) {
            return false;
        }
        if ((first & 0x80) == 0) {
            value = first;
            return true;
        }
        if ((first & 0xC0) == 0x80) {
            std::uint8_t second = 0;
            if (!U8(second)) {
                return false;
            }
            value = (static_cast<std::uint32_t>(first & 0x3F) << 8) | second;
            return true;
        }
        if ((first & 0xE0) == 0xC0) {
            std::uint8_t bytes[3] = {};
            if (m_Position + 3 > m_Data.size()) {
                return false;
            }
            bytes[0] = m_Data[m_Position++];
            bytes[1] = m_Data[m_Position++];
            bytes[2] = m_Data[m_Position++];
            value = (static_cast<std::uint32_t>(first & 0x1F) << 24) |
                    (static_cast<std::uint32_t>(bytes[0]) << 16) |
                    (static_cast<std::uint32_t>(bytes[1]) << 8) | bytes[2];
            return true;
        }
        return false;
    }

    [[nodiscard]] std::size_t Position() const noexcept { return m_Position; }
    [[nodiscard]] std::size_t Size() const noexcept { return m_Data.size(); }

private:
    ByteView m_Data;
    std::size_t m_Position = 0;
};

struct ParsedType {
    std::string Name;
    std::uint32_t Size = 0;
    // ECMA-335 II.23.2.2 element type, kept so struct fields can be sized without re-parsing.
    std::uint8_t Element = 0;
};

struct ParsedSignature {
    bool Valid = false;
    std::string Error;
    ParsedType Return;
    std::vector<ParsedType> Parameters;
};

const char* PrimitiveName(std::uint8_t element) {
    switch (element) {
        case 0x01: return "void";
        case 0x02: return "bool";
        case 0x03: return "char";
        case 0x04: return "sbyte";
        case 0x05: return "byte";
        case 0x06: return "short";
        case 0x07: return "ushort";
        case 0x08: return "int";
        case 0x09: return "uint";
        case 0x0A: return "long";
        case 0x0B: return "ulong";
        case 0x0C: return "float";
        case 0x0D: return "double";
        default: return nullptr;
    }
}

std::uint32_t PrimitiveSize(std::uint8_t element) {
    switch (element) {
        case 0x01: return 0;
        case 0x02: return 1;
        case 0x03: return 2;
        case 0x04:
        case 0x05: return 1;
        case 0x06:
        case 0x07: return 2;
        case 0x08:
        case 0x09:
        case 0x0C: return 4;
        case 0x0A:
        case 0x0B:
        case 0x0D: return 8;
        default: return 0;
    }
}

std::string TypeDefOrRefName(const ClrRuntime& clr, std::uint32_t coded) {
    const std::optional<ClrCodedTarget> target =
        DecodeClrCodedIndex(ClrCodedIndex::TypeDefOrRef, coded);
    if (!target.has_value() || target->Row == 0) {
        return {};
    }
    const ClrTable* table = clr.FindTable(target->Table);
    if (table == nullptr || target->Row > table->Rows.size()) {
        return {};
    }
    const std::vector<std::uint32_t>& row = table->Rows[target->Row - 1];
    if ((target->Table == 0x01 || target->Table == 0x02) && row.size() >= 3) {
        const std::string name = clr.String(row[1]);
        const std::string nameSpace = clr.String(row[2]);
        if (name.empty()) {
            return {};
        }
        return nameSpace.empty() ? name : nameSpace + "." + name;
    }
    if (target->Table == 0x1B) {
        return "<typespec>";
    }
    return {};
}

bool ReadMethodSignature(BlobReader& reader, const ClrRuntime& clr, ParsedSignature& out,
                         int depth);

bool ReadType(BlobReader& reader, const ClrRuntime& clr, ParsedType& out, int depth) {
    if (depth > 64) {
        return false;
    }
    std::uint8_t element = 0;
    if (!reader.U8(element)) {
        return false;
    }
    out.Element = element;

    if (const char* primitive = PrimitiveName(element); primitive != nullptr) {
        out.Name = primitive;
        out.Size = PrimitiveSize(element);
        return true;
    }

    switch (element) {
        case 0x0E:  // string
            out.Name = "string";
            return true;
        case 0x0F: {  // pointer
            ParsedType inner;
            if (!ReadType(reader, clr, inner, depth + 1)) {
                return false;
            }
            out.Name = inner.Name + "*";
            return true;
        }
        case 0x10: {  // byref
            ParsedType inner;
            if (!ReadType(reader, clr, inner, depth + 1)) {
                return false;
            }
            out.Name = inner.Name + "&";
            return true;
        }
        case 0x11:  // valuetype
        case 0x12: {  // class
            std::uint32_t coded = 0;
            if (!reader.Compressed(coded)) {
                return false;
            }
            out.Name = TypeDefOrRefName(clr, coded);
            if (out.Name.empty()) {
                out.Name = element == 0x11 ? "<valuetype>" : "<class>";
            }
            return true;
        }
        case 0x13: {  // var
            std::uint32_t index = 0;
            if (!reader.Compressed(index)) {
                return false;
            }
            out.Name = "!" + std::to_string(index);
            return true;
        }
        case 0x14: {  // array
            ParsedType inner;
            std::uint32_t rank = 0;
            if (!ReadType(reader, clr, inner, depth + 1) || !reader.Compressed(rank)) {
                return false;
            }
            std::uint32_t sizes = 0;
            if (!reader.Compressed(sizes)) {
                return false;
            }
            for (std::uint32_t index = 0; index < sizes; ++index) {
                std::uint32_t ignored = 0;
                if (!reader.Compressed(ignored)) {
                    return false;
                }
            }
            std::uint32_t lowerBounds = 0;
            if (!reader.Compressed(lowerBounds)) {
                return false;
            }
            for (std::uint32_t index = 0; index < lowerBounds; ++index) {
                std::uint32_t ignored = 0;
                if (!reader.Compressed(ignored)) {
                    return false;
                }
            }
            out.Name = inner.Name + "[";
            for (std::uint32_t index = 1; index < rank; ++index) {
                out.Name += ",";
            }
            out.Name += "]";
            return true;
        }
        case 0x15: {  // genericinst
            ParsedType base;
            if (!ReadType(reader, clr, base, depth + 1)) {
                return false;
            }
            std::uint32_t count = 0;
            if (!reader.Compressed(count) || count > 64) {
                return false;
            }
            out.Name = base.Name + "<";
            for (std::uint32_t index = 0; index < count; ++index) {
                ParsedType argument;
                if (!ReadType(reader, clr, argument, depth + 1)) {
                    return false;
                }
                if (index != 0) {
                    out.Name += ",";
                }
                out.Name += argument.Name;
            }
            out.Name += ">";
            return true;
        }
        case 0x16:  // typedbyref
            out.Name = "TypedReference";
            return true;
        case 0x18:  // native int
            out.Name = "IntPtr";
            return true;
        case 0x19:  // native uint
            out.Name = "UIntPtr";
            return true;
        case 0x1B: {  // fnptr
            ParsedSignature signature;
            if (!ReadMethodSignature(reader, clr, signature, depth + 1)) {
                return false;
            }
            out.Name = "fnptr";
            return true;
        }
        case 0x1C:  // object
            out.Name = "object";
            return true;
        case 0x1D: {  // szarray
            ParsedType inner;
            if (!ReadType(reader, clr, inner, depth + 1)) {
                return false;
            }
            out.Name = inner.Name + "[]";
            return true;
        }
        case 0x1E: {  // mvar
            std::uint32_t index = 0;
            if (!reader.Compressed(index)) {
                return false;
            }
            out.Name = "!!" + std::to_string(index);
            return true;
        }
        case 0x1F:  // cmod_reqd
        case 0x20: {  // cmod_opt
            std::uint32_t coded = 0;
            if (!reader.Compressed(coded)) {
                return false;
            }
            return ReadType(reader, clr, out, depth + 1);
        }
        case 0x41:  // sentinel, vararg optional argument marker
            return ReadType(reader, clr, out, depth + 1);
        case 0x45:  // pinned
            return ReadType(reader, clr, out, depth + 1);
        default:
            return false;
    }
}

bool ReadMethodSignature(BlobReader& reader, const ClrRuntime& clr, ParsedSignature& out,
                         int depth) {
    if (depth > 64) {
        return false;
    }
    std::uint8_t convention = 0;
    if (!reader.U8(convention)) {
        out.Error = "missing calling convention byte";
        return false;
    }
    if ((convention & 0x10) != 0) {
        std::uint32_t genericCount = 0;
        if (!reader.Compressed(genericCount)) {
            out.Error = "unreadable generic parameter count";
            return false;
        }
    }
    std::uint32_t parameterCount = 0;
    if (!reader.Compressed(parameterCount)) {
        out.Error = "unreadable parameter count";
        return false;
    }
    if (parameterCount > 4096) {
        out.Error = "parameter count exceeds limit";
        return false;
    }
    if (!ReadType(reader, clr, out.Return, depth + 1)) {
        out.Error = "unreadable return type";
        return false;
    }
    out.Parameters.reserve(parameterCount);
    for (std::uint32_t index = 0; index < parameterCount; ++index) {
        ParsedType parameter;
        if (!ReadType(reader, clr, parameter, depth + 1)) {
            out.Error = "unreadable parameter type";
            out.Parameters.clear();
            return false;
        }
        out.Parameters.push_back(std::move(parameter));
    }
    out.Valid = true;
    return true;
}

// ---- table helpers ---------------------------------------------------------------------------

std::string FindDeclaringType(const ClrRuntime& clr, std::uint32_t methodRow) {
    const ClrTable* types = clr.FindTable(0x02);
    const ClrTable* methods = clr.FindTable(0x06);
    if (types == nullptr || methods == nullptr || methodRow == 0) {
        return {};
    }
    for (std::size_t index = 0; index < types->Rows.size(); ++index) {
        const std::vector<std::uint32_t>& row = types->Rows[index];
        if (row.size() < 6) {
            continue;
        }
        const std::uint32_t start = row[5];
        const std::vector<std::uint32_t>& following = index + 1 < types->Rows.size()
                                                          ? types->Rows[index + 1]
                                                          : std::vector<std::uint32_t>{};
        const std::uint32_t next = following.size() >= 6
                                       ? following[5]
                                       : static_cast<std::uint32_t>(methods->Rows.size()) + 1;
        if (start == 0 || next <= start) {
            continue;
        }
        if (methodRow >= start && methodRow < next) {
            const std::string name = clr.String(row[1]);
            const std::string nameSpace = clr.String(row[2]);
            if (name.empty()) {
                return {};
            }
            return nameSpace.empty() ? name : nameSpace + "." + name;
        }
    }
    return {};
}

std::string Lower(std::string_view text) {
    std::string result;
    result.reserve(text.size());
    for (const char character : text) {
        result.push_back(static_cast<char>(
            std::tolower(static_cast<unsigned char>(character))));
    }
    return result;
}

std::string HexOrdinal(std::uint32_t ordinal) {
    return "#" + std::to_string(ordinal);
}

// ---- module resolution -----------------------------------------------------------------------

struct LoadedModule {
    PInvokeNativeModule Info;
    std::unique_ptr<PeImage> Image;
};

struct ModuleCache {
    std::vector<LoadedModule> Modules;
    std::map<std::string, std::size_t> Index;
};

std::string EnvironmentVariable(const char* name) {
#ifdef _WIN32
    char* value = nullptr;
    std::size_t length = 0;
    if (_dupenv_s(&value, &length, name) == 0 && value != nullptr) {
        std::string result(value);
        std::free(value);
        return result;
    }
    return {};
#else
    const char* value = std::getenv(name);
    return value != nullptr ? std::string(value) : std::string();
#endif
}

std::filesystem::path WindowsDirectory() {
#ifdef _WIN32
    for (const char* name : {"SystemRoot", "windir"}) {
        const std::string value = EnvironmentVariable(name);
        if (!value.empty()) {
            return std::filesystem::path(value);
        }
    }
    return std::filesystem::path("C:/Windows");
#else
    return {};
#endif
}

std::optional<std::filesystem::path> FindModuleFile(
    std::string_view name, const std::vector<std::filesystem::path>& directories) {
    if (name.empty() || name.find_first_of("/\\:") != std::string_view::npos) {
        return std::nullopt;
    }
    std::vector<std::string> candidates{std::string(name)};
    if (std::filesystem::path(name).extension().empty()) {
        candidates.push_back(std::string(name) + ".dll");
    }
    for (const std::filesystem::path& directory : directories) {
        for (const std::string& candidate : candidates) {
            std::error_code error;
            const std::filesystem::path path = directory / candidate;
            if (std::filesystem::is_regular_file(path, error)) {
                return path;
            }
        }
    }
    return std::nullopt;
}

void AddIssue(PInvokeReport& report, std::string code, PInvokeSeverity severity,
              std::string message, std::string module = {}, std::string method = {}) {
    PInvokeIssue issue;
    issue.Code = std::move(code);
    issue.Severity = severity;
    issue.Message = std::move(message);
    issue.Module = std::move(module);
    issue.ManagedMethod = std::move(method);
    report.Issues.push_back(std::move(issue));
}

std::size_t LoadModule(std::string name, const PInvokeAuditOptions& options, bool reportMissing,
                       PInvokeReport& report, ModuleCache& cache) {
    const std::string key = Lower(name);
    const auto existing = cache.Index.find(key);
    if (existing != cache.Index.end()) {
        return existing->second;
    }

    LoadedModule loaded;
    loaded.Info.Name = std::move(name);

    const std::optional<std::filesystem::path> path =
        FindModuleFile(loaded.Info.Name, options.SearchDirectories);
    if (!path.has_value()) {
        loaded.Info.Error = "not found in the search directories";
        if (reportMissing) {
            AddIssue(report, "module.missing", PInvokeSeverity::Error,
                     "native module '" + loaded.Info.Name + "' was not found");
        }
    } else {
        loaded.Info.Found = true;
        loaded.Info.Path = path->string();
        try {
            loaded.Image = std::make_unique<PeImage>(PeImage::FromFile(*path));
            loaded.Info.MachineType = loaded.Image->MachineType();
            const Exports& exports = loaded.Image->ExportDirectory();
            loaded.Info.Parsed = exports.Parsed();
            if (!exports.Present()) {
                loaded.Info.Error = "module has no export directory";
                AddIssue(report, "module.no_exports", PInvokeSeverity::Error,
                         "native module '" + loaded.Info.Name + "' has no export directory",
                         loaded.Info.Name);
            } else if (!exports.Parsed()) {
                loaded.Info.Error = exports.Warning().empty() ? "export directory is unreadable"
                                                            : exports.Warning();
                AddIssue(report, "module.no_exports", PInvokeSeverity::Error,
                         "native module '" + loaded.Info.Name +
                             "' has an unreadable export directory: " + loaded.Info.Error,
                         loaded.Info.Name);
            }
        } catch (const Error& error) {
            loaded.Info.Error = error.what();
            AddIssue(report, "module.unreadable", PInvokeSeverity::Error,
                     "native module '" + loaded.Info.Name + "' could not be parsed: " +
                         error.what(),
                     loaded.Info.Name);
        } catch (const std::exception& error) {
            loaded.Info.Error = error.what();
            AddIssue(report, "module.unreadable", PInvokeSeverity::Error,
                     "native module '" + loaded.Info.Name + "' could not be read: " + error.what(),
                     loaded.Info.Name);
        }
    }

    const std::size_t index = cache.Modules.size();
    cache.Index.emplace(key, index);
    report.Modules.push_back(loaded.Info);
    cache.Modules.push_back(std::move(loaded));
    return index;
}

bool ArchitectureCompatible(PInvokeTargetArch target, Machine machine) {
    switch (target) {
        case PInvokeTargetArch::AnyCpu:
            return machine == Machine::I386 || machine == Machine::Amd64 ||
                   machine == Machine::Arm64 || machine == Machine::Arm64Ec;
        case PInvokeTargetArch::X86:
            return machine == Machine::I386;
        case PInvokeTargetArch::X64:
            return machine == Machine::Amd64;
        case PInvokeTargetArch::Arm64:
            return machine == Machine::Arm64 || machine == Machine::Arm64Ec;
        case PInvokeTargetArch::Unknown:
            return true;
    }
    return true;
}

const ExportSymbol* FindExportByName(const Exports& exports, std::string_view name) {
    for (const ExportSymbol& symbol : exports.Symbols()) {
        // PE export lookup is case-sensitive; do not reuse Exports::Find, which is not.
        if (!symbol.Name.empty() && symbol.Name == name) {
            return &symbol;
        }
    }
    return nullptr;
}

bool SplitForwarder(std::string_view target, std::string& module, std::string& name) {
    const std::size_t dot = target.rfind('.');
    if (dot == std::string_view::npos || dot == 0 || dot + 1 >= target.size()) {
        return false;
    }
    module = std::string(target.substr(0, dot));
    name = std::string(target.substr(dot + 1));
    return true;
}

std::string ExportDisplayName(const ExportSymbol& symbol) {
    return symbol.Name.empty() ? HexOrdinal(symbol.Ordinal) : symbol.Name;
}

// ---- missing export diagnostics ---------------------------------------------------------------

std::size_t EditDistance(std::string_view left, std::string_view right) {
    if (left.size() > 96 || right.size() > 96) {
        return 96;
    }
    const std::size_t columns = right.size();
    std::vector<std::size_t> previous(columns + 1);
    std::vector<std::size_t> current(columns + 1);
    for (std::size_t column = 0; column <= columns; ++column) {
        previous[column] = column;
    }
    for (std::size_t row = 1; row <= left.size(); ++row) {
        current[0] = row;
        for (std::size_t column = 1; column <= columns; ++column) {
            const std::size_t substitution = left[row - 1] == right[column - 1] ? 0 : 1;
            std::size_t best = previous[column] + 1;
            best = std::min(best, current[column - 1] + 1);
            best = std::min(best, previous[column - 1] + substitution);
            current[column] = best;
        }
        previous.swap(current);
    }
    return previous[columns];
}

// Names in the module that the declaration probably meant: a case-only difference first, then the
// closest spellings. PE export lookup is case-sensitive, which is the most common false negative.
std::string ExportSuggestion(const Exports& exports, const std::string& wanted) {
    std::string caseMatch;
    std::vector<std::pair<std::size_t, std::string>> close;
    const std::string lowered = Lower(wanted);
    for (const ExportSymbol& symbol : exports.Symbols()) {
        if (symbol.Name.empty()) {
            continue;
        }
        if (Lower(symbol.Name) == lowered) {
            if (caseMatch.empty()) {
                caseMatch = symbol.Name;
            }
            continue;
        }
        if (wanted.size() >= 4) {
            const std::size_t distance = EditDistance(wanted, symbol.Name);
            if (distance <= 2) {
                close.emplace_back(distance, symbol.Name);
            }
        }
    }
    if (!caseMatch.empty()) {
        return "; '" + caseMatch +
               "' differs only in case, and PE export lookup is case-sensitive";
    }
    if (close.empty()) {
        return {};
    }
    std::sort(close.begin(), close.end());
    std::string hint;
    for (std::size_t index = 0; index < close.size() && index < 3; ++index) {
        hint += index == 0 ? "; closest exports: " : ", ";
        hint += "'" + close[index].second + "'";
    }
    return hint;
}

// ---- struct layout ----------------------------------------------------------------------------

std::uint32_t AlignUp(std::uint32_t value, std::uint32_t alignment) {
    if (alignment <= 1) {
        return value;
    }
    return (value + alignment - 1) / alignment * alignment;
}

std::string TypeDefFullName(const ClrRuntime& clr, std::uint32_t row) {
    const ClrTable* types = clr.FindTable(0x02);
    if (types == nullptr || row == 0 || row > types->Rows.size()) {
        return {};
    }
    const std::vector<std::uint32_t>& entry = types->Rows[row - 1];
    if (entry.size() < 3) {
        return {};
    }
    const std::string name = clr.String(entry[1]);
    const std::string nameSpace = clr.String(entry[2]);
    if (name.empty()) {
        return {};
    }
    return nameSpace.empty() ? name : nameSpace + "." + name;
}

std::string TypeExtendsName(const ClrRuntime& clr, std::uint32_t row) {
    const ClrTable* types = clr.FindTable(0x02);
    if (types == nullptr || row == 0 || row > types->Rows.size()) {
        return {};
    }
    const std::vector<std::uint32_t>& entry = types->Rows[row - 1];
    if (entry.size() < 4) {
        return {};
    }
    return TypeDefOrRefName(clr, entry[3]);
}

std::uint32_t KnownForeignValueTypeSize(const std::string& name) {
    static const std::map<std::string, std::uint32_t> sizes{
        {"System.Guid", 16},
        {"System.DateTime", 8},
        {"System.TimeSpan", 8},
    };
    const auto found = sizes.find(name);
    return found != sizes.end() ? found->second : 0;
}

// Lays out the value types used by P/Invoke signatures the way the CLR does: sequential fields
// aligned to min(pack, field size), or the explicit FieldLayout offsets, rounded up to the pack.
class StructLayoutAnalyzer {
public:
    StructLayoutAnalyzer(const ClrRuntime& clr, std::uint32_t pointerSize, bool pointerFixed)
        : m_Clr(clr), m_PointerSize(pointerSize), m_PointerFixed(pointerFixed) {}

    bool Analyze(const std::string& name, PInvokeStructLayout& out) {
        return AnalyzeValueType(name, out, 0);
    }

private:
    struct FieldSize {
        std::uint32_t Size = 0;
        bool Known = true;
        bool Blittable = true;
        bool PointerDependent = false;
    };

    bool FindType(const std::string& name, std::uint32_t& row, bool& isEnum) const {
        const ClrTable* types = m_Clr.FindTable(0x02);
        if (types == nullptr) {
            return false;
        }
        for (std::size_t index = 0; index < types->Rows.size(); ++index) {
            const std::uint32_t candidate = static_cast<std::uint32_t>(index + 1);
            if (TypeDefFullName(m_Clr, candidate) != name) {
                continue;
            }
            row = candidate;
            isEnum = TypeExtendsName(m_Clr, candidate) == "System.Enum";
            return true;
        }
        return false;
    }

    FieldSize Resolve(const ParsedType& type, int depth) {
        FieldSize size;
        const std::uint8_t element = type.Element;
        if (element == 0x02) {  // bool marshals as a 4-byte Win32 BOOL unless MarshalAs says otherwise
            size.Size = 4;
            size.Blittable = false;
            return size;
        }
        if (element == 0x03) {  // char is 1 or 2 bytes depending on the CharSet
            size.Size = 2;
            size.Blittable = false;
            return size;
        }
        if (element >= 0x04 && element <= 0x0D) {
            size.Size = PrimitiveSize(element);
            return size;
        }
        if (element == 0x0E || element == 0x14 || element == 0x15 || element == 0x1C ||
            element == 0x1D) {  // string, array, generic instance, object, szarray
            size.Size = m_PointerSize;
            size.Blittable = false;
            size.PointerDependent = !m_PointerFixed;
            return size;
        }
        if (element == 0x0F || element == 0x18 || element == 0x19) {  // pointer, native int/uint
            size.Size = m_PointerSize;
            size.PointerDependent = !m_PointerFixed;
            return size;
        }
        if (element == 0x11) {  // valuetype
            const std::uint32_t known = KnownForeignValueTypeSize(type.Name);
            if (known != 0) {
                size.Size = known;
                return size;
            }
            PInvokeStructLayout nested;
            if (depth <= 8 && AnalyzeValueType(type.Name, nested, depth)) {
                size.Size = nested.Size;
                size.Blittable = nested.Blittable;
                size.PointerDependent = nested.PointerSizeDependent;
                size.Known = nested.SizeKnown;
            } else {
                size.Size = m_PointerSize;
                size.Blittable = false;
                size.Known = false;
            }
            return size;
        }
        if (element == 0x12) {  // class reference
            size.Size = m_PointerSize;
            size.Blittable = false;
            size.PointerDependent = !m_PointerFixed;
            return size;
        }
        size.Size = m_PointerSize;
        size.Blittable = false;
        size.Known = false;
        return size;
    }

    bool AnalyzeValueType(const std::string& name, PInvokeStructLayout& out, int depth) {
        if (depth > 8) {
            return false;
        }
        const auto cached = m_Cache.find(name);
        if (cached != m_Cache.end()) {
            out = cached->second;
            return true;
        }
        if (m_Active.count(name) != 0) {
            return false;
        }

        std::uint32_t row = 0;
        bool isEnum = false;
        if (!FindType(name, row, isEnum) || isEnum) {
            return false;
        }
        const ClrTable* types = m_Clr.FindTable(0x02);
        const ClrTable* fields = m_Clr.FindTable(0x04);
        if (types == nullptr || fields == nullptr) {
            return false;
        }
        const std::vector<std::uint32_t>& type = types->Rows[row - 1];
        if (type.size() < 5) {
            return false;
        }

        m_Active.insert(name);
        PInvokeStructLayout layout;
        layout.Name = name;
        layout.Explicit = (type[0] & 0x00000010u) != 0;
        layout.Pack = 8;
        if (const ClrTable* classLayout = m_Clr.FindTable(0x0F)) {
            for (const std::vector<std::uint32_t>& entry : classLayout->Rows) {
                if (entry.size() < 3 || entry[2] != row) {
                    continue;
                }
                const std::uint16_t pack = static_cast<std::uint16_t>(entry[0]);
                if (pack == 1 || pack == 2 || pack == 4 || pack == 8 || pack == 16) {
                    layout.Pack = pack;
                }
                layout.DeclaredSize = entry[1];
                break;
            }
        }

        std::map<std::uint32_t, std::uint32_t> fixedOffsets;
        if (const ClrTable* fieldLayout = m_Clr.FindTable(0x10)) {
            for (const std::vector<std::uint32_t>& entry : fieldLayout->Rows) {
                if (entry.size() >= 2) {
                    fixedOffsets.emplace(entry[1], entry[0]);
                }
            }
        }

        const std::uint32_t start = type[4];
        std::uint32_t next = static_cast<std::uint32_t>(fields->Rows.size()) + 1;
        if (row < types->Rows.size()) {
            const std::vector<std::uint32_t>& following = types->Rows[row];
            if (following.size() >= 5 && following[4] != 0) {
                next = following[4];
            }
        }

        std::uint32_t cursor = 0;
        std::uint32_t maxAlignment = 1;
        bool sizeKnown = true;
        for (std::uint32_t fieldRow = start;
             fieldRow != 0 && fieldRow < next && fieldRow <= fields->Rows.size(); ++fieldRow) {
            const std::vector<std::uint32_t>& field = fields->Rows[fieldRow - 1];
            if (field.size() < 3) {
                continue;
            }
            const std::uint16_t flags = static_cast<std::uint16_t>(field[0]);
            // Static and literal fields do not contribute to the marshalled layout.
            if ((flags & 0x0010u) != 0 || (flags & 0x0040u) != 0) {
                continue;
            }

            PInvokeStructField entry;
            entry.Name = m_Clr.String(field[1]);
            BlobReader reader(m_Clr.Blob(field[2]));
            std::uint8_t marker = 0;
            ParsedType fieldType;
            if (!reader.U8(marker) || marker != 0x06 ||
                !ReadType(reader, m_Clr, fieldType, 0)) {
                entry.Type = "<unreadable>";
                entry.Blittable = false;
                entry.SizeKnown = false;
                layout.Blittable = false;
                sizeKnown = false;
                layout.Fields.push_back(std::move(entry));
                continue;
            }

            const FieldSize resolved = Resolve(fieldType, depth + 1);
            entry.Type = fieldType.Name;
            entry.Size = resolved.Size;
            entry.Blittable = resolved.Blittable;
            entry.SizeKnown = resolved.Known;
            layout.Blittable = layout.Blittable && resolved.Blittable;
            layout.PointerSizeDependent =
                layout.PointerSizeDependent || resolved.PointerDependent;
            sizeKnown = sizeKnown && resolved.Known;

            const std::uint32_t extent = resolved.Size == 0 ? 1 : resolved.Size;
            const std::uint32_t alignment =
                std::max<std::uint32_t>(1, std::min<std::uint32_t>(layout.Pack, extent));
            maxAlignment = std::max(maxAlignment, alignment);
            if (layout.Explicit) {
                const auto fixed = fixedOffsets.find(fieldRow);
                entry.Offset = fixed != fixedOffsets.end() ? fixed->second : cursor;
                cursor = std::max(cursor, entry.Offset + extent);
            } else {
                entry.Offset = AlignUp(cursor, alignment);
                cursor = entry.Offset + extent;
            }
            layout.Fields.push_back(std::move(entry));
        }

        layout.Size = AlignUp(cursor, std::min<std::uint32_t>(layout.Pack, maxAlignment));
        layout.SizeKnown = sizeKnown;
        m_Active.erase(name);
        m_Cache.emplace(name, layout);
        out = std::move(layout);
        return true;
    }

    const ClrRuntime& m_Clr;
    std::uint32_t m_PointerSize;
    bool m_PointerFixed;
    std::map<std::string, PInvokeStructLayout> m_Cache;
    std::set<std::string> m_Active;
};

std::string StripTypeDecoration(std::string name) {
    while (!name.empty()) {
        const char last = name.back();
        if (last == '*' || last == '&') {
            name.pop_back();
            continue;
        }
        if (last == ']') {
            const std::size_t open = name.rfind('[');
            if (open == std::string::npos) {
                break;
            }
            name.erase(open);
            continue;
        }
        break;
    }
    return name;
}

void AuditStructLayouts(const ClrRuntime& clr, PInvokeTargetArch target, PInvokeReport& report) {
    std::set<std::string> candidates;
    for (const PInvokeDeclaration& declaration : report.Declarations) {
        const std::string returned = StripTypeDecoration(declaration.ReturnType);
        if (!returned.empty()) {
            candidates.insert(returned);
        }
        for (const std::string& parameter : declaration.ParameterTypes) {
            const std::string stripped = StripTypeDecoration(parameter);
            if (!stripped.empty()) {
                candidates.insert(stripped);
            }
        }
    }

    const bool pointerFixed = target == PInvokeTargetArch::X86 ||
                              target == PInvokeTargetArch::X64 ||
                              target == PInvokeTargetArch::Arm64;
    const std::uint32_t pointerSize = target == PInvokeTargetArch::X86 ? 4u : 8u;
    StructLayoutAnalyzer analyzer(clr, pointerSize, pointerFixed);
    for (const std::string& name : candidates) {
        PInvokeStructLayout layout;
        if (!analyzer.Analyze(name, layout)) {
            continue;
        }
        if (!layout.Blittable) {
            std::string offending;
            for (const PInvokeStructField& field : layout.Fields) {
                if (!field.Blittable) {
                    offending = field.Name;
                    break;
                }
            }
            AddIssue(report, "struct.non_blittable", PInvokeSeverity::Warning,
                     "struct '" + layout.Name + "' is not blittable" +
                         (offending.empty() ? std::string()
                                            : " (field '" + offending + "')") +
                         ", so the interop marshaller rebuilds it instead of pinning it",
                     {}, {});
        }
        if (layout.PointerSizeDependent) {
            AddIssue(report, "struct.pointer_size", PInvokeSeverity::Warning,
                     "struct '" + layout.Name +
                         "' contains pointer-sized fields, so its size differs between 32-bit and "
                         "64-bit processes",
                     {}, {});
        }
        if (!layout.SizeKnown) {
            AddIssue(report, "struct.size_unknown", PInvokeSeverity::Warning,
                     "struct '" + layout.Name +
                         "' has a field whose size could not be determined; its reported size is a "
                         "lower bound",
                     {}, {});
        }
        if (layout.DeclaredSize != 0 && layout.DeclaredSize < layout.Size) {
            AddIssue(report, "struct.size_conflict", PInvokeSeverity::Error,
                     "struct '" + layout.Name + "' declares size " +
                         std::to_string(layout.DeclaredSize) + " but its fields need " +
                         std::to_string(layout.Size) + " bytes",
                     {}, {});
        }
        report.Structs.push_back(std::move(layout));
    }
}

} // namespace

std::size_t PInvokeReport::ErrorCount() const noexcept {
    std::size_t count = 0;
    for (const PInvokeIssue& issue : Issues) {
        if (issue.Severity == PInvokeSeverity::Error) {
            ++count;
        }
    }
    return count;
}

std::size_t PInvokeReport::WarningCount() const noexcept {
    std::size_t count = 0;
    for (const PInvokeIssue& issue : Issues) {
        if (issue.Severity == PInvokeSeverity::Warning) {
            ++count;
        }
    }
    return count;
}

std::string_view ToString(PInvokeSeverity severity) noexcept {
    switch (severity) {
        case PInvokeSeverity::Info: return "info";
        case PInvokeSeverity::Warning: return "warning";
        case PInvokeSeverity::Error: return "error";
    }
    return "error";
}

std::string_view ToString(PInvokeCharSet charset) noexcept {
    switch (charset) {
        case PInvokeCharSet::NotSpec: return "not-specified";
        case PInvokeCharSet::Ansi: return "ansi";
        case PInvokeCharSet::Unicode: return "unicode";
        case PInvokeCharSet::Auto: return "auto";
    }
    return "unknown";
}

std::string_view ToString(PInvokeCallingConvention convention) noexcept {
    switch (convention) {
        case PInvokeCallingConvention::NotSpec: return "not-specified";
        case PInvokeCallingConvention::Winapi: return "winapi";
        case PInvokeCallingConvention::Cdecl: return "cdecl";
        case PInvokeCallingConvention::Stdcall: return "stdcall";
        case PInvokeCallingConvention::Thiscall: return "thiscall";
        case PInvokeCallingConvention::Fastcall: return "fastcall";
        case PInvokeCallingConvention::Unknown: return "unknown";
    }
    return "unknown";
}

std::string_view ToString(PInvokeTargetArch arch) noexcept {
    switch (arch) {
        case PInvokeTargetArch::AnyCpu: return "anycpu";
        case PInvokeTargetArch::X86: return "x86";
        case PInvokeTargetArch::X64: return "x64";
        case PInvokeTargetArch::Arm64: return "arm64";
        case PInvokeTargetArch::Unknown: return "unknown";
    }
    return "unknown";
}

PInvokeTargetArch TargetArchitecture(const PeImage& assembly) {
    const ClrRuntime& clr = assembly.Clr();
    if (!clr.IsIlOnly()) {
        switch (assembly.MachineType()) {
            case Machine::I386:
            case Machine::ChpeX86:
                return PInvokeTargetArch::X86;
            case Machine::Amd64:
                return PInvokeTargetArch::X64;
            case Machine::Arm64:
            case Machine::Arm64Ec:
                return PInvokeTargetArch::Arm64;
            default:
                return PInvokeTargetArch::Unknown;
        }
    }
    const std::uint32_t flags = clr.Header().Flags;
    if ((flags & 0x00000002u) != 0 || (flags & 0x00020000u) != 0) {
        return PInvokeTargetArch::X86;
    }
    if (assembly.MachineType() == Machine::Arm64) {
        return PInvokeTargetArch::Arm64;
    }
    if (assembly.IsPe32Plus()) {
        return PInvokeTargetArch::X64;
    }
    return PInvokeTargetArch::AnyCpu;
}

std::vector<std::filesystem::path> DefaultNativeSearchDirectories(PInvokeTargetArch target) {
    std::vector<std::filesystem::path> directories;
    const std::filesystem::path windows = WindowsDirectory();
    if (windows.empty()) {
        return directories;
    }

    const std::filesystem::path system32 = windows / "System32";
    const std::filesystem::path syswow64 = windows / "SysWOW64";
    std::error_code error;
    const bool hasSystem32 = std::filesystem::is_directory(system32, error);
    const bool hasWow64 = std::filesystem::is_directory(syswow64, error);

    const auto add = [&directories](const std::filesystem::path& path) {
        for (const std::filesystem::path& existing : directories) {
            if (existing == path) {
                return;
            }
        }
        directories.push_back(path);
    };

    switch (target) {
        case PInvokeTargetArch::X86:
            // The loader of a 32-bit process opens System32 through WOW64 redirection, which is
            // the SysWOW64 directory on a 64-bit system. On 32-bit Windows there is only System32.
            if (hasWow64) {
                add(syswow64);
            } else if (hasSystem32) {
                add(system32);
            }
            break;
        case PInvokeTargetArch::X64:
        case PInvokeTargetArch::Arm64:
            if (hasSystem32) {
                add(system32);
            }
            break;
        case PInvokeTargetArch::AnyCpu:
        case PInvokeTargetArch::Unknown:
            if (hasSystem32) {
                add(system32);
            }
            if (hasWow64) {
                add(syswow64);
            }
            break;
    }
    return directories;
}

std::vector<PInvokeDeclaration> ReadPInvokeDeclarations(const ClrRuntime& clr) {
    std::vector<PInvokeDeclaration> declarations;
    const ClrTable* implMap = clr.FindTable(0x1C);
    const ClrTable* methods = clr.FindTable(0x06);
    const ClrTable* modules = clr.FindTable(0x1A);
    if (implMap == nullptr || methods == nullptr) {
        return declarations;
    }

    for (const std::vector<std::uint32_t>& row : implMap->Rows) {
        if (row.size() < 4) {
            continue;
        }
        const std::optional<ClrCodedTarget> member =
            DecodeClrCodedIndex(ClrCodedIndex::MemberForwarded, row[1]);
        // ImplMap can also describe a forwarded field; only MethodDef rows are P/Invokes.
        if (!member.has_value() || member->Table != 0x06 || member->Row == 0 ||
            member->Row > methods->Rows.size()) {
            continue;
        }
        const std::vector<std::uint32_t>& method = methods->Rows[member->Row - 1];
        if (method.size() < 6) {
            continue;
        }

        PInvokeDeclaration declaration;
        declaration.ManagedMethod = clr.String(method[3]);
        declaration.ManagedType = FindDeclaringType(clr, member->Row);
        declaration.EntryPoint = clr.String(row[2]);
        if (declaration.EntryPoint.empty()) {
            declaration.EntryPoint = declaration.ManagedMethod;
        }
        if (modules != nullptr && row[3] != 0 && row[3] <= modules->Rows.size() &&
            !modules->Rows[row[3] - 1].empty()) {
            declaration.Module = clr.String(modules->Rows[row[3] - 1][0]);
        }

        const std::uint16_t flags = static_cast<std::uint16_t>(row[0]);
        declaration.MappingFlags = flags;
        declaration.NoMangle = (flags & 0x0001u) != 0;
        declaration.SupportsLastError = (flags & 0x0040u) != 0;
        switch (flags & 0x0006u) {
            case 0x0002u: declaration.CharSet = PInvokeCharSet::Ansi; break;
            case 0x0004u: declaration.CharSet = PInvokeCharSet::Unicode; break;
            case 0x0006u: declaration.CharSet = PInvokeCharSet::Auto; break;
            default: declaration.CharSet = PInvokeCharSet::NotSpec; break;
        }
        switch (flags & 0x0700u) {
            case 0x0100u: declaration.CallingConvention = PInvokeCallingConvention::Winapi; break;
            case 0x0200u: declaration.CallingConvention = PInvokeCallingConvention::Cdecl; break;
            case 0x0300u: declaration.CallingConvention = PInvokeCallingConvention::Stdcall; break;
            case 0x0400u: declaration.CallingConvention = PInvokeCallingConvention::Thiscall; break;
            case 0x0500u: declaration.CallingConvention = PInvokeCallingConvention::Fastcall; break;
            default: declaration.CallingConvention = PInvokeCallingConvention::NotSpec; break;
        }

        if (declaration.EntryPoint.size() > 1 && declaration.EntryPoint[0] == '#') {
            std::uint32_t ordinal = 0;
            bool valid = true;
            for (std::size_t index = 1; index < declaration.EntryPoint.size(); ++index) {
                const char digit = declaration.EntryPoint[index];
                if (digit < '0' || digit > '9') {
                    valid = false;
                    break;
                }
                const std::uint32_t value = static_cast<std::uint32_t>(digit - '0');
                if (ordinal > (0xFFFFu - value) / 10u) {
                    valid = false;
                    break;
                }
                ordinal = ordinal * 10u + value;
            }
            if (valid && ordinal != 0) {
                declaration.ByOrdinal = true;
                declaration.Ordinal = ordinal;
            }
        }

        const ByteView signatureBlob = clr.Blob(method[4]);
        BlobReader reader(signatureBlob);
        ParsedSignature signature;
        if (!ReadMethodSignature(reader, clr, signature, 0)) {
            declaration.SignatureValid = false;
            declaration.SignatureError =
                signature.Error.empty() ? "unreadable method signature" : signature.Error;
        } else {
            declaration.SignatureValid = true;
            declaration.ParameterCount =
                static_cast<std::uint32_t>(signature.Parameters.size());
            declaration.ReturnType = signature.Return.Name;
            declaration.ParameterTypes.reserve(signature.Parameters.size());
            for (const ParsedType& parameter : signature.Parameters) {
                declaration.ParameterTypes.push_back(
                    parameter.Name.empty() ? "<unknown>" : parameter.Name);
            }
        }

        declarations.push_back(std::move(declaration));
    }
    return declarations;
}

PInvokeReport AuditPInvokes(const PeImage& assembly, const PInvokeAuditOptions& options) {
    PInvokeReport report;
    for (const std::filesystem::path& directory : options.SearchDirectories) {
        report.SearchDirectories.push_back(directory.string());
    }
    const ClrRuntime& clr = assembly.Clr();
    if (!clr.Present()) {
        AddIssue(report, "assembly.not_managed", PInvokeSeverity::Error,
                 "the input is not a managed assembly");
        return report;
    }
    if (!clr.Parsed()) {
        AddIssue(report, "clr.unparsed", PInvokeSeverity::Error,
                 "the CLR header is present but its metadata could not be parsed: " +
                     clr.Warning());
        return report;
    }

    report.TargetArchitecture =
        options.TargetArchitectureOverride.value_or(TargetArchitecture(assembly));
    report.Declarations = ReadPInvokeDeclarations(clr);

    // Two declarations that bind the same native entry point with different signatures mean one
    // of them is wrong, and the failure only shows up as a stack or register corruption at run
    // time. This is invisible to tools that only look at the export table.
    {
        std::map<std::string, const PInvokeDeclaration*> seen;
        for (const PInvokeDeclaration& declaration : report.Declarations) {
            const std::string key =
                Lower(declaration.Module) + "!" +
                (declaration.ByOrdinal ? HexOrdinal(declaration.Ordinal)
                                       : Lower(declaration.EntryPoint));
            const auto existing = seen.find(key);
            if (existing == seen.end()) {
                seen.emplace(key, &declaration);
                continue;
            }
            const PInvokeDeclaration& first = *existing->second;
            if (first.ParameterCount == declaration.ParameterCount &&
                first.ParameterTypes == declaration.ParameterTypes &&
                first.ReturnType == declaration.ReturnType) {
                continue;
            }
            AddIssue(report, "declaration.duplicate", PInvokeSeverity::Warning,
                     "P/Invoke '" + declaration.ManagedType + "." +
                         declaration.ManagedMethod + "' and '" + first.ManagedType + "." +
                         first.ManagedMethod +
                         "' bind the same native entry point with different signatures",
                     declaration.Module, declaration.ManagedMethod);
        }
    }

    if (options.CheckStructLayouts) {
        AuditStructLayouts(clr, report.TargetArchitecture, report);
    }

    for (const PInvokeDeclaration& declaration : report.Declarations) {
        if (!declaration.SignatureValid) {
            AddIssue(report, "signature.unreadable", PInvokeSeverity::Warning,
                     "managed signature for '" + declaration.ManagedType + "." +
                         declaration.ManagedMethod + "' could not be decoded: " +
                         declaration.SignatureError,
                     declaration.Module, declaration.ManagedMethod);
        }
    }
    if (report.Declarations.empty()) {
        return report;
    }

    const PInvokeTargetArch targetArchitecture = report.TargetArchitecture;
    ModuleCache cache;
    std::set<std::string> architectureReported;

    for (const PInvokeDeclaration& declaration : report.Declarations) {
        PInvokeBinding binding;
        binding.Declaration = declaration;
        binding.ByOrdinal = declaration.ByOrdinal;

        if (declaration.Module.empty()) {
            AddIssue(report, "module.invalid", PInvokeSeverity::Error,
                     "P/Invoke '" + declaration.ManagedType + "." + declaration.ManagedMethod +
                         "' has an empty module name",
                     {}, declaration.ManagedMethod);
            report.Bindings.push_back(std::move(binding));
            continue;
        }

        const std::size_t moduleIndex =
            LoadModule(declaration.Module, options, true, report, cache);
        const PInvokeNativeModule& module = cache.Modules[moduleIndex].Info;
        binding.ModulePath = module.Path;
        if (!module.Found || !module.Parsed || cache.Modules[moduleIndex].Image == nullptr) {
            report.Bindings.push_back(std::move(binding));
            continue;
        }

        if (options.CheckArchitecture &&
            !ArchitectureCompatible(targetArchitecture, module.MachineType)) {
            binding.ArchitectureCompatible = false;
            if (architectureReported.insert(Lower(module.Name)).second) {
                AddIssue(report, "architecture.mismatch", PInvokeSeverity::Error,
                         "assembly targets " + std::string(ToString(targetArchitecture)) +
                             " but native module '" + module.Name + "' is " +
                             std::string(ToString(module.MachineType)),
                         module.Name);
            }
        }

        const Exports& exports = cache.Modules[moduleIndex].Image->ExportDirectory();
        const ExportSymbol* symbol = nullptr;
        if (declaration.ByOrdinal) {
            symbol = exports.FindByOrdinal(declaration.Ordinal);
        } else {
            std::vector<std::string> candidates;
            candidates.push_back(declaration.EntryPoint);
            if (!declaration.NoMangle) {
                const char suffix =
                    declaration.CharSet == PInvokeCharSet::Ansi ||
                            declaration.CharSet == PInvokeCharSet::NotSpec
                        ? 'A'
                        : 'W';
                candidates.push_back(declaration.EntryPoint + suffix);
            }
            for (const std::string& candidate : candidates) {
                symbol = FindExportByName(exports, candidate);
                if (symbol != nullptr) {
                    if (candidate != declaration.EntryPoint) {
                        binding.Note = "resolved through the " + std::string(1, candidate.back()) +
                                       " suffix";
                    }
                    break;
                }
            }
        }

        if (symbol == nullptr) {
            const std::string wanted = declaration.ByOrdinal
                                           ? HexOrdinal(declaration.Ordinal)
                                           : declaration.EntryPoint;
            std::string message = "entry point '" + wanted + "' was not found in native module '" +
                                  module.Name + "'";
            if (!declaration.ByOrdinal) {
                // Report the A/W pair the declaration did not try before the generic spelling
                // hints, because the CharSet is the actual mistake in that case.
                if (!declaration.NoMangle) {
                    const char probed = declaration.CharSet == PInvokeCharSet::Ansi ||
                                                declaration.CharSet == PInvokeCharSet::NotSpec
                                            ? 'A'
                                            : 'W';
                    const std::string alternative =
                        declaration.EntryPoint + (probed == 'A' ? 'W' : 'A');
                    if (FindExportByName(exports, alternative) != nullptr) {
                        AddIssue(report, "export.charset_mismatch", PInvokeSeverity::Error,
                                 "entry point '" + declaration.EntryPoint + "' was probed with the '" +
                                     std::string(1, probed) + "' suffix (CharSet " +
                                     std::string(ToString(declaration.CharSet)) + "), but only '" +
                                     alternative +
                                     "' exists; set the matching CharSet or EntryPoint",
                                 module.Name, declaration.ManagedMethod);
                    }
                }
                message += ExportSuggestion(exports, declaration.EntryPoint);
            }
            AddIssue(report, "export.missing", PInvokeSeverity::Error, message, module.Name,
                     declaration.ManagedMethod);
            report.Bindings.push_back(std::move(binding));
            continue;
        }

        binding.Resolved = true;
        binding.ResolvedExport = ExportDisplayName(*symbol);
        binding.Forwarded = symbol->Forwarder;
        binding.ForwarderTarget = symbol->ForwarderName;

        if (symbol->Forwarder && options.FollowForwarders && !symbol->ForwarderName.empty()) {
            // api-ms-win-* stubs and the kernel32 -> KERNELBASE split mean forwarders commonly
            // chain. Follow the whole chain to the module that finally implements the function
            // instead of stopping at the first hop.
            std::string chain = module.Name + "!" + ExportDisplayName(*symbol);
            std::set<std::string> visited;
            visited.insert(Lower(module.Name) + "!" + Lower(binding.ResolvedExport));
            const ExportSymbol* current = symbol;
            bool verified = false;
            for (int hop = 0; hop < 8; ++hop) {
                if (current == nullptr || !current->Forwarder || current->ForwarderName.empty()) {
                    verified = true;
                    break;
                }
                std::string forwardModule;
                std::string forwardName;
                if (!SplitForwarder(current->ForwarderName, forwardModule, forwardName)) {
                    AddIssue(report, "forwarder.invalid", PInvokeSeverity::Warning,
                             "forwarder '" + current->ForwarderName +
                                 "' is not a module.export pair",
                             module.Name, declaration.ManagedMethod);
                    break;
                }
                chain += " -> " + forwardModule + "!" + forwardName;
                if (!visited.insert(Lower(forwardModule) + "!" + Lower(forwardName)).second) {
                    AddIssue(report, "forwarder.cycle", PInvokeSeverity::Error,
                             "forwarder chain for '" + declaration.EntryPoint +
                                 "' loops back to '" + forwardModule + "!" + forwardName + "'",
                             module.Name, declaration.ManagedMethod);
                    break;
                }

                const std::size_t forwardIndex =
                    LoadModule(forwardModule, options, false, report, cache);
                const PInvokeNativeModule& forward = cache.Modules[forwardIndex].Info;
                if (!forward.Found) {
                    AddIssue(report, "forwarder.unresolved", PInvokeSeverity::Warning,
                             "forwarder '" + current->ForwarderName + "' targets module '" +
                                 forwardModule + "', which is not in the search directories",
                             module.Name, declaration.ManagedMethod);
                    break;
                }
                if (!forward.Parsed || cache.Modules[forwardIndex].Image == nullptr) {
                    AddIssue(report, "forwarder.unreadable", PInvokeSeverity::Warning,
                             "forwarder target module '" + forwardModule +
                                 "' could not be parsed",
                             module.Name, declaration.ManagedMethod);
                    break;
                }
                if (options.CheckArchitecture &&
                    !ArchitectureCompatible(targetArchitecture, forward.MachineType)) {
                    AddIssue(report, "forwarder.architecture", PInvokeSeverity::Error,
                             "forwarder target module '" + forwardModule + "' is " +
                                 std::string(ToString(forward.MachineType)) +
                                 " but the assembly targets " +
                                 std::string(ToString(targetArchitecture)),
                             module.Name, declaration.ManagedMethod);
                    break;
                }

                const Exports& forwardExports =
                    cache.Modules[forwardIndex].Image->ExportDirectory();
                const ExportSymbol* forwarded = nullptr;
                if (forwardName.size() > 1 && forwardName[0] == '#') {
                    std::uint32_t ordinal = 0;
                    for (std::size_t index = 1; index < forwardName.size(); ++index) {
                        const char digit = forwardName[index];
                        if (digit < '0' || digit > '9') {
                            ordinal = 0;
                            break;
                        }
                        ordinal = ordinal * 10u + static_cast<std::uint32_t>(digit - '0');
                    }
                    forwarded = ordinal == 0 ? nullptr : forwardExports.FindByOrdinal(ordinal);
                } else {
                    forwarded = FindExportByName(forwardExports, forwardName);
                }
                if (forwarded == nullptr) {
                    AddIssue(report, "forwarder.missing", PInvokeSeverity::Error,
                             "forwarder '" + current->ForwarderName +
                                 "' does not exist in its target module",
                             module.Name, declaration.ManagedMethod);
                    break;
                }
                current = forwarded;
                if (hop == 7) {
                    AddIssue(report, "forwarder.depth", PInvokeSeverity::Warning,
                             "forwarder chain for '" + declaration.EntryPoint +
                                 "' is longer than 8 hops",
                             module.Name, declaration.ManagedMethod);
                }
            }
            binding.ForwarderChain = chain;
            if (verified) {
                binding.Note = chain + " (verified)";
            } else if (binding.Note.empty()) {
                binding.Note = chain;
            }
        }

        report.Bindings.push_back(std::move(binding));
    }

    return report;
}

} // namespace wefe
