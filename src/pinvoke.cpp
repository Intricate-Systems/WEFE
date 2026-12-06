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

    report.TargetArchitecture = TargetArchitecture(assembly);
    report.Declarations = ReadPInvokeDeclarations(clr);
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
            AddIssue(report, "export.missing", PInvokeSeverity::Error,
                     "entry point '" + wanted + "' was not found in native module '" +
                         module.Name + "'",
                     module.Name, declaration.ManagedMethod);
            report.Bindings.push_back(std::move(binding));
            continue;
        }

        binding.Resolved = true;
        binding.ResolvedExport = ExportDisplayName(*symbol);
        binding.Forwarded = symbol->Forwarder;
        binding.ForwarderTarget = symbol->ForwarderName;

        if (symbol->Forwarder && options.FollowForwarders && !symbol->ForwarderName.empty()) {
            std::string forwardModule;
            std::string forwardName;
            if (SplitForwarder(symbol->ForwarderName, forwardModule, forwardName)) {
                const std::size_t forwardIndex =
                    LoadModule(forwardModule, options, false, report, cache);
                const PInvokeNativeModule& forward = cache.Modules[forwardIndex].Info;
                if (!forward.Found) {
                    AddIssue(report, "forwarder.unresolved", PInvokeSeverity::Warning,
                             "forwarder '" + symbol->ForwarderName + "' targets module '" +
                                 forwardModule + "', which is not in the search directories",
                             module.Name, declaration.ManagedMethod);
                } else if (!forward.Parsed ||
                           cache.Modules[forwardIndex].Image == nullptr) {
                    AddIssue(report, "forwarder.unreadable", PInvokeSeverity::Warning,
                             "forwarder target module '" + forwardModule +
                                 "' could not be parsed",
                             module.Name, declaration.ManagedMethod);
                } else {
                    const Exports& forwardExports =
                        cache.Modules[forwardIndex].Image->ExportDirectory();
                    const ExportSymbol* forwarded = nullptr;
                    if (forwardName.size() > 1 && forwardName[0] == '#') {
                        const std::uint32_t ordinal = static_cast<std::uint32_t>(
                            std::strtoul(forwardName.c_str() + 1, nullptr, 10));
                        forwarded = forwardExports.FindByOrdinal(ordinal);
                    } else {
                        forwarded = FindExportByName(forwardExports, forwardName);
                    }
                    if (forwarded == nullptr) {
                        AddIssue(report, "forwarder.missing", PInvokeSeverity::Error,
                                 "forwarder '" + symbol->ForwarderName +
                                     "' does not exist in its target module",
                                 module.Name, declaration.ManagedMethod);
                    } else {
                        binding.Note = "forwarder target verified in " + forwardModule;
                    }
                }
            }
        }

        report.Bindings.push_back(std::move(binding));
    }

    return report;
}

} // namespace wefe
