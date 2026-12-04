#include "wefe/exceptions.hpp"

#include <algorithm>
#include <map>

#include "wefe/image.hpp"
#include "wefe/limits.hpp"
#include "wefe/text.hpp"

namespace wefe {

namespace {

inline constexpr std::size_t RuntimeFunctionSize = 12;
inline constexpr std::uint8_t ScopeTableC = 3;
inline constexpr std::uint8_t ScopeTableCpp = 4;

std::size_t SlotCount(UnwindOpcode opcode, std::uint8_t opInfo) {
    switch (opcode) {
    case UnwindOpcode::AllocateLarge:
        return opInfo == 0 ? 2 : 3;
    case UnwindOpcode::SaveNonVolatileFar:
    case UnwindOpcode::SaveXmm128Far:
        return 2;
    default:
        return 1;
    }
}

Bytes ReadHandlerPayload(const PeImage& image, Rva rva, std::uint32_t magic, std::uint32_t scopeCount) {
    if (magic != ScopeTableC && magic != ScopeTableCpp) {
        // Unknown language-specific payload: capture a bounded prefix so it can be inspected.
        const std::uint64_t limit = 256;
        const std::optional<ByteView> bytes = image.TryReadRva(rva, limit);
        if (!bytes.has_value()) {
            return {};
        }
        return Bytes(bytes->begin(), bytes->end());
    }
    const std::size_t entrySize = magic == ScopeTableC ? 16 : 20;
    const std::uint64_t length = 8 + static_cast<std::uint64_t>(scopeCount) * entrySize;
    const std::optional<ByteView> bytes = image.TryReadRva(rva, length);
    if (!bytes.has_value()) {
        return {};
    }
    return Bytes(bytes->begin(), bytes->end());
}

} // namespace

std::string_view ToString(UnwindOpcode opcode) noexcept {
    switch (opcode) {
    case UnwindOpcode::PushNonVolatile: return "push-nonvolatile";
    case UnwindOpcode::AllocateLarge: return "alloc-large";
    case UnwindOpcode::AllocateSmall: return "alloc-small";
    case UnwindOpcode::SetFramePointer: return "set-fpreg";
    case UnwindOpcode::SaveNonVolatile: return "save-nonvolatile";
    case UnwindOpcode::SaveNonVolatileFar: return "save-nonvolatile-far";
    case UnwindOpcode::Epilog: return "epilog";
    case UnwindOpcode::SpareCode: return "spare-code";
    case UnwindOpcode::SaveXmm128: return "save-xmm128";
    case UnwindOpcode::SaveXmm128Far: return "save-xmm128-far";
    case UnwindOpcode::PushMachineFrame: return "push-machine-frame";
    }
    return "unknown";
}

ExceptionDirectory ExceptionDirectory::Parse(const PeImage& image) {
    ExceptionDirectory directory;
    const DataDirectory& entry = image.Directory(DirectoryIndex::Exception);
    if (!entry.Present()) {
        return directory;
    }
    directory.m_Status.Present = true;

    if (entry.Size % RuntimeFunctionSize != 0) {
        directory.m_Status.Warning = "exception directory size is not a multiple of the runtime function size";
    }

    const std::size_t count = entry.Size / RuntimeFunctionSize;
    if (count > limits::MaxRuntimeFunctions) {
        directory.m_Status.MarkUnparsed("runtime function count exceeds limit");
        return directory;
    }

    const std::optional<ByteView> table =
        image.TryReadRva(entry.Address, static_cast<std::uint64_t>(count) * RuntimeFunctionSize);
    if (!table.has_value()) {
        directory.m_Status.MarkUnparsed("exception directory lies outside the image");
        return directory;
    }

    const Reader reader(*table, "runtime function table");
    directory.m_Functions.reserve(count);
    for (std::size_t index = 0; index < count; ++index) {
        RuntimeFunction function;
        function.BeginAddress = reader.U32(index * RuntimeFunctionSize);
        function.EndAddress = reader.U32(index * RuntimeFunctionSize + 4);
        function.UnwindInfoAddress = reader.U32(index * RuntimeFunctionSize + 8);
        if (function.BeginAddress == 0 && function.EndAddress == 0 && function.UnwindInfoAddress == 0) {
            continue;
        }
        directory.m_Functions.push_back(function);
    }

    directory.m_Status.MarkParsed();
    return directory;
}

const RuntimeFunction* ExceptionDirectory::FindFunction(Rva address) const {
    for (const RuntimeFunction& function : m_Functions) {
        if (address >= function.BeginAddress && address < function.EndAddress) {
            return &function;
        }
    }
    return nullptr;
}

std::optional<UnwindInfo> ExceptionDirectory::ParseUnwindInfo(const PeImage& image, Rva unwindRva) const {
    const std::optional<ByteView> headerBytes = image.TryReadRva(unwindRva, 4);
    if (!headerBytes.has_value()) {
        return std::nullopt;
    }
    const Reader header(*headerBytes, "unwind info header");
    UnwindInfo info;
    const std::uint8_t packed = header.U8(0);
    info.Version = static_cast<std::uint8_t>(packed & 0x7);
    info.Flags = static_cast<UnwindFlags>(packed >> 3);
    info.SizeOfProlog = header.U8(1);
    const std::uint8_t codeSlots = header.U8(2);
    const std::uint8_t frame = header.U8(3);
    info.FrameRegister = static_cast<std::uint8_t>(frame & 0xF);
    info.FrameOffset = static_cast<std::uint8_t>(frame >> 4);

    const std::uint64_t codesLength = static_cast<std::uint64_t>(codeSlots) * 2;
    const std::optional<ByteView> codes = image.TryReadRva(unwindRva + 4, codesLength);
    if (!codes.has_value()) {
        return std::nullopt;
    }
    const Reader codeReader(*codes, "unwind codes");
    std::size_t slot = 0;
    while (slot < codeSlots) {
        if (info.Codes.size() >= limits::MaxUnwindCodes) {
            return std::nullopt;
        }
        const std::uint8_t codeOffset = codeReader.U8(slot * 2);
        const std::uint8_t field = codeReader.U8(slot * 2 + 1);
        UnwindCode code;
        code.CodeOffset = codeOffset;
        code.Opcode = static_cast<UnwindOpcode>(field & 0xF);
        code.OpInfo = static_cast<std::uint8_t>(field >> 4);
        const std::size_t slots = SlotCount(code.Opcode, code.OpInfo);
        if (slot + slots > codeSlots) {
            return std::nullopt;
        }
        if (slots == 2) {
            code.Extra = codeReader.U16(slot * 2 + 2);
        } else if (slots == 3) {
            code.Extra = codeReader.U32(slot * 2 + 2);
        }
        info.Codes.push_back(code);
        slot += slots;
    }

    std::uint64_t cursor = 4 + codesLength;
    if ((codeSlots & 1) != 0) {
        cursor += 2;
    }

    if (HasFlag(info.Flags, UnwindFlags::ChainInfo)) {
        const std::optional<ByteView> chained = image.TryReadRva(static_cast<Rva>(unwindRva + cursor), 12);
        if (chained.has_value()) {
            const Reader reader(*chained, "chained runtime function");
            RuntimeFunction function;
            function.BeginAddress = reader.U32(0);
            function.EndAddress = reader.U32(4);
            function.UnwindInfoAddress = reader.U32(8);
            info.ChainedFunction = function;
        }
        return info;
    }

    if (HasFlag(info.Flags, UnwindFlags::ExceptionHandler) ||
        HasFlag(info.Flags, UnwindFlags::TerminationHandler)) {
        const std::optional<ByteView> handlerBytes =
            image.TryReadRva(static_cast<Rva>(unwindRva + cursor), 4);
        if (!handlerBytes.has_value()) {
            return info;
        }
        info.HandlerRva = Reader(*handlerBytes, "handler rva").U32(0);
        cursor += 4;

        const Rva handlerDataRva = static_cast<Rva>(unwindRva + cursor);
        const std::optional<ByteView> magicBytes = image.TryReadRva(handlerDataRva, 8);
        if (magicBytes.has_value()) {
            const Reader magicReader(*magicBytes, "handler data");
            info.ScopeTableMagic = magicReader.U32(0);
            const std::uint32_t scopeCount = magicReader.U32(4);
            if (info.ScopeTableMagic == ScopeTableC && scopeCount <= 4096) {
                const std::optional<ByteView> scopes =
                    image.TryReadRva(handlerDataRva + 8, static_cast<std::uint64_t>(scopeCount) * 16);
                if (scopes.has_value()) {
                    const Reader scopeReader(*scopes, "scope table");
                    for (std::uint32_t index = 0; index < scopeCount; ++index) {
                        ScopeTableEntry scope;
                        scope.BeginAddress = scopeReader.U32(index * 16);
                        scope.EndAddress = scopeReader.U32(index * 16 + 4);
                        scope.HandlerAddress = scopeReader.U32(index * 16 + 8);
                        scope.JumpTarget = scopeReader.U32(index * 16 + 12);
                        info.Scopes.push_back(scope);
                    }
                }
            }
            info.HandlerData = ReadHandlerPayload(image, handlerDataRva, info.ScopeTableMagic, scopeCount);
        }
    }

    return info;
}

std::optional<UnwindInfo> ExceptionDirectory::UnwindFor(const PeImage& image, Rva address) const {
    const RuntimeFunction* function = FindFunction(address);
    if (function == nullptr) {
        return std::nullopt;
    }
    return ParseUnwindInfo(image, function->UnwindInfoAddress);
}

Bytes ExceptionDirectory::LeafUnwindInfo() {
    return Bytes{0x01, 0x00, 0x00, 0x00};
}

Bytes ExceptionDirectory::PushUnwindInfo(const std::vector<std::pair<std::uint8_t, std::uint8_t>>& pushes,
                                         std::uint8_t prologSize, std::uint8_t frameRegister,
                                         std::uint8_t frameOffset) {
    std::vector<UnwindCode> codes;
    codes.reserve(pushes.size());
    for (const auto& [codeOffset, registerIndex] : pushes) {
        UnwindCode code;
        code.CodeOffset = codeOffset;
        code.Opcode = UnwindOpcode::PushNonVolatile;
        code.OpInfo = registerIndex;
        codes.push_back(code);
    }
    std::sort(codes.begin(), codes.end(), [](const UnwindCode& left, const UnwindCode& right) {
        return left.CodeOffset > right.CodeOffset;
    });

    Bytes info;
    info.push_back(static_cast<std::uint8_t>(0x1)); // version 1, no flags
    info.push_back(prologSize);
    info.push_back(static_cast<std::uint8_t>(codes.size()));
    info.push_back(static_cast<std::uint8_t>((frameOffset << 4) | (frameRegister & 0xF)));
    for (const UnwindCode& code : codes) {
        info.push_back(code.CodeOffset);
        info.push_back(static_cast<std::uint8_t>((code.OpInfo << 4) | static_cast<std::uint8_t>(code.Opcode)));
    }
    if ((codes.size() & 1) != 0) {
        info.push_back(0);
        info.push_back(0);
    }
    return info;
}

RuntimeFunction& ExceptionDirectory::AddLeafFunction(Rva begin, Rva end) {
    RuntimeFunction function;
    function.BeginAddress = begin;
    function.EndAddress = end;
    function.UnwindInfoAddress = 0;
    m_Functions.push_back(function);
    m_Generated.push_back(GeneratedUnwind{function, LeafUnwindInfo()});
    MarkModified();
    return m_Functions.back();
}

RuntimeFunction& ExceptionDirectory::AddFunction(Rva begin, Rva end, Bytes unwindInfo) {
    RuntimeFunction function;
    function.BeginAddress = begin;
    function.EndAddress = end;
    function.UnwindInfoAddress = 0;
    m_Functions.push_back(function);
    m_Generated.push_back(GeneratedUnwind{function, std::move(unwindInfo)});
    MarkModified();
    return m_Functions.back();
}

bool ExceptionDirectory::RemoveFunction(Rva begin) {
    const auto iterator = std::find_if(m_Functions.begin(), m_Functions.end(),
                                       [begin](const RuntimeFunction& function) {
                                           return function.BeginAddress == begin;
                                       });
    if (iterator == m_Functions.end()) {
        return false;
    }
    m_Functions.erase(iterator);
    m_Generated.erase(std::remove_if(m_Generated.begin(), m_Generated.end(),
                                     [begin](const GeneratedUnwind& generated) {
                                         return generated.Function.BeginAddress == begin;
                                     }),
                      m_Generated.end());
    MarkModified();
    return true;
}

void ExceptionDirectory::MarkModified() {
    m_Status.Present = true;
    m_Status.Parsed = true;
    m_Status.MarkModified();
}

std::vector<std::string> ExceptionDirectory::ConsistencyIssues() const {
    std::vector<std::string> issues;
    Rva previous = 0;
    bool first = true;
    for (const RuntimeFunction& function : m_Functions) {
        if (function.BeginAddress >= function.EndAddress) {
            issues.push_back("runtime function at rva 0x" + Hex(function.BeginAddress) +
                             " has an empty or inverted range");
        }
        if (!first && function.BeginAddress < previous) {
            issues.push_back("runtime functions are not sorted by begin address");
        }
        previous = function.BeginAddress;
        first = false;
    }
    return issues;
}

DirectoryBlob ExceptionDirectory::Serialize() const {
    DirectoryBlob blob;

    std::vector<RuntimeFunction> functions = m_Functions;
    std::sort(functions.begin(), functions.end(), [](const RuntimeFunction& left, const RuntimeFunction& right) {
        return left.BeginAddress < right.BeginAddress;
    });

    std::map<Rva, const Bytes*> generated;
    for (const GeneratedUnwind& entry : m_Generated) {
        generated[entry.Function.BeginAddress] = &entry.Info;
    }

    blob.Data.resize(functions.size() * RuntimeFunctionSize, 0);
    std::vector<std::pair<std::size_t, const Bytes*>> pending;
    for (std::size_t index = 0; index < functions.size(); ++index) {
        const RuntimeFunction& function = functions[index];
        const std::size_t offset = index * RuntimeFunctionSize;
        blob.PutU32(offset + 0, function.BeginAddress);
        blob.PutU32(offset + 4, function.EndAddress);
        blob.PutU32(offset + 8, function.UnwindInfoAddress);
        const auto entry = generated.find(function.BeginAddress);
        if (entry != generated.end()) {
            pending.emplace_back(offset + 8, entry->second);
        }
    }

    for (const auto& [slot, info] : pending) {
        blob.AlignTo(4);
        const std::uint64_t infoOffset = blob.Data.size();
        blob.AppendBytes(AsBytes(*info));
        blob.PutU32(slot, static_cast<std::uint32_t>(infoOffset));
        blob.AddRvaPatch(slot);
    }

    return blob;
}

} // namespace wefe
