#include "wefe/exceptions.hpp"

#include <algorithm>
#include <map>

#include "wefe/error.hpp"
#include "wefe/image.hpp"
#include "wefe/limits.hpp"
#include "wefe/text.hpp"

namespace wefe {

namespace {

inline constexpr std::size_t RuntimeFunctionSize = 12;
inline constexpr std::uint8_t ScopeTableC = 3;
inline constexpr std::uint8_t ScopeTableCpp = 4;
inline constexpr std::uint32_t MsvcFuncInfoMagic = 0x19930520u;
inline constexpr std::uint32_t MsvcFuncInfoMagic21 = 0x19930521u;
inline constexpr std::uint32_t MsvcFuncInfoMagic22 = 0x19930522u;
inline constexpr std::uint32_t MaxScopeEntries = 4096;
inline constexpr std::uint32_t MaxFuncInfoStates = 65536;
inline constexpr std::uint32_t MaxFuncInfoTryBlocks = 4096;
inline constexpr std::uint32_t MaxFuncInfoHandlers = 4096;
inline constexpr std::uint32_t MaxFuncInfoIpEntries = 65536;

std::size_t SlotCount(UnwindOpcode opcode, std::uint8_t opInfo) {
    switch (opcode) {
    case UnwindOpcode::AllocateLarge:
        return opInfo == 0 ? 2 : 3;
    case UnwindOpcode::SaveNonVolatile:
    case UnwindOpcode::SaveXmm128:
    case UnwindOpcode::Epilog:
        return 2;
    case UnwindOpcode::SaveNonVolatileFar:
    case UnwindOpcode::SaveXmm128Far:
    case UnwindOpcode::SpareCode:
        return 3;
    default:
        return 1;
    }
}

Bytes ReadBounded(const PeImage& image, Rva rva, std::uint64_t length) {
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

std::string_view ToString(HandlerDataKind kind) noexcept {
    switch (kind) {
    case HandlerDataKind::None: return "none";
    case HandlerDataKind::CScopeTable: return "c-scope-table";
    case HandlerDataKind::MsvcFuncInfo: return "msvc-funcinfo";
    case HandlerDataKind::Opaque: return "opaque";
    }
    return "unknown";
}

std::optional<MsvcFuncInfo> ExceptionDirectory::ParseFuncInfo(const PeImage& image,
                                                               Rva rva) const {
    const std::optional<ByteView> prefixBytes = image.TryReadRva(rva, 16);
    if (!prefixBytes.has_value()) {
        return std::nullopt;
    }
    MsvcFuncInfo info;
    info.FunctionRva = rva;
    info.Magic = Reader(*prefixBytes, "funcinfo").U32(0);
    if (info.Magic != MsvcFuncInfoMagic && info.Magic != MsvcFuncInfoMagic21 &&
        info.Magic != MsvcFuncInfoMagic22) {
        return std::nullopt;
    }
    const bool hasTypeList = info.Magic == MsvcFuncInfoMagic21 || info.Magic == MsvcFuncInfoMagic22;
    const bool hasEhFlags = info.Magic == MsvcFuncInfoMagic22;
    const std::size_t headerSize = hasEhFlags ? 36 : (hasTypeList ? 32 : 28);
    const std::optional<ByteView> headerBytes = image.TryReadRva(rva, headerSize);
    if (!headerBytes.has_value()) {
        info.Issues.push_back("funcinfo header is truncated");
        return info;
    }
    const Reader reader(*headerBytes, "funcinfo");
    info.MaxState = reader.I32(4);
    const Rva unwindMapRva = reader.U32(8);
    const std::uint32_t tryCount = reader.U32(12);
    const Rva tryMapRva = reader.U32(16);
    const std::uint32_t ipCount = reader.U32(20);
    const Rva ipMapRva = reader.U32(24);
    if (hasTypeList) {
        info.ESTypeList = reader.U32(28);
    }
    if (hasEhFlags) {
        info.EHFlags = reader.U32(32);
    }

    if (info.MaxState < -1 || static_cast<std::uint32_t>(info.MaxState) >= MaxFuncInfoStates) {
        info.Issues.push_back("funcinfo state count is out of range");
        return info;
    }
    const std::uint32_t stateCount = static_cast<std::uint32_t>(info.MaxState + 1);
    if (stateCount != 0) {
        if (unwindMapRva == 0) {
            // A function whose only state is the initial state carries no unwind actions and the
            // compiler leaves the map pointer zero. That is valid, not a truncated table.
            if (stateCount > 1) {
                info.Issues.push_back("funcinfo unwind map pointer is zero");
            }
        } else {
            const std::optional<ByteView> map =
                image.TryReadRva(unwindMapRva, static_cast<std::uint64_t>(stateCount) * 8);
            if (!map.has_value()) {
                info.Issues.push_back("funcinfo unwind map lies outside the image");
            } else {
                const Reader entries(*map, "funcinfo unwind map");
                info.UnwindMap.reserve(stateCount);
                for (std::uint32_t index = 0; index < stateCount; ++index) {
                    MsvcUnwindMapEntry entry;
                    entry.ToState = entries.I32(index * 8);
                    entry.Action = entries.U32(index * 8 + 4);
                    info.UnwindMap.push_back(entry);
                }
            }
        }
    }

    if (tryCount > MaxFuncInfoTryBlocks) {
        info.Issues.push_back("funcinfo try block count exceeds the supported limit");
    } else if (tryCount != 0) {
        const std::optional<ByteView> map =
            image.TryReadRva(tryMapRva, static_cast<std::uint64_t>(tryCount) * 20);
        if (!map.has_value()) {
            info.Issues.push_back("funcinfo try block map lies outside the image");
        } else {
            const Reader entries(*map, "funcinfo try block map");
            info.TryBlocks.reserve(tryCount);
            for (std::uint32_t index = 0; index < tryCount; ++index) {
                MsvcTryBlock block;
                block.TryLow = entries.I32(index * 20);
                block.TryHigh = entries.I32(index * 20 + 4);
                block.CatchHigh = entries.I32(index * 20 + 8);
                const std::uint32_t handlers = entries.U32(index * 20 + 12);
                const Rva handlerArrayRva = entries.U32(index * 20 + 16);
                if (handlers > MaxFuncInfoHandlers) {
                    info.Issues.push_back("funcinfo catch handler count exceeds the supported limit");
                    info.TryBlocks.push_back(std::move(block));
                    continue;
                }
                if (handlers != 0) {
                    const std::optional<ByteView> array = image.TryReadRva(
                        handlerArrayRva, static_cast<std::uint64_t>(handlers) * 16);
                    if (!array.has_value()) {
                        info.Issues.push_back("funcinfo catch handler array lies outside the image");
                    } else {
                        const Reader handlerReader(*array, "funcinfo catch handlers");
                        block.Handlers.reserve(handlers);
                        for (std::uint32_t handlerIndex = 0; handlerIndex < handlers;
                             ++handlerIndex) {
                            MsvcHandler handler;
                            handler.Adjectives = handlerReader.U32(handlerIndex * 16);
                            handler.TypeRva = handlerReader.U32(handlerIndex * 16 + 4);
                            handler.CatchObjectOffset = handlerReader.I32(handlerIndex * 16 + 8);
                            handler.HandlerRva = handlerReader.U32(handlerIndex * 16 + 12);
                            block.Handlers.push_back(handler);
                        }
                    }
                }
                info.TryBlocks.push_back(std::move(block));
            }
        }
    }

    if (ipCount > MaxFuncInfoIpEntries) {
        info.Issues.push_back("funcinfo ip to state count exceeds the supported limit");
    } else if (ipCount != 0) {
        const std::optional<ByteView> map =
            image.TryReadRva(ipMapRva, static_cast<std::uint64_t>(ipCount) * 8);
        if (!map.has_value()) {
            info.Issues.push_back("funcinfo ip to state map lies outside the image");
        } else {
            const Reader entries(*map, "funcinfo ip to state map");
            info.IpToStateMap.reserve(ipCount);
            for (std::uint32_t index = 0; index < ipCount; ++index) {
                MsvcIpToState entry;
                entry.Ip = entries.U32(index * 8);
                entry.State = entries.I32(index * 8 + 4);
                info.IpToStateMap.push_back(entry);
            }
        }
    }
    return info;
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
        info.HandlerDataRva = handlerDataRva;
        const std::optional<ByteView> headerBytes = image.TryReadRva(handlerDataRva, 8);
        if (!headerBytes.has_value()) {
            return info;
        }
        const Reader headerReader(*headerBytes, "handler data");
        const std::uint32_t first = headerReader.U32(0);
        const std::uint32_t second = headerReader.U32(4);
        info.ScopeTableMagic = first;

        const auto isFuncInfoMagic = [](std::uint32_t magic) {
            return magic == MsvcFuncInfoMagic || magic == MsvcFuncInfoMagic21 ||
                   magic == MsvcFuncInfoMagic22;
        };
        const auto readFuncInfo = [this, &image, &info](Rva rva) {
            const Bytes prefix = ReadBounded(image, rva, 16);
            const Reader prefixReader(AsBytes(prefix), "funcinfo header");
            for (std::size_t field = 0; field < info.FuncInfoHeader.size(); ++field) {
                if ((field + 1) * 4 <= prefix.size()) {
                    info.FuncInfoHeader[field] = prefixReader.U32(field * 4);
                }
            }
            info.FuncInfoRecord = ParseFuncInfo(image, rva);
            info.HandlerData = ReadBounded(image, rva, 256);
        };

        // Handler data often sits at the end of .xdata. The next runtime function's unwind record
        // bounds it, which is what stops a mistaken count from swallowing adjacent records.
        std::uint64_t available = image.Optional().SizeOfImage != 0
                                      ? image.Optional().SizeOfImage
                                      : 0xFFFFFFFFull;
        for (const RuntimeFunction& function : m_Functions) {
            if (function.UnwindInfoAddress > handlerDataRva &&
                function.UnwindInfoAddress < available) {
                available = function.UnwindInfoAddress;
            }
        }
        available = available > handlerDataRva ? available - handlerDataRva : 0;

        const auto scopeTableIsValid = [&image](const std::vector<ScopeTableEntry>& scopes) {
            if (scopes.empty()) {
                return false;
            }
            for (const ScopeTableEntry& scope : scopes) {
                if (scope.BeginAddress >= scope.EndAddress ||
                    !image.RvaMapped(scope.BeginAddress)) {
                    return false;
                }
                if (scope.HandlerAddress != 0 && !image.RvaMapped(scope.HandlerAddress)) {
                    return false;
                }
                if (scope.JumpTarget != 0 && !image.RvaMapped(scope.JumpTarget)) {
                    return false;
                }
            }
            return true;
        };

        if (isFuncInfoMagic(first)) {
            info.HandlerKind = HandlerDataKind::MsvcFuncInfo;
            info.FuncInfoRva = handlerDataRva;
            readFuncInfo(handlerDataRva);
        } else if (first == ScopeTableC || first == ScopeTableCpp) {
            // Older producers placed a scope table magic followed by a count; keep decoding it.
            info.HandlerKind = HandlerDataKind::CScopeTable;
            const std::size_t entrySize = first == ScopeTableC ? 16 : 20;
            if (second <= MaxScopeEntries &&
                8 + static_cast<std::uint64_t>(second) * entrySize <= available) {
                const std::optional<ByteView> scopes = image.TryReadRva(
                    handlerDataRva + 8, static_cast<std::uint64_t>(second) * entrySize);
                if (scopes.has_value()) {
                    const Reader scopeReader(*scopes, "scope table");
                    for (std::uint32_t index = 0; index < second; ++index) {
                        ScopeTableEntry scope;
                        scope.BeginAddress = scopeReader.U32(index * entrySize);
                        scope.EndAddress = scopeReader.U32(index * entrySize + 4);
                        scope.HandlerAddress = scopeReader.U32(index * entrySize + 8);
                        scope.JumpTarget = scopeReader.U32(index * entrySize + 12);
                        info.Scopes.push_back(scope);
                    }
                }
            }
            info.HandlerData = ReadBounded(image, handlerDataRva,
                                           8 + static_cast<std::uint64_t>(second) * entrySize);
            if (!scopeTableIsValid(info.Scopes)) {
                info.Scopes.clear();
                info.HandlerKind = HandlerDataKind::Opaque;
            }
        } else if (first != 0 && image.FindSectionByRva(first) != nullptr) {
            // __CxxFrameHandler3 stores a language-data RVA that points at the FuncInfo.
            const std::optional<ByteView> target = image.TryReadRva(first, 4);
            if (target.has_value() && isFuncInfoMagic(Reader(*target, "funcinfo").U32(0))) {
                info.HandlerKind = HandlerDataKind::MsvcFuncInfo;
                info.FuncInfoRva = first;
                readFuncInfo(first);
            } else {
                info.HandlerKind = HandlerDataKind::Opaque;
                info.HandlerData = ReadBounded(image, handlerDataRva, 256);
            }
        } else if (first <= MaxScopeEntries && 4 + static_cast<std::uint64_t>(first) * 16 <= available) {
            // __C_specific_handler data is a count followed by 16-byte scope records.
            info.HandlerKind = HandlerDataKind::CScopeTable;
            const std::uint64_t length = 4 + static_cast<std::uint64_t>(first) * 16;
            const Bytes data = ReadBounded(image, handlerDataRva, length);
            if (data.size() == length) {
                const Reader scopeReader(AsBytes(data), "scope table");
                for (std::uint32_t index = 0; index < first; ++index) {
                    ScopeTableEntry scope;
                    scope.BeginAddress = scopeReader.U32(4 + index * 16);
                    scope.EndAddress = scopeReader.U32(8 + index * 16);
                    scope.HandlerAddress = scopeReader.U32(12 + index * 16);
                    scope.JumpTarget = scopeReader.U32(16 + index * 16);
                    info.Scopes.push_back(scope);
                }
            }
            info.HandlerData = data;
            if (!scopeTableIsValid(info.Scopes)) {
                info.Scopes.clear();
                info.HandlerKind = HandlerDataKind::Opaque;
            }
        } else {
            info.HandlerKind = HandlerDataKind::Opaque;
            info.HandlerData = ReadBounded(image, handlerDataRva, 256);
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

std::vector<UnwindInfo> ExceptionDirectory::UnwindChain(const PeImage& image, Rva address) const {
    std::vector<UnwindInfo> chain;
    const RuntimeFunction* function = FindFunction(address);
    if (function == nullptr) {
        return chain;
    }
    std::vector<Rva> visited{function->UnwindInfoAddress};
    std::optional<UnwindInfo> current = ParseUnwindInfo(image, function->UnwindInfoAddress);
    for (std::size_t depth = 0; current.has_value() && depth < 32; ++depth) {
        const bool chained = current->Chained();
        const Rva nextUnwind = current->ChainedFunction.has_value()
                                   ? current->ChainedFunction->UnwindInfoAddress
                                   : 0;
        chain.push_back(std::move(*current));
        current.reset();
        if (!chained || nextUnwind == 0) {
            break;
        }
        if (std::find(visited.begin(), visited.end(), nextUnwind) != visited.end()) {
            break;
        }
        visited.push_back(nextUnwind);
        current = ParseUnwindInfo(image, nextUnwind);
    }
    return chain;
}

std::vector<std::string> ExceptionDirectory::ValidateUnwindCodes(const UnwindInfo& info) {
    std::vector<std::string> issues;
    if (info.Version != 1 && info.Version != 2) {
        issues.push_back("unwind info version " + std::to_string(info.Version) +
                         " is not a documented version");
    }
    if (info.FrameRegister > 15) {
        issues.push_back("unwind frame register index is out of range");
    }
    std::uint32_t previousOffset = 0xFF;
    for (const UnwindCode& code : info.Codes) {
        // The code array is padded to an even number of slots with a zero slot. Padding is not an
        // instruction and may repeat after the last real code, so it does not take part in the
        // ordering check.
        const bool padding = code.CodeOffset == 0 && code.Opcode == UnwindOpcode::PushNonVolatile &&
                             code.OpInfo == 0 && code.Extra == 0;
        if (padding) {
            continue;
        }
        // Version 2 epilog records are stored before the prolog codes and carry an epilog offset,
        // so they do not participate in the descending prolog-code ordering rule.
        if (code.Opcode == UnwindOpcode::Epilog || code.Opcode == UnwindOpcode::SpareCode) {
            continue;
        }
        if (static_cast<std::uint8_t>(code.Opcode) >
            static_cast<std::uint8_t>(UnwindOpcode::PushMachineFrame)) {
            issues.push_back("unwind record uses an unknown operation code");
        }
        if (code.CodeOffset > info.SizeOfProlog) {
            issues.push_back("unwind code offset lies past the declared prolog size");
        }
        if (code.CodeOffset > previousOffset) {
            issues.push_back("unwind codes are not ordered by descending code offset");
        }
        previousOffset = code.CodeOffset;
    }
    return issues;
}

std::vector<std::string> ExceptionDirectory::ValidateUnwindInfo(const PeImage& image,
                                                                Rva unwindRva) const {
    std::vector<std::string> issues;
    const std::optional<UnwindInfo> parsed = ParseUnwindInfo(image, unwindRva);
    if (!parsed.has_value()) {
        issues.push_back("unwind info at rva 0x" + Hex(unwindRva) + " could not be decoded");
        return issues;
    }
    for (const std::string& issue : ValidateUnwindCodes(*parsed)) {
        issues.push_back(issue);
    }
    if (parsed->Chained()) {
        if (!parsed->ChainedFunction.has_value()) {
            issues.push_back("chained unwind info has no parent runtime function");
        } else {
            if (parsed->ChainedFunction->BeginAddress >= parsed->ChainedFunction->EndAddress) {
                issues.push_back("chained runtime function has an empty range");
            }
            if (parsed->ChainedFunction->UnwindInfoAddress == unwindRva) {
                issues.push_back("chained unwind info references itself");
            }
            if (!image.RvaMapped(parsed->ChainedFunction->UnwindInfoAddress)) {
                issues.push_back("chained unwind info is not mapped");
            }
        }
    }
    if (parsed->HasExceptionHandler() || parsed->HasTerminationHandler()) {
        if (parsed->HandlerRva == 0) {
            issues.push_back("unwind record declares a handler but the handler rva is zero");
        } else if (!image.RvaMapped(parsed->HandlerRva)) {
            issues.push_back("language exception handler is not mapped");
        }
        if (parsed->HandlerKind == HandlerDataKind::MsvcFuncInfo &&
            parsed->HandlerData.empty()) {
            issues.push_back("language handler data could not be read");
        }
        for (const ScopeTableEntry& scope : parsed->Scopes) {
            if (scope.BeginAddress >= scope.EndAddress) {
                issues.push_back("scope table entry has an empty or inverted range");
            }
            if (scope.HandlerAddress != 0 && !image.RvaMapped(scope.HandlerAddress)) {
                issues.push_back("scope handler is not mapped");
            }
            if (scope.JumpTarget != 0 && !image.RvaMapped(scope.JumpTarget)) {
                issues.push_back("scope jump target is not mapped");
            }
        }
        if (parsed->FuncInfoRecord.has_value()) {
            for (const std::string& issue : parsed->FuncInfoRecord->Issues) {
                issues.push_back(issue);
            }
            for (const MsvcTryBlock& block : parsed->FuncInfoRecord->TryBlocks) {
                if (block.TryLow > block.TryHigh) {
                    issues.push_back("funcinfo try block has an inverted state range");
                }
                if (block.CatchHigh < block.TryHigh) {
                    issues.push_back("funcinfo try block catch states overlap the try range");
                }
                for (const MsvcHandler& handler : block.Handlers) {
                    if (handler.HandlerRva == 0 || !image.RvaMapped(handler.HandlerRva)) {
                        issues.push_back("funcinfo catch handler is not mapped");
                    }
                    if (handler.TypeRva != 0 && !image.RvaMapped(handler.TypeRva)) {
                        issues.push_back("funcinfo catch type descriptor is not mapped");
                    }
                }
            }
            for (const MsvcIpToState& entry : parsed->FuncInfoRecord->IpToStateMap) {
                if (!image.RvaMapped(entry.Ip)) {
                    issues.push_back("funcinfo ip to state entry points outside the image");
                }
            }
        }
    }
    return issues;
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
    if (end <= begin) {
        throw Error(ErrorCode::InvalidArgument, "runtime function end must be after begin");
    }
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
    if (end <= begin) {
        throw Error(ErrorCode::InvalidArgument, "runtime function end must be after begin");
    }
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

bool ExceptionDirectory::SetFunctionRange(Rva begin, Rva end) {
    if (end <= begin) {
        return false;
    }
    for (RuntimeFunction& function : m_Functions) {
        if (function.BeginAddress == begin) {
            function.EndAddress = end;
            for (GeneratedUnwind& generated : m_Generated) {
                if (generated.Function.BeginAddress == begin) {
                    generated.Function.EndAddress = end;
                }
            }
            MarkModified();
            return true;
        }
    }
    return false;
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
    blob.DirectorySize = blob.Data.size();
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
