// Inspects AMD64 exception metadata: runtime functions, unwind codes, handlers and scope tables.

#include <cstdio>
#include <string>

#include "wefe/wefe.hpp"

int main(int argc, char** argv) {
    if (argc < 3) {
        std::fprintf(stderr, "usage: %s <image> <function-rva>\n", argv[0]);
        return 2;
    }
    try {
        const wefe::PeImage image = wefe::PeImage::FromFile(argv[1]);
        const wefe::ExceptionDirectory& exceptions = image.Exceptions();
        std::printf("%zu runtime functions\n", exceptions.Count());

        const auto rva = static_cast<wefe::Rva>(std::stoul(argv[2], nullptr, 0));
        const std::optional<wefe::UnwindInfo> info = exceptions.UnwindFor(image, rva);
        if (!info.has_value()) {
            std::printf("no unwind information covers rva 0x%s\n", wefe::Hex(rva).c_str());
            return 1;
        }

        std::printf("version %u, flags 0x%02x, prolog %u bytes, %zu codes\n", info->Version,
                    static_cast<unsigned>(info->Flags), info->SizeOfProlog, info->Codes.size());
        for (const wefe::UnwindCode& code : info->Codes) {
            std::printf("  offset %-3u %-20s info %u\n", code.CodeOffset,
                        std::string(wefe::ToString(code.Opcode)).c_str(), code.OpInfo);
        }
        if (info->Chained()) {
            std::printf("chained handler at 0x%s\n", wefe::Hex(info->ChainedFunction->BeginAddress).c_str());
        }
        if (info->HasExceptionHandler() || info->HasTerminationHandler()) {
            std::printf("handler rva 0x%s, scope magic 0x%s, %zu scope records\n",
                        wefe::Hex(info->HandlerRva).c_str(), wefe::Hex(info->ScopeTableMagic).c_str(),
                        info->Scopes.size());
            for (const wefe::ScopeTableEntry& scope : info->Scopes) {
                std::printf("  0x%s - 0x%s handler 0x%s jump 0x%s\n",
                            wefe::Hex(scope.BeginAddress).c_str(),
                            wefe::Hex(scope.EndAddress).c_str(),
                            wefe::Hex(scope.HandlerAddress).c_str(),
                            wefe::Hex(scope.JumpTarget).c_str());
            }
        }
        return 0;
    } catch (const wefe::Error& error) {
        std::fprintf(stderr, "error: %s\n", error.what());
        return 1;
    }
}
