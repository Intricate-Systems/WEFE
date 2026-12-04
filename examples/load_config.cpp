// Reads the load configuration: security cookie, CFG tables, EH continuations and XFG metadata.

#include <cstdio>
#include <string>

#include "wefe/wefe.hpp"

int main(int argc, char** argv) {
    if (argc < 2) {
        std::fprintf(stderr, "usage: %s <image>\n", argv[0]);
        return 2;
    }
    try {
        const wefe::PeImage image = wefe::PeImage::FromFile(argv[1]);
        const wefe::LoadConfigDirectory& config = image.LoadConfig();
        if (!config.Present()) {
            std::printf("no load configuration\n");
            return 0;
        }

        std::printf("structure size    0x%s\n", wefe::Hex(config.StructureSize()).c_str());
        std::printf("security cookie   va 0x%s\n", wefe::Hex(config.SecurityCookie()).c_str());
        if (const auto rva = config.SecurityCookieRva(image.ImageBase())) {
            std::printf("                  rva 0x%s\n", wefe::Hex(*rva).c_str());
        }
        std::printf("guard flags       0x%s (%s)\n", wefe::Hex(config.GuardFlags()).c_str(),
                    config.GuardCfEnabled() ? "cfg enabled" : "cfg disabled");
        std::printf("guard check       va 0x%s\n", wefe::Hex(config.GuardCfCheckFunctionPointer()).c_str());
        std::printf("guard dispatch    va 0x%s\n",
                    wefe::Hex(config.GuardCfDispatchFunctionPointer()).c_str());
        std::printf("guard table       va 0x%s, %llu entries, stride %u\n",
                    wefe::Hex(config.GuardCFFunctionTable()).c_str(),
                    static_cast<unsigned long long>(config.GuardCFFunctionCount()),
                    config.GuardFunctionTableStride());

        std::printf("\naddress-taken iat entries (%zu):\n", config.AddressTakenIatEntries().size());
        for (const wefe::Rva entry : config.AddressTakenIatEntries()) {
            std::printf("  0x%s\n", wefe::Hex(entry).c_str());
        }
        std::printf("long jump targets %zu, eh continuations %zu\n", config.LongJumpTargets().size(),
                    config.EhContinuations().size());
        std::printf("xfg check va 0x%s, dispatch va 0x%s\n",
                    wefe::Hex(config.GuardXfgCheckFunctionPointer()).c_str(),
                    wefe::Hex(config.GuardXfgDispatchFunctionPointer()).c_str());
        std::printf("memcpy pointer va 0x%s\n", wefe::Hex(config.GuardMemcpyFunctionPointer()).c_str());
        return 0;
    } catch (const wefe::Error& error) {
        std::fprintf(stderr, "error: %s\n", error.what());
        return 1;
    }
}
