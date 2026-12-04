// Enumerates base relocations and shows how an image can be rebased.

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <map>
#include <string>

#include "wefe/wefe.hpp"

int main(int argc, char** argv) {
    if (argc < 2) {
        std::fprintf(stderr, "usage: %s <image>\n", argv[0]);
        return 2;
    }
    try {
        const wefe::PeImage image = wefe::PeImage::FromFile(argv[1]);
        const wefe::Relocations& relocations = image.RelocationDirectory();
        std::printf("%zu relocations in %zu page block(s)\n", relocations.Count(),
                    relocations.BlockCount());

        std::map<std::string, std::size_t> byType;
        for (const wefe::RelocationEntry& entry : relocations.Entries()) {
            ++byType[std::string(wefe::ToString(entry.Type))];
        }
        for (const auto& [type, count] : byType) {
            std::printf("  %-12s %zu\n", type.c_str(), count);
        }

        std::printf("\nfirst entries:\n");
        for (std::size_t index = 0; index < 10 && index < relocations.Count(); ++index) {
            std::printf("  0x%s %s\n", wefe::Hex(relocations.Entries()[index].Address).c_str(),
                        std::string(wefe::ToString(relocations.Entries()[index].Type)).c_str());
        }

        // Applying relocations in memory: shift the image by one page.
        wefe::Bytes mapped(image.SizeOfImage(), 0);
        const std::size_t headerLength =
            std::min<std::size_t>(image.SizeOfHeaders(), image.RawFile().size());
        std::memcpy(mapped.data(), image.RawFile().data(), headerLength);
        for (const wefe::Section& section : image.Sections()) {
            if (section.VirtualAddress() + section.Data().size() <= mapped.size()) {
                std::memcpy(mapped.data() + section.VirtualAddress(), section.Data().data(),
                            section.Data().size());
            }
        }
        const std::vector<std::string> notes =
            relocations.Apply(mapped, image.ImageBase(), image.ImageBase() + 0x20000);
        std::printf("\nrebased in memory: %zu note(s)\n", notes.size());
        return 0;
    } catch (const wefe::Error& error) {
        std::fprintf(stderr, "error: %s\n", error.what());
        return 1;
    }
}
