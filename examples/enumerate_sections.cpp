// Enumerates sections and decodes their memory characteristics.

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
        for (const wefe::Section& section : image.Sections()) {
            std::printf("%-10s rva=0x%s vsize=0x%s raw=0x%s size=0x%s %c%c%c\n",
                        section.Name().c_str(), wefe::Hex(section.VirtualAddress()).c_str(),
                        wefe::Hex(section.VirtualSize()).c_str(),
                        wefe::Hex(section.PointerToRawData()).c_str(),
                        wefe::Hex(section.SizeOfRawData()).c_str(),
                        section.IsReadable() ? 'r' : '-', section.IsWritable() ? 'w' : '-',
                        section.IsExecutable() ? 'x' : '-');
            if (!section.Data().empty()) {
                std::printf("           first bytes:");
                for (std::size_t index = 0; index < 8 && index < section.Data().size(); ++index) {
                    std::printf(" %02x", section.Data()[index]);
                }
                std::printf("\n");
            }
        }
        return 0;
    } catch (const wefe::Error& error) {
        std::fprintf(stderr, "error: %s\n", error.what());
        return 1;
    }
}
