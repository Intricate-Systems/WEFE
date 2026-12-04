// Loads a PE32+ image and prints its headers, layout and directory status.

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
        std::printf("%s\n\n", image.Summary().c_str());
        std::printf("image base       0x%s\n", wefe::Hex(image.ImageBase()).c_str());
        std::printf("entry point      rva 0x%s\n", wefe::Hex(image.EntryPoint()).c_str());
        std::printf("sections         %zu\n", image.SectionCount());
        std::printf("size of image    0x%s\n", wefe::Hex(image.SizeOfImage()).c_str());
        std::printf("checksum         stored 0x%s computed 0x%s\n",
                    wefe::Hex(image.Optional().CheckSum).c_str(),
                    wefe::Hex(image.ComputeChecksum()).c_str());
        std::printf("rich header      %s\n", image.Rich().Describe().c_str());

        std::printf("\ndirectories:\n");
        for (std::uint32_t index = 0; index < wefe::DirectoryCount; ++index) {
            const auto directoryIndex = static_cast<wefe::DirectoryIndex>(index);
            const wefe::DataDirectory& directory = image.Directory(directoryIndex);
            if (directory.Empty()) {
                continue;
            }
            std::printf("  %-20s rva 0x%-8s size 0x%-8s %s\n",
                        std::string(wefe::ToString(directoryIndex)).c_str(),
                        wefe::Hex(directory.Address).c_str(), wefe::Hex(directory.Size).c_str(),
                        std::string(wefe::ToString(image.DirectoryStateOf(directoryIndex))).c_str());
        }

        const wefe::ValidationReport report = image.Validate();
        std::printf("\nvalidation: %zu error(s), %zu warning(s)\n", report.ErrorCount(),
                    report.WarningCount());
        return report.Ok() ? 0 : 1;
    } catch (const wefe::Error& error) {
        std::fprintf(stderr, "error: %s\n", error.what());
        return 1;
    }
}
