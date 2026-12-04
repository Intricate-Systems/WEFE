// Adds a new data section with a payload and rebuilds the image.

#include <cstdio>
#include <string>

#include "wefe/wefe.hpp"

int main(int argc, char** argv) {
    if (argc < 3) {
        std::fprintf(stderr, "usage: %s <input-image> <output-image>\n", argv[0]);
        return 2;
    }
    try {
        wefe::PeImage image = wefe::PeImage::FromFile(argv[1]);

        const std::string payload = "WEFE instrumentation payload";
        wefe::Section section(".wefedata",
                              wefe::SectionCharacteristics::InitializedData |
                                  wefe::SectionCharacteristics::Read |
                                  wefe::SectionCharacteristics::Write);
        section.SetData(wefe::Bytes(payload.begin(), payload.end()));
        const wefe::Section& added = image.AddSection(std::move(section));

        std::printf("added %s at rva 0x%s, raw offset 0x%s, %zu bytes\n", added.Name().c_str(),
                    wefe::Hex(added.VirtualAddress()).c_str(),
                    wefe::Hex(added.PointerToRawData()).c_str(), added.Data().size());

        const wefe::WriteResult result = image.Build();
        const wefe::PeImage reparsed = wefe::PeImage::FromBytes(result.Data);
        const wefe::Section* copy = reparsed.FindSection(".wefedata");
        if (copy == nullptr) {
            std::fprintf(stderr, "section disappeared during reconstruction\n");
            return 1;
        }
        std::printf("reparsed section at rva 0x%s with %zu bytes\n",
                    wefe::Hex(copy->VirtualAddress()).c_str(), copy->Data().size());

        const wefe::ValidationReport report = reparsed.Validate();
        std::printf("validation: %zu error(s), %zu warning(s)\n", report.ErrorCount(),
                    report.WarningCount());
        reparsed.SaveToFile(argv[2]);
        return report.Ok() ? 0 : 1;
    } catch (const wefe::Error& error) {
        std::fprintf(stderr, "error: %s\n", error.what());
        return 1;
    }
}
