// Inspects the TLS directory and lists every thread attach callback.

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
        const wefe::TlsDirectory& tls = image.Tls();
        if (!tls.Present()) {
            std::printf("image has no tls directory\n");
            return 0;
        }
        std::printf("tls index variable    va 0x%s\n", wefe::Hex(tls.AddressOfIndex()).c_str());
        std::printf("template             0x%s..0x%s (%zu bytes copied)\n",
                    wefe::Hex(tls.StartAddressOfRawData()).c_str(),
                    wefe::Hex(tls.EndAddressOfRawData()).c_str(), tls.TemplateData().size());
        std::printf("zero fill            %u bytes\n", tls.SizeOfZeroFill());
        std::printf("callbacks            %zu\n", tls.Callbacks().size());
        for (const wefe::Rva callback : tls.Callbacks()) {
            const wefe::Section* section = image.FindSectionByRva(callback);
            std::printf("  0x%s in %s\n", wefe::Hex(callback).c_str(),
                        section != nullptr ? section->Name().c_str() : "<unmapped>");
        }
        return 0;
    } catch (const wefe::Error& error) {
        std::fprintf(stderr, "error: %s\n", error.what());
        return 1;
    }
}
