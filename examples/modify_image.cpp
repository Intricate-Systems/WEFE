// Modifies an existing image: patches bytes, redirects the entry point through a trampoline and
// registers the new code with the unwinder, then writes a new file.

#include <array>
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
        wefe::Instrumenter instrumenter(image);

        // Payload: xor eax, eax ; ret  (returns zero before the original entry point runs)
        const wefe::Rva payload = instrumenter.EmitCode(wefe::Bytes{0x31, 0xC0, 0xC3});
        instrumenter.RegisterFunction(payload, payload + 3);
        instrumenter.ExportFunction("WefeInstrumentedEntry", payload);

        const wefe::Rva originalEntry = image.EntryPoint();
        instrumenter.RedirectEntryPoint(payload);

        // Also leave a marker string inside a normal data section.
        const wefe::Section* text = image.FindSection(".text");
        if (text != nullptr) {
            instrumenter.Patch(text->VirtualAddress(),
                               wefe::ByteView{std::array<std::uint8_t, 1>{0x90}.data(), 1});
        }

        wefe::WriteOptions options;
        options.RecomputeChecksum = true;
        options.AllowRelayout = true;
        const wefe::WriteResult result = image.Build(options);

        for (const std::string& note : result.Notes) {
            std::printf("note: %s\n", note.c_str());
        }

        const wefe::PeImage reparsed = wefe::PeImage::FromBytes(result.Data);
        const wefe::ValidationReport report = reparsed.Validate();
        std::printf("entry point moved from 0x%s to 0x%s\n", wefe::Hex(originalEntry).c_str(),
                    wefe::Hex(reparsed.EntryPoint()).c_str());
        std::printf("validation: %zu error(s), %zu warning(s)\n", report.ErrorCount(),
                    report.WarningCount());

        if (!report.Ok()) {
            std::fprintf(stderr, "refusing to write an image with validation errors:\n%s",
                         report.ToString().c_str());
            return 1;
        }

        reparsed.SaveToFile(argv[2], options);
        std::printf("wrote %s (%zu bytes)\n", argv[2], result.Data.size());
        return 0;
    } catch (const wefe::Error& error) {
        std::fprintf(stderr, "error: %s\n", error.what());
        return 1;
    }
}
