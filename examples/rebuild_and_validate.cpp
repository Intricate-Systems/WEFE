// Full round trip: load, modify, reconstruct, reparse and compare against the original.

#include <cstdio>
#include <string>

#include "wefe/wefe.hpp"

namespace {

void PrintReport(const char* label, const wefe::ValidationReport& report) {
    std::printf("%s: %zu error(s), %zu warning(s)\n", label, report.ErrorCount(),
                report.WarningCount());
    for (const wefe::Diagnostic& diagnostic : report.Diagnostics) {
        std::printf("  %s\n", diagnostic.ToString().c_str());
    }
}

} // namespace

int main(int argc, char** argv) {
    if (argc < 3) {
        std::fprintf(stderr, "usage: %s <input-image> <output-image>\n", argv[0]);
        return 2;
    }
    try {
        wefe::PeImage image = wefe::PeImage::FromFile(argv[1]);
        std::printf("loaded: %s\n", image.Summary().c_str());

        image.AddExport("WefeRebuildProbe", image.EntryPoint());
        image.AddRelocation(image.EntryPoint());

        wefe::WriteOptions options;
        options.RecomputeChecksum = true;
        const wefe::WriteResult result = image.Build(options);
        for (const std::string& note : result.Notes) {
            std::printf("note: %s\n", note.c_str());
        }
        for (const std::string& discarded : result.Discarded) {
            std::printf("discarded: %s\n", discarded.c_str());
        }

        const wefe::PeImage reparsed = wefe::PeImage::FromBytes(result.Data);
        PrintReport("rebuilt image", reparsed.Validate());

        bool sectionsIntact = true;
        for (const wefe::Section& section : image.Sections()) {
            const wefe::Section* copy = reparsed.FindSection(section.Name());
            if (copy == nullptr || copy->VirtualAddress() != section.VirtualAddress()) {
                sectionsIntact = false;
            }
        }
        std::printf("section layout preserved: %s\n", sectionsIntact ? "yes" : "no");
        std::printf("exports: %zu, imports: %zu symbols, relocations: %zu\n",
                    reparsed.ExportDirectory().Count(),
                    reparsed.ImportDirectory().SymbolCount(),
                    reparsed.RelocationDirectory().Count());

        reparsed.SaveToFile(argv[2]);
        std::printf("wrote %s\n", argv[2]);
        return reparsed.Validate().Ok() ? 0 : 1;
    } catch (const wefe::Error& error) {
        std::fprintf(stderr, "error: %s\n", error.what());
        return 1;
    }
}
