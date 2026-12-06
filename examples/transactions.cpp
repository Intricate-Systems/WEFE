// Transactional edit: change security metadata, validate the reconstructed image, and only keep
// the change when the rebuild is sound. A failure rolls the image back to its original state.

#include <cstdio>
#include <string>

#include "wefe/wefe.hpp"

namespace {

void PrintReport(const wefe::ValidationReport& report) {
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
        std::printf("%s\n", image.Summary().c_str());
        std::printf("coff symbols: %zu, signature: %s\n", image.SymbolTable().Symbols().size(),
                    std::string(wefe::ToString(image.SignatureStateOf())).c_str());

        const wefe::Rva entry = image.EntryPoint();
        if (entry == 0) {
            std::fprintf(stderr, "image has no entry point to describe\n");
            return 1;
        }

        wefe::LoadConfigDirectory& config = image.LoadConfig();
        std::printf("guard flags 0x%s, safeseh %s, guard functions %zu\n",
                    wefe::Hex(config.GuardFlags()).c_str(),
                    config.SafeSehEnabled() ? "present" : "absent",
                    config.GuardCfFunctions().size());

        wefe::ImageTransaction transaction = image.Transaction();
        config.SetSecurityCookie(image.ImageBase() + entry);
        config.AddGuardCfFunction(entry);
        config.AddEhContinuation(entry);
        image.Exceptions().AddLeafFunction(entry, entry + 1);
        image.SetEntryPoint(entry);

        const wefe::ValidationReport report = image.ValidateRebuild();
        std::printf("rebuilt image: %zu error(s), %zu warning(s)\n", report.ErrorCount(),
                    report.WarningCount());
        PrintReport(report);
        if (!report.Ok()) {
            transaction.Rollback();
            std::printf("change rolled back\n");
            return 1;
        }
        transaction.Commit();

        const wefe::WriteResult result = image.Build();
        if (result.SignatureInvalidated) {
            std::printf("note: the change invalidated the embedded signature\n");
        }
        image.SaveToFile(argv[2]);
        std::printf("wrote %s\n", argv[2]);
        return 0;
    } catch (const wefe::Error& error) {
        std::fprintf(stderr, "error: %s\n", error.what());
        return 1;
    }
}
