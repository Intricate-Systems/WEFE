// Enumerates imported libraries/symbols and the export table.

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

        const wefe::Imports& imports = image.ImportDirectory();
        std::printf("imports: %zu libraries, %zu symbols\n", imports.LibraryCount(),
                    imports.SymbolCount());
        for (const wefe::ImportLibrary& library : imports.Libraries()) {
            std::printf("  %s\n", library.Name.c_str());
            for (const wefe::ImportSymbol& symbol : library.Symbols) {
                if (symbol.ByOrdinal) {
                    std::printf("    ordinal #%u at iat 0x%s\n", symbol.Ordinal,
                                wefe::Hex(symbol.IatRva).c_str());
                } else {
                    std::printf("    %s (hint %u) at iat 0x%s\n", symbol.Name.c_str(), symbol.Hint,
                                wefe::Hex(symbol.IatRva).c_str());
                }
            }
        }

        const wefe::Exports& exports = image.ExportDirectory();
        std::printf("\nexports: %zu symbols from %s\n", exports.Count(),
                    exports.ModuleName().c_str());
        for (const wefe::ExportSymbol& symbol : exports.Symbols()) {
            if (symbol.Forwarder) {
                std::printf("  %s -> %s\n", symbol.Name.c_str(), symbol.ForwarderName.c_str());
            } else {
                std::printf("  %s at rva 0x%s\n", symbol.Name.c_str(), wefe::Hex(symbol.Address).c_str());
            }
        }
        return 0;
    } catch (const wefe::Error& error) {
        std::fprintf(stderr, "error: %s\n", error.what());
        return 1;
    }
}
