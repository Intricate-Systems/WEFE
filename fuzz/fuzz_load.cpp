// libFuzzer entry point: parses arbitrary buffers as PE32+ images and walks every directory.

#include <cstdint>
#include <cstddef>

#include "wefe/wefe.hpp"

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    wefe::ImageLoadOptions options;
    options.ZeroFillTruncatedSections = true;

    try {
        wefe::Bytes buffer(data, data + size);
        const wefe::PeImage image = wefe::PeImage::FromBytes(std::move(buffer), options);
        (void)image.Summary();
        (void)image.Validate();
        (void)image.ImportDirectory().SymbolCount();
        (void)image.ExportDirectory().Count();
        (void)image.RelocationDirectory().Count();
        (void)image.ResourceDirectory().Root();
        (void)image.Tls().Callbacks();
        (void)image.Exceptions().Count();
        (void)image.LoadConfig().GuardFlags();
        (void)image.Debug().Count();
        (void)image.Clr().Present();
        (void)image.CertificatesTable().Count();
    } catch (const wefe::Error&) {
    } catch (const std::exception&) {
    }
    return 0;
}
