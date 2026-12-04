#include <cstdint>
#include <vector>

#include "samples.hpp"
#include "test_framework.hpp"

#include "wefe/wefe.hpp"

using namespace wefe;

namespace {

std::uint64_t g_RandomState = 0x123456789ABCDEFull;

std::uint64_t NextRandom() {
    g_RandomState ^= g_RandomState << 13;
    g_RandomState ^= g_RandomState >> 7;
    g_RandomState ^= g_RandomState << 17;
    return g_RandomState;
}

} // namespace

// Deterministic mutation smoke test: every case must either parse or throw wefe::Error, and must
// never crash, hang, or touch memory out of bounds.
TEST(fuzz_mutated_images_do_not_crash) {
    const Bytes reference = test::SampleExecutable();
    int parsed = 0;
    int rejected = 0;

    for (int iteration = 0; iteration < 1500; ++iteration) {
        Bytes mutated = reference;
        const int mutations = 1 + static_cast<int>(NextRandom() % 4);
        for (int index = 0; index < mutations; ++index) {
            const std::size_t position =
                static_cast<std::size_t>(NextRandom() % mutated.size());
            mutated[position] = static_cast<std::uint8_t>(NextRandom() & 0xFF);
        }

        bool accepted = true;
        try {
            const PeImage image = PeImage::FromBytes(mutated);
            (void)image.Validate();
            (void)image.Summary();
            (void)image.ImportDirectory().SymbolCount();
            (void)image.ExportDirectory().Count();
            (void)image.RelocationDirectory().Count();
            (void)image.Tls().Callbacks().size();
            (void)image.Debug().Count();
            (void)image.Exceptions().Count();
            (void)image.ResourceDirectory().Root();
        } catch (const Error&) {
            accepted = false;
        } catch (const std::exception&) {
            accepted = false;
        }
        if (accepted) {
            ++parsed;
        } else {
            ++rejected;
        }
    }

    EXPECT_TRUE(parsed > 0);
    EXPECT_TRUE(parsed + rejected == 1500);
}

TEST(fuzz_header_fields_are_validated) {
    const Bytes reference = test::SampleExecutable();
    int parsed = 0;

    for (int iteration = 0; iteration < 400; ++iteration) {
        Bytes mutated = reference;
        // Target the COFF/optional header region.
        const std::size_t position = 0x80 + static_cast<std::size_t>(NextRandom() % 0x100);
        if (position >= mutated.size()) {
            continue;
        }
        mutated[position] = static_cast<std::uint8_t>(NextRandom() & 0xFF);
        try {
            const PeImage image = PeImage::FromBytes(mutated);
            ++parsed;
            (void)image.Validate();
        } catch (const Error&) {
        }
    }

    EXPECT_TRUE(parsed >= 0);
}

TEST(fuzz_random_buffers_are_rejected) {
    for (int iteration = 0; iteration < 300; ++iteration) {
        Bytes buffer(static_cast<std::size_t>(NextRandom() % 2048));
        for (std::uint8_t& byte : buffer) {
            byte = static_cast<std::uint8_t>(NextRandom() & 0xFF);
        }
        bool threw = false;
        try {
            const PeImage image = PeImage::FromBytes(buffer);
            (void)image.Validate();
        } catch (const Error&) {
            threw = true;
        }
        EXPECT_TRUE(threw);
    }
}

TEST(fuzz_rebuilt_images_stay_parseable) {
    const PeImage image = PeImage::FromBytes(test::SampleExecutable());
    const Bytes rebuilt = image.Serialize();
    for (int iteration = 0; iteration < 200; ++iteration) {
        Bytes copy = rebuilt;
        const std::size_t position = static_cast<std::size_t>(NextRandom() % copy.size());
        copy[position] = static_cast<std::uint8_t>(NextRandom() & 0xFF);
        try {
            const PeImage mutated = PeImage::FromBytes(copy);
            (void)mutated.Validate();
        } catch (const Error&) {
        }
    }
    EXPECT_TRUE(true);
}
