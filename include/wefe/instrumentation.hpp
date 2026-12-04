#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "wefe/byteio.hpp"
#include "wefe/image.hpp"
#include "wefe/types.hpp"
#include "wefe/x64.hpp"

namespace wefe {

struct CodeCave {
    Rva Address = 0;
    std::uint32_t Size = 0;
    std::string SectionName;
};

struct InstrumentationNotes {
    std::vector<std::string> Notes;
    std::vector<std::string> Warnings;
};

// High-level binary instrumentation front end. Structural work (sections, imports, relocations,
// unwind records, guard tables) goes through PeImage; code emission uses CodeWriter.
class Instrumenter {
public:
    explicit Instrumenter(PeImage& image);

    [[nodiscard]] PeImage& Image() noexcept { return m_Image; }

    [[nodiscard]] const PeImage& Image() const noexcept { return m_Image; }

    // Appends a section and returns it. The section is placed after the last existing section.
    Section& AddSection(std::string name, Bytes data, SectionCharacteristics characteristics);

    Section& AddCodeSection(std::string name, Bytes code);

    Section& AddDataSection(std::string name, Bytes data);

    // Appends code to the injection section (created on demand) and returns its RVA.
    Rva EmitCode(ByteView code, std::uint32_t alignment = 16);

    Rva EmitCode(const CodeWriter& writer, std::uint32_t alignment = 16);

    // Searches executable sections for an aligned run of padding bytes.
    [[nodiscard]] std::optional<CodeCave> FindCodeCave(std::size_t size, std::uint32_t alignment = 16) const;

    // Writes bytes into an existing section.
    void Patch(Rva rva, ByteView bytes);

    // Installs a trampoline that jumps to `target` and points the entry point at it.
    Rva RedirectEntryPoint(Rva target);

    // Installs a trampoline at `rva` (which must hold at least five bytes of padding or be the end
    // of a code section) redirecting execution to `target`.
    Rva HookFunction(Rva rva, Rva target);

    // Reserves an IAT slot for an import and returns its RVA.
    Rva ImportSlot(std::string library, std::string symbol, std::uint16_t hint = 0);

    // Registers a DIR64 relocation for an absolute pointer inside injected code.
    void AddRelocation(Rva address);

    void AddTlsCallback(Rva callback);

    // Registers exception unwind data for injected code (leaf function by default).
    void RegisterFunction(Rva begin, Rva end, Bytes unwindInfo = {});

    void RegisterGuardCfFunction(Rva rva);

    // Adds a new export for injected code.
    void ExportFunction(std::string name, Rva rva);

    [[nodiscard]] const InstrumentationNotes& Notes() const noexcept { return m_Notes; }

    // Checks that the current modifications can be written without a full relayout.
    [[nodiscard]] std::vector<std::string> CheckConsistency() const;

    [[nodiscard]] Section& InjectionSection();

private:
    PeImage& m_Image;
    Section* m_InjectionSection = nullptr;
    InstrumentationNotes m_Notes;
};

} // namespace wefe
