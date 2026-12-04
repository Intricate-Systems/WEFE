#include "wefe/instrumentation.hpp"

#include <algorithm>
#include <cstring>

#include "wefe/text.hpp"
#include "wefe/x64.hpp"

namespace wefe {

namespace {

inline constexpr std::string_view InjectionSectionName = ".wefeinj";
inline constexpr std::size_t TrampolineSize = 12; // mov rax, imm64 ; jmp rax
inline constexpr std::size_t RelativeJumpSize = 5;

} // namespace

Instrumenter::Instrumenter(PeImage& image) : m_Image(image) {
    switch (image.Kind()) {
    case ImageKind::KernelDriver:
        m_Notes.Notes.push_back("kernel-mode driver: injected calls must respect IRQL and the "
                                "driver's imported routines");
        break;
    case ImageKind::Uefi:
        m_Notes.Notes.push_back("UEFI image: boot services are unavailable after ExitBootServices");
        break;
    case ImageKind::Native:
    case ImageKind::Boot:
        m_Notes.Notes.push_back("native image: user-mode APIs are not available");
        break;
    default:
        break;
    }
}

Section& Instrumenter::AddSection(std::string name, Bytes data, SectionCharacteristics characteristics) {
    Section section(std::move(name), characteristics);
    section.SetData(std::move(data));
    Section& added = m_Image.AddSection(std::move(section));
    m_Image.MarkModified();
    return added;
}

Section& Instrumenter::AddCodeSection(std::string name, Bytes code) {
    return AddSection(std::move(name), std::move(code),
                      SectionCharacteristics::Code | SectionCharacteristics::InitializedData |
                          SectionCharacteristics::Execute | SectionCharacteristics::Read |
                          SectionCharacteristics::Write);
}

Section& Instrumenter::AddDataSection(std::string name, Bytes data) {
    return AddSection(std::move(name), std::move(data),
                      SectionCharacteristics::InitializedData | SectionCharacteristics::Read |
                          SectionCharacteristics::Write);
}

Section& Instrumenter::InjectionSection() {
    if (m_InjectionSection != nullptr) {
        return *m_InjectionSection;
    }
    if (Section* existing = m_Image.FindSection(InjectionSectionName)) {
        m_InjectionSection = existing;
        return *existing;
    }
    m_InjectionSection = &AddCodeSection(std::string(InjectionSectionName), {});
    m_Notes.Notes.push_back("created injection section " + std::string(InjectionSectionName));
    return *m_InjectionSection;
}

Rva Instrumenter::EmitCode(ByteView code, std::uint32_t alignment) {
    Section& section = InjectionSection();
    const Rva rva = section.AppendData(code, alignment);
    m_Image.MarkModified();
    return rva;
}

Rva Instrumenter::EmitCode(const CodeWriter& writer, std::uint32_t alignment) {
    return EmitCode(AsBytes(writer.Data()), alignment);
}

std::optional<CodeCave> Instrumenter::FindCodeCave(std::size_t size, std::uint32_t alignment) const {
    if (size == 0) {
        return std::nullopt;
    }
    if (alignment == 0) {
        alignment = 1;
    }
    for (const Section& section : m_Image.Sections()) {
        if (!section.IsExecutable() || section.Data().empty()) {
            continue;
        }
        const Bytes& data = section.Data();
        std::size_t index = 0;
        while (index + size <= data.size()) {
            const std::uint64_t absolute = static_cast<std::uint64_t>(section.VirtualAddress()) + index;
            const std::size_t alignedIndex = static_cast<std::size_t>(
                AlignUp<std::uint64_t>(absolute, alignment) - section.VirtualAddress());
            if (alignedIndex != index) {
                index = alignedIndex;
                if (index + size > data.size()) {
                    break;
                }
            }
            bool usable = true;
            for (std::size_t probe = 0; probe < size; ++probe) {
                const std::uint8_t value = data[index + probe];
                if (value != 0x00 && value != 0xCC && value != 0x90) {
                    usable = false;
                    break;
                }
            }
            if (usable) {
                CodeCave cave;
                cave.Address = static_cast<Rva>(absolute);
                cave.Size = static_cast<std::uint32_t>(size);
                cave.SectionName = section.Name();
                return cave;
            }
            ++index;
        }
    }
    return std::nullopt;
}

void Instrumenter::Patch(Rva rva, ByteView bytes) {
    m_Image.PatchBytes(rva, bytes);
}

Rva Instrumenter::RedirectEntryPoint(Rva target) {
    const Rva entry = m_Image.EntryPoint();
    if (entry == 0) {
        m_Notes.Warnings.push_back("image has no entry point; the trampoline was not installed");
        return 0;
    }
    if (m_Image.FindSectionByRva(target) == nullptr) {
        throw Error(ErrorCode::RvaOutOfRange, "redirect target is not inside the image", target);
    }

    const Va origin = m_Image.ImageBase() + entry;
    const Rva trampoline = EmitCode(AsBytes(AbsoluteJump(origin)), 16);
    m_Image.AddRelocation(static_cast<Rva>(trampoline + AbsoluteJumpPointerOffset()));
    m_Image.SetEntryPoint(target);
    m_Notes.Notes.push_back("entry point 0x" + Hex(entry) + " now runs a trampoline at 0x" +
                            Hex(trampoline) + " before continuing to 0x" + Hex(entry));
    return trampoline;
}

Rva Instrumenter::HookFunction(Rva rva, Rva target) {
    Section* section = m_Image.FindSectionByRva(rva);
    if (section == nullptr) {
        throw Error(ErrorCode::RvaOutOfRange, "hook site is not inside a section", rva);
    }
    if (!section->IsExecutable()) {
        m_Notes.Warnings.push_back("hook site is not inside an executable section");
    }

    const std::uint64_t delta = static_cast<std::uint64_t>(rva) - section->VirtualAddress();
    const std::size_t remaining = section->Data().size() - static_cast<std::size_t>(delta);
    if (remaining >= RelativeJumpSize) {
        Patch(rva, AsBytes(RelativeJump(rva, target)));
        m_Notes.Notes.push_back("patched a five-byte relative jump at 0x" + Hex(rva));
        return rva;
    }

    m_Notes.Warnings.push_back("hook site is too close to the end of its section for a rel32 jump");
    return 0;
}

Rva Instrumenter::ImportSlot(std::string library, std::string symbol, std::uint16_t hint) {
    return m_Image.AddImport(std::move(library), std::move(symbol), hint);
}

void Instrumenter::AddRelocation(Rva address) { m_Image.AddRelocation(address, RelocationType::Dir64); }

void Instrumenter::AddTlsCallback(Rva callback) { m_Image.AddTlsCallback(callback); }

void Instrumenter::RegisterFunction(Rva begin, Rva end, Bytes unwindInfo) {
    if (unwindInfo.empty()) {
        m_Image.Exceptions().AddLeafFunction(begin, end);
    } else {
        m_Image.Exceptions().AddFunction(begin, end, std::move(unwindInfo));
    }
    m_Image.MarkModified();
}

void Instrumenter::RegisterGuardCfFunction(Rva rva) {
    m_Image.LoadConfig().AddGuardCfFunction(rva);
    m_Image.MarkModified();
}

void Instrumenter::ExportFunction(std::string name, Rva rva) {
    m_Image.AddExport(std::move(name), rva);
}

std::vector<std::string> Instrumenter::CheckConsistency() const {
    std::vector<std::string> issues;
    if (m_Image.EntryPoint() != 0 && m_Image.FindSectionByRva(m_Image.EntryPoint()) == nullptr) {
        issues.push_back("entry point is not inside any section");
    }
    for (const Section& section : m_Image.Sections()) {
        if (section.IsExecutable() && section.IsWritable()) {
            issues.push_back("section " + section.Name() + " is writable and executable");
        }
    }
    for (const RelocationEntry& entry : m_Image.RelocationDirectory().Entries()) {
        if (!m_Image.RvaMapped(entry.Address)) {
            issues.push_back("relocation at rva 0x" + Hex(entry.Address) + " is not mapped");
        }
    }
    for (const Rva callback : m_Image.Tls().Callbacks()) {
        if (m_Image.FindSectionByRva(callback) == nullptr) {
            issues.push_back("tls callback at rva 0x" + Hex(callback) + " is not mapped");
        }
    }
    for (const RuntimeFunction& function : m_Image.Exceptions().Functions()) {
        if (function.BeginAddress >= function.EndAddress) {
            issues.push_back("runtime function at rva 0x" + Hex(function.BeginAddress) +
                             " has an empty range");
        }
    }
    return issues;
}

} // namespace wefe
