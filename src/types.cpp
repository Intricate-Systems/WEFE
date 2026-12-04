#include "wefe/types.hpp"

#include "wefe/text.hpp"

namespace wefe {

std::string_view ToString(DirectoryIndex index) noexcept {
    switch (index) {
    case DirectoryIndex::Export: return "export";
    case DirectoryIndex::Import: return "import";
    case DirectoryIndex::Resource: return "resource";
    case DirectoryIndex::Exception: return "exception";
    case DirectoryIndex::Security: return "security";
    case DirectoryIndex::BaseRelocation: return "base relocation";
    case DirectoryIndex::Debug: return "debug";
    case DirectoryIndex::Architecture: return "architecture";
    case DirectoryIndex::GlobalPointer: return "global pointer";
    case DirectoryIndex::Tls: return "tls";
    case DirectoryIndex::LoadConfig: return "load config";
    case DirectoryIndex::BoundImport: return "bound import";
    case DirectoryIndex::ImportAddressTable: return "import address table";
    case DirectoryIndex::DelayImport: return "delay import";
    case DirectoryIndex::ClrRuntime: return "clr runtime";
    case DirectoryIndex::Reserved: return "reserved";
    }
    return "unknown";
}

std::string_view ToString(Machine machine) noexcept {
    switch (machine) {
    case Machine::Unknown: return "unknown";
    case Machine::I386: return "i386";
    case Machine::R4000: return "r4000";
    case Machine::Arm: return "arm";
    case Machine::Thumb: return "thumb";
    case Machine::ArmNt: return "armnt";
    case Machine::Ia64: return "ia64";
    case Machine::Amd64: return "amd64";
    case Machine::Arm64: return "arm64";
    case Machine::Arm64Ec: return "arm64ec";
    case Machine::Arm64X: return "arm64x";
    case Machine::ChpeX86: return "chpe-x86";
    case Machine::RiscV64: return "riscv64";
    case Machine::LoongArch64: return "loongarch64";
    }
    return "unknown";
}

std::string_view ToString(Subsystem subsystem) noexcept {
    switch (subsystem) {
    case Subsystem::Unknown: return "unknown";
    case Subsystem::Native: return "native";
    case Subsystem::WindowsGui: return "windows-gui";
    case Subsystem::WindowsCui: return "windows-cui";
    case Subsystem::Os2Cui: return "os2-cui";
    case Subsystem::PosixCui: return "posix-cui";
    case Subsystem::NativeWindows: return "native-windows";
    case Subsystem::WindowsCeGui: return "windows-ce-gui";
    case Subsystem::EfiApplication: return "efi-application";
    case Subsystem::EfiBootServiceDriver: return "efi-boot-service-driver";
    case Subsystem::EfiRuntimeDriver: return "efi-runtime-driver";
    case Subsystem::EfiRom: return "efi-rom";
    case Subsystem::Xbox: return "xbox";
    case Subsystem::WindowsBootApplication: return "windows-boot-application";
    }
    return "unknown";
}

std::string_view ToString(ImageKind kind) noexcept {
    switch (kind) {
    case ImageKind::Unknown: return "unknown";
    case ImageKind::UserMode: return "user-mode";
    case ImageKind::KernelDriver: return "kernel-driver";
    case ImageKind::Uefi: return "uefi";
    case ImageKind::Native: return "native";
    case ImageKind::Boot: return "boot";
    }
    return "unknown";
}

std::string ToString(SectionCharacteristics characteristics) {
    std::string text;
    const auto append = [&text](std::string_view name) {
        if (!text.empty()) {
            text += " | ";
        }
        text += name;
    };

    if (HasFlag(characteristics, SectionCharacteristics::Code)) append("code");
    if (HasFlag(characteristics, SectionCharacteristics::InitializedData)) append("initialized-data");
    if (HasFlag(characteristics, SectionCharacteristics::UninitializedData)) append("uninitialized-data");
    if (HasFlag(characteristics, SectionCharacteristics::Info)) append("info");
    if (HasFlag(characteristics, SectionCharacteristics::Remove)) append("remove");
    if (HasFlag(characteristics, SectionCharacteristics::Comdat)) append("comdat");
    if (HasFlag(characteristics, SectionCharacteristics::NoDeferSpeculativeException)) append("no-defer-spec-exc");
    if (HasFlag(characteristics, SectionCharacteristics::GpRelative)) append("gp-relative");
    if (HasFlag(characteristics, SectionCharacteristics::ExtendedRelocations)) append("extended-relocations");
    if (HasFlag(characteristics, SectionCharacteristics::Discardable)) append("discardable");
    if (HasFlag(characteristics, SectionCharacteristics::NotCached)) append("not-cached");
    if (HasFlag(characteristics, SectionCharacteristics::NotPaged)) append("not-paged");
    if (HasFlag(characteristics, SectionCharacteristics::Shared)) append("shared");
    if (HasFlag(characteristics, SectionCharacteristics::Execute)) append("execute");
    if (HasFlag(characteristics, SectionCharacteristics::Read)) append("read");
    if (HasFlag(characteristics, SectionCharacteristics::Write)) append("write");

    if (text.empty()) {
        return "none";
    }
    return text;
}

std::string ToString(FileCharacteristics characteristics) {
    std::string text;
    const auto append = [&text](std::string_view name) {
        if (!text.empty()) {
            text += " | ";
        }
        text += name;
    };

    if (HasFlag(characteristics, FileCharacteristics::RelocationsStripped)) append("relocs-stripped");
    if (HasFlag(characteristics, FileCharacteristics::ExecutableImage)) append("executable");
    if (HasFlag(characteristics, FileCharacteristics::LineNumbersStripped)) append("line-numbers-stripped");
    if (HasFlag(characteristics, FileCharacteristics::LocalSymbolsStripped)) append("local-symbols-stripped");
    if (HasFlag(characteristics, FileCharacteristics::AggressiveWorkingSetTrim)) append("aggressive-ws-trim");
    if (HasFlag(characteristics, FileCharacteristics::LargeAddressAware)) append("large-address-aware");
    if (HasFlag(characteristics, FileCharacteristics::BytesReversedLow)) append("bytes-reversed-low");
    if (HasFlag(characteristics, FileCharacteristics::Machine32Bit)) append("32bit-machine");
    if (HasFlag(characteristics, FileCharacteristics::DebugStripped)) append("debug-stripped");
    if (HasFlag(characteristics, FileCharacteristics::RemovableRunFromSwap)) append("removable-run-from-swap");
    if (HasFlag(characteristics, FileCharacteristics::NetRunFromSwap)) append("net-run-from-swap");
    if (HasFlag(characteristics, FileCharacteristics::System)) append("system");
    if (HasFlag(characteristics, FileCharacteristics::Dll)) append("dll");
    if (HasFlag(characteristics, FileCharacteristics::UpSystemOnly)) append("up-system-only");
    if (HasFlag(characteristics, FileCharacteristics::BytesReversedHigh)) append("bytes-reversed-high");

    return text.empty() ? "none" : text;
}

std::string ToString(DllCharacteristics characteristics) {
    std::string text;
    const auto append = [&text](std::string_view name) {
        if (!text.empty()) {
            text += " | ";
        }
        text += name;
    };

    if (HasFlag(characteristics, DllCharacteristics::HighEntropyVa)) append("high-entropy-va");
    if (HasFlag(characteristics, DllCharacteristics::DynamicBase)) append("dynamic-base");
    if (HasFlag(characteristics, DllCharacteristics::ForceIntegrity)) append("force-integrity");
    if (HasFlag(characteristics, DllCharacteristics::NxCompat)) append("nx-compat");
    if (HasFlag(characteristics, DllCharacteristics::NoIsolation)) append("no-isolation");
    if (HasFlag(characteristics, DllCharacteristics::NoSeh)) append("no-seh");
    if (HasFlag(characteristics, DllCharacteristics::NoBind)) append("no-bind");
    if (HasFlag(characteristics, DllCharacteristics::AppContainer)) append("app-container");
    if (HasFlag(characteristics, DllCharacteristics::WdmDriver)) append("wdm-driver");
    if (HasFlag(characteristics, DllCharacteristics::GuardCf)) append("guard-cf");
    if (HasFlag(characteristics, DllCharacteristics::TerminalServerAware)) append("terminal-server-aware");

    return text.empty() ? "none" : text;
}

std::string_view ToString(RelocationType type) noexcept {
    switch (type) {
    case RelocationType::Absolute: return "absolute";
    case RelocationType::High: return "high";
    case RelocationType::Low: return "low";
    case RelocationType::HighLow: return "highlow";
    case RelocationType::HighAdj: return "highadj";
    case RelocationType::MipsJumpAddress: return "jump-address";
    case RelocationType::ThumbMov32: return "mov32";
    case RelocationType::MipsJumpAddress16: return "jump-address16";
    case RelocationType::Dir64: return "dir64";
    }
    return "unknown";
}

std::string_view ToString(ResourceType type) noexcept {
    switch (type) {
    case ResourceType::Cursor: return "cursor";
    case ResourceType::Bitmap: return "bitmap";
    case ResourceType::Icon: return "icon";
    case ResourceType::Menu: return "menu";
    case ResourceType::Dialog: return "dialog";
    case ResourceType::StringTable: return "string-table";
    case ResourceType::FontDirectory: return "font-directory";
    case ResourceType::Font: return "font";
    case ResourceType::Accelerator: return "accelerator";
    case ResourceType::RawData: return "rcdata";
    case ResourceType::MessageTable: return "message-table";
    case ResourceType::GroupCursor: return "group-cursor";
    case ResourceType::GroupIcon: return "group-icon";
    case ResourceType::Version: return "version";
    case ResourceType::DialogInclude: return "dialog-include";
    case ResourceType::PlugAndPlay: return "plug-and-play";
    case ResourceType::Vxd: return "vxd";
    case ResourceType::AnimatedCursor: return "animated-cursor";
    case ResourceType::AnimatedIcon: return "animated-icon";
    case ResourceType::Html: return "html";
    case ResourceType::Manifest: return "manifest";
    }
    return "unknown";
}

std::string_view ToString(DebugType type) noexcept {
    switch (type) {
    case DebugType::Unknown: return "unknown";
    case DebugType::Coff: return "coff";
    case DebugType::CodeView: return "codeview";
    case DebugType::FramePointerOmission: return "fpo";
    case DebugType::Misc: return "misc";
    case DebugType::Exception: return "exception";
    case DebugType::Fixup: return "fixup";
    case DebugType::OmapToSource: return "omap-to-source";
    case DebugType::OmapFromSource: return "omap-from-source";
    case DebugType::Borland: return "borland";
    case DebugType::Reserved10: return "reserved";
    case DebugType::Clsid: return "clsid";
    case DebugType::VcFeature: return "vc-feature";
    case DebugType::Pogo: return "pogo";
    case DebugType::Iltcg: return "iltcg";
    case DebugType::Mpx: return "mpx";
    case DebugType::Repro: return "repro";
    case DebugType::EmbeddedPortablePdb: return "embedded-portable-pdb";
    case DebugType::Spgo: return "spgo";
    case DebugType::PdbChecksum: return "pdb-checksum";
    case DebugType::ExtendedDllCharacteristics: return "extended-dll-characteristics";
    }
    return "unknown";
}

} // namespace wefe
