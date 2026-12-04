#include "wefe/validation.hpp"

#include <algorithm>
#include <set>
#include <sstream>

#include "wefe/headers.hpp"
#include "wefe/image.hpp"
#include "wefe/text.hpp"

namespace wefe {

namespace {

std::string Quote(std::string_view value) { return "'" + std::string(value) + "'"; }

} // namespace

std::string_view ToString(Severity severity) noexcept {
    switch (severity) {
    case Severity::Info: return "info";
    case Severity::Warning: return "warning";
    case Severity::Error: return "error";
    }
    return "unknown";
}

std::string Diagnostic::ToString() const {
    std::string text;
    text += std::string(wefe::ToString(Level));
    text += ": ";
    if (!Code.empty()) {
        text += Code;
        text += ": ";
    }
    text += Message;
    if (Rva.has_value()) {
        text += " (rva 0x" + Hex(*Rva) + ")";
    }
    if (Offset.has_value() && !Rva.has_value()) {
        text += " (offset 0x" + Hex(*Offset) + ")";
    }
    return text;
}

bool ValidationReport::HasErrors() const noexcept {
    return std::any_of(Diagnostics.begin(), Diagnostics.end(),
                       [](const Diagnostic& diagnostic) { return diagnostic.Level == Severity::Error; });
}

bool ValidationReport::HasWarnings() const noexcept {
    return std::any_of(Diagnostics.begin(), Diagnostics.end(), [](const Diagnostic& diagnostic) {
        return diagnostic.Level == Severity::Warning;
    });
}

std::size_t ValidationReport::Count(Severity severity) const noexcept {
    return static_cast<std::size_t>(std::count_if(
        Diagnostics.begin(), Diagnostics.end(),
        [severity](const Diagnostic& diagnostic) { return diagnostic.Level == severity; }));
}

std::size_t ValidationReport::ErrorCount() const noexcept { return Count(Severity::Error); }

std::size_t ValidationReport::WarningCount() const noexcept { return Count(Severity::Warning); }

void ValidationReport::Add(Severity severity, std::string code, std::string message) {
    Diagnostics.push_back(Diagnostic{severity, std::move(code), std::move(message), std::nullopt,
                                     std::nullopt});
}

void ValidationReport::Add(Severity severity, std::string code, std::string message, Rva rva) {
    Diagnostics.push_back(Diagnostic{severity, std::move(code), std::move(message), rva, std::nullopt});
}

void ValidationReport::Add(Severity severity, std::string code, std::string message, FileOffset offset) {
    Diagnostics.push_back(Diagnostic{severity, std::move(code), std::move(message), std::nullopt, offset});
}

std::string ValidationReport::ToString() const {
    std::ostringstream stream;
    for (const Diagnostic& diagnostic : Diagnostics) {
        stream << diagnostic.ToString() << '\n';
    }
    stream << Diagnostics.size() << " diagnostic(s): " << ErrorCount() << " error(s), "
           << WarningCount() << " warning(s)\n";
    return stream.str();
}

ValidationReport Validate(const PeImage& image, const ValidationOptions& options) {
    ValidationReport report;

    if (!image.IsValid()) {
        report.Add(Severity::Error, "image.invalid", "image failed to parse");
        return report;
    }

    // ---- headers -------------------------------------------------------------------------
    if (!image.IsPe32Plus()) {
        report.Add(Severity::Error, "header.magic", "image is not PE32+");
    }
    if (image.MachineType() != Machine::Amd64) {
        report.Add(Severity::Warning, "header.machine",
                   "machine is " + std::string(ToString(image.MachineType())) +
                       ", WEFE targets AMD64");
    }
    if (image.PeOffset() < DosHeaderSize) {
        report.Add(Severity::Error, "header.dos", "e_lfanew points inside the DOS header",
                   image.PeOffset());
    }
    if (!IsPowerOfTwo(image.SectionAlignment()) || image.SectionAlignment() < 0x1000) {
        report.Add(Severity::Error, "header.alignment",
                   "section alignment 0x" + Hex(image.SectionAlignment()) +
                       " is not a valid image alignment");
    }
    if (!IsPowerOfTwo(image.FileAlignment()) || image.FileAlignment() < 0x200) {
        report.Add(Severity::Error, "header.alignment",
                   "file alignment 0x" + Hex(image.FileAlignment()) + " is not valid");
    }
    if (image.FileAlignment() > image.SectionAlignment()) {
        report.Add(Severity::Error, "header.alignment",
                   "file alignment is larger than section alignment");
    }
    if (image.SizeOfImage() < image.SizeOfHeaders()) {
        report.Add(Severity::Error, "header.image_size", "SizeOfImage is smaller than SizeOfHeaders");
    }
    if (image.SizeOfHeaders() < image.SectionTableOffset()) {
        report.Add(Severity::Error, "header.headers_size",
                   "SizeOfHeaders does not cover the section table");
    } else if (!IsAligned<std::uint64_t>(image.SizeOfHeaders(), image.FileAlignment())) {
        report.Add(Severity::Warning, "header.headers_size",
                   "SizeOfHeaders is not a multiple of FileAlignment");
    }
    const Rva alignedSectionEnd = static_cast<Rva>(
        AlignUp<std::uint64_t>(image.EndOfSectionsRva(), image.SectionAlignment()));
    const bool pendingSectionLayout =
        std::any_of(image.Sections().begin(), image.Sections().end(),
                    [](const Section& section) { return section.Added(); });
    if (!pendingSectionLayout && image.SizeOfImage() < alignedSectionEnd) {
        report.Add(Severity::Error, "header.image_size",
                   "SizeOfImage 0x" + Hex(image.SizeOfImage()) +
                       " does not cover the last section end 0x" + Hex(image.EndOfSectionsRva()));
    }
    if (image.IsDll() && HasFlag(image.Coff().Characteristics, FileCharacteristics::ExecutableImage)) {
        report.Add(Severity::Info, "header.characteristics",
                   "image is marked both executable and dll");
    }

    // ---- sections ------------------------------------------------------------------------
    if (options.CheckSections) {
        if (image.SectionCount() == 0) {
            report.Add(Severity::Error, "sections.empty", "image contains no sections");
        }
        std::set<std::string> names;
        for (std::size_t index = 0; index < image.SectionCount(); ++index) {
            const Section& section = image.Sections()[index];
            if (section.Name().empty()) {
                report.Add(Severity::Warning, "section.name",
                           "section " + std::to_string(index) + " has an empty name");
            } else if (!names.insert(AsciiLower(section.Name())).second) {
                report.Add(Severity::Error, "section.duplicate",
                           "duplicate section name " + Quote(section.Name()));
            }
            if (!IsAligned<std::uint64_t>(section.VirtualAddress(), image.SectionAlignment())) {
                report.Add(Severity::Error, "section.alignment",
                           "section " + Quote(section.Name()) + " is not section-aligned",
                           section.VirtualAddress());
            }
            // Added sections are laid out by the writer, which pads and aligns them before use.
            const bool pendingLayout = section.Added();
            if (!pendingLayout && section.SizeOfRawData() > 0 &&
                !IsAligned<std::uint64_t>(section.PointerToRawData(), image.FileAlignment())) {
                report.Add(Severity::Error, "section.alignment",
                           "section " + Quote(section.Name()) + " raw offset is not file-aligned",
                           section.PointerToRawData());
            }
            if (!pendingLayout && section.SizeOfRawData() > 0 &&
                !IsAligned<std::uint64_t>(section.SizeOfRawData(), image.FileAlignment())) {
                report.Add(Severity::Warning, "section.alignment",
                           "section " + Quote(section.Name()) + " raw size is not file-aligned",
                           section.VirtualAddress());
            }
            if (index > 0 && section.VirtualAddress() < image.Sections()[index - 1].VirtualAddress()) {
                report.Add(Severity::Info, "section.order",
                           "section " + Quote(section.Name()) + " is out of virtual order",
                           section.VirtualAddress());
            }
            if (!pendingLayout && !image.IsImageLayout() && section.SizeOfRawData() > 0) {
                const std::uint64_t end = static_cast<std::uint64_t>(section.PointerToRawData()) +
                                          section.SizeOfRawData();
                if (end > image.RawFile().size()) {
                    report.Add(Severity::Error, "section.truncated",
                               "section " + Quote(section.Name()) + " extends past the end of the file",
                               section.PointerToRawData());
                }
            }
            const bool executable = section.IsExecutable();
            const bool writable = section.IsWritable();
            if (executable && writable) {
                report.Add(Severity::Warning, "section.permissions",
                           "section " + Quote(section.Name()) + " is both writable and executable",
                           section.VirtualAddress());
            }
            if (section.VirtualSize() == 0 && section.SizeOfRawData() > 0) {
                report.Add(Severity::Warning, "section.size",
                           "section " + Quote(section.Name()) +
                               " has no virtual size but carries raw data",
                           section.VirtualAddress());
            }
            if (section.VirtualAddress() < image.SizeOfHeaders() && section.SizeOfRawData() > 0) {
                report.Add(Severity::Error, "section.header_overlap",
                           "section " + Quote(section.Name()) + " overlaps the header region",
                           section.VirtualAddress());
            }
        }

        for (std::size_t left = 0; left < image.SectionCount(); ++left) {
            for (std::size_t right = left + 1; right < image.SectionCount(); ++right) {
                const Section& a = image.Sections()[left];
                const Section& b = image.Sections()[right];
                const bool virtualOverlap = a.VirtualExtent() != 0 && b.VirtualExtent() != 0 &&
                                            a.VirtualAddress() < b.EndRva() &&
                                            b.VirtualAddress() < a.EndRva();
                if (virtualOverlap) {
                    report.Add(Severity::Error, "section.overlap",
                               "sections " + Quote(a.Name()) + " and " + Quote(b.Name()) +
                                   " overlap in memory",
                               b.VirtualAddress());
                }
                if (a.SizeOfRawData() > 0 && b.SizeOfRawData() > 0 &&
                    a.PointerToRawData() < b.PointerToRawData() + b.SizeOfRawData() &&
                    b.PointerToRawData() < a.PointerToRawData() + a.SizeOfRawData()) {
                    report.Add(Severity::Error, "section.overlap",
                               "sections " + Quote(a.Name()) + " and " + Quote(b.Name()) +
                                   " overlap in the file",
                               b.PointerToRawData());
                }
            }
        }
    }

    // ---- entry point ---------------------------------------------------------------------
    if (image.EntryPoint() != 0) {
        const Section* section = image.FindSectionByRva(image.EntryPoint());
        if (section == nullptr) {
            report.Add(Severity::Error, "entry.unmapped",
                       "entry point is not inside any section", image.EntryPoint());
        } else if (!section->IsExecutable()) {
            report.Add(Severity::Warning, "entry.not_code",
                       "entry point is inside non-executable section " + Quote(section->Name()),
                       image.EntryPoint());
        }
    } else if (!image.IsDll()) {
        report.Add(Severity::Warning, "entry.missing", "executable image has no entry point");
    }

    // ---- data directories ----------------------------------------------------------------
    if (options.CheckDirectories) {
        for (std::uint32_t raw = 0; raw < DirectoryCount; ++raw) {
            const auto index = static_cast<DirectoryIndex>(raw);
            const DataDirectory& directory = image.Directory(index);
            if (directory.Empty()) {
                continue;
            }
            if (directory.Address == 0 || directory.Size == 0) {
                report.Add(Severity::Warning, "directory.partial",
                           std::string(ToString(index)) + " directory has only one field set");
                continue;
            }
            if (index == DirectoryIndex::Security) {
                if (!IsAligned<std::uint64_t>(directory.Address, 8)) {
                    report.Add(Severity::Error, "directory.security",
                               "certificate table is not 8-byte aligned", directory.Address);
                }
                if (!image.IsImageLayout() &&
                    directory.Address + directory.Size > image.RawFile().size()) {
                    report.Add(Severity::Error, "directory.security",
                               "certificate table extends past the end of the file",
                               directory.Address);
                }
                continue;
            }
            if (!image.RvaMapped(directory.Address)) {
                report.Add(Severity::Error, "directory.unmapped",
                           std::string(ToString(index)) + " directory is not backed by file data",
                           directory.Address);
                continue;
            }
            if (directory.Address + directory.Size > image.SizeOfImage()) {
                report.Add(Severity::Warning, "directory.size",
                           std::string(ToString(index)) + " directory extends past SizeOfImage",
                           directory.Address);
            }
        }

        const Imports& imports = image.ImportDirectory();
        if (imports.Status().Present && !imports.Parsed()) {
            report.Add(Severity::Warning, "import.unparsed", "import directory could not be parsed");
        }
        for (const std::string& issue : imports.ConsistencyIssues()) {
            report.Add(Severity::Warning, "import.consistency", issue);
        }
        for (const ImportLibrary& library : imports.Libraries()) {
            const bool hasAddressTable = library.AddressTableRva != 0;
            if (hasAddressTable && !image.RvaMapped(library.AddressTableRva)) {
                report.Add(Severity::Error, "import.iat",
                           "import address table for " + Quote(library.Name) +
                               " is not mapped",
                           library.AddressTableRva);
            }
            for (const ImportSymbol& symbol : library.Symbols) {
                if (symbol.ByOrdinal) {
                    continue;
                }
                if (symbol.HintNameRva != 0 && !image.RvaMapped(symbol.HintNameRva)) {
                    report.Add(Severity::Warning, "import.hint",
                               "hint/name entry for " + Quote(symbol.Name) + " is not mapped",
                               symbol.HintNameRva);
                }
            }
        }

        const Exports& exports = image.ExportDirectory();
        if (exports.Status().Present && !exports.Parsed()) {
            report.Add(Severity::Warning, "export.unparsed", "export directory could not be parsed");
        }
        for (const std::string& issue : exports.ConsistencyIssues()) {
            report.Add(Severity::Warning, "export.consistency", issue);
        }
        for (const ExportSymbol& symbol : exports.Symbols()) {
            if (!symbol.Forwarder && symbol.Address != 0 && !image.RvaMapped(symbol.Address)) {
                report.Add(Severity::Warning, "export.address",
                           "export " + Quote(symbol.Name) + " points outside the image",
                           symbol.Address);
            }
            if (symbol.Forwarder && symbol.ForwarderName.empty()) {
                report.Add(Severity::Warning, "export.forwarder",
                           "export " + Quote(symbol.Name) + " has an empty forwarder");
            }
        }

        const Relocations& relocations = image.RelocationDirectory();
        for (const std::string& issue : relocations.ConsistencyIssues()) {
            report.Add(Severity::Warning, "relocation.consistency", issue);
        }
        for (const RelocationEntry& entry : relocations.Entries()) {
            if (entry.Type == RelocationType::Absolute) {
                continue;
            }
            if (!image.RvaMapped(entry.Address)) {
                report.Add(Severity::Warning, "relocation.unmapped",
                           "relocation target is not mapped", entry.Address);
            }
            if (entry.Type == RelocationType::Dir64 && image.RvaMapped(entry.Address) &&
                !image.TryReadRva(entry.Address, 8).has_value()) {
                report.Add(Severity::Error, "relocation.truncated",
                           "dir64 relocation target does not have eight readable bytes",
                           entry.Address);
            }
        }

        const Resources& resources = image.ResourceDirectory();
        if (resources.Status().Present && !resources.Parsed()) {
            report.Add(Severity::Warning, "resource.unparsed", "resource directory could not be parsed");
        }
        for (const std::string& issue : resources.ConsistencyIssues()) {
            report.Add(Severity::Warning, "resource.consistency", issue);
        }

        const TlsDirectory& tls = image.Tls();
        if (tls.Present() && !tls.Parsed()) {
            report.Add(Severity::Warning, "tls.unparsed", "tls directory could not be parsed");
        }
        for (const std::string& issue : tls.ConsistencyIssues()) {
            report.Add(Severity::Warning, "tls.consistency", issue);
        }
        for (const Rva callback : tls.Callbacks()) {
            if (!image.RvaMapped(callback)) {
                report.Add(Severity::Error, "tls.callback",
                           "tls callback is not mapped", callback);
            } else if (!image.FindSectionByRva(callback)->IsExecutable()) {
                report.Add(Severity::Warning, "tls.callback",
                           "tls callback is not inside an executable section", callback);
            }
        }

        const LoadConfigDirectory& loadConfig = image.LoadConfig();
        if (loadConfig.Present() && !loadConfig.Parsed()) {
            report.Add(Severity::Warning, "loadconfig.unparsed",
                       "load config directory could not be parsed");
        }
        if (loadConfig.Parsed()) {
            for (const std::string& issue : loadConfig.ConsistencyIssues()) {
                if (options.ReportMinorIssues && issue == "image has no security cookie") {
                    report.Add(Severity::Info, "loadconfig.cookie", issue);
                } else {
                    report.Add(Severity::Warning, "loadconfig.consistency", issue);
                }
            }
            if (loadConfig.GuardCfEnabled() && !loadConfig.GuardCfFunctions().empty()) {
                if (!std::is_sorted(loadConfig.GuardCfFunctions().begin(),
                                    loadConfig.GuardCfFunctions().end())) {
                    report.Add(Severity::Warning, "loadconfig.guardcf",
                               "guard cf function table is not sorted");
                }
            }
        }

        const DebugDirectory& debug = image.Debug();
        if (debug.Present() && !debug.Parsed()) {
            report.Add(Severity::Warning, "debug.unparsed", "debug directory could not be parsed");
        }
        for (const std::string& issue : debug.ConsistencyIssues()) {
            report.Add(Severity::Warning, "debug.consistency", issue);
        }

        const Certificates& certificates = image.CertificatesTable();
        for (const std::string& issue : certificates.ConsistencyIssues()) {
            report.Add(Severity::Warning, "certificate.consistency", issue);
        }

        const ClrRuntime& clr = image.Clr();
        if (clr.Present() && !clr.Parsed()) {
            report.Add(Severity::Warning, "clr.unparsed", "clr directory could not be parsed");
        }
        if (clr.Present()) {
            for (const std::string& issue : clr.ConsistencyIssues()) {
                report.Add(Severity::Warning, "clr.consistency", issue);
            }
        }
    }

    // ---- unwind --------------------------------------------------------------------------
    if (options.CheckUnwind) {
        const ExceptionDirectory& exceptions = image.Exceptions();
        if (exceptions.Present() && !exceptions.Parsed()) {
            report.Add(Severity::Warning, "unwind.unparsed", "exception directory could not be parsed");
        }
        for (const std::string& issue : exceptions.ConsistencyIssues()) {
            report.Add(Severity::Warning, "unwind.consistency", issue);
        }
        if (exceptions.Parsed()) {
            for (const RuntimeFunction& function : exceptions.Functions()) {
                if (function.UnwindInfoAddress == 0) {
                    report.Add(Severity::Warning, "unwind.missing",
                               "runtime function has no unwind info", function.BeginAddress);
                    continue;
                }
                if (!image.RvaMapped(function.UnwindInfoAddress)) {
                    report.Add(Severity::Error, "unwind.unmapped",
                               "unwind info is not mapped", function.UnwindInfoAddress);
                    continue;
                }
                const std::optional<UnwindInfo> info =
                    exceptions.ParseUnwindInfo(image, function.UnwindInfoAddress);
                if (!info.has_value()) {
                    report.Add(Severity::Warning, "unwind.malformed",
                               "unwind info could not be decoded", function.UnwindInfoAddress);
                } else if (info->Version != 1 && info->Version != 2) {
                    report.Add(Severity::Warning, "unwind.version",
                               "unwind info has an unexpected version",
                               function.UnwindInfoAddress);
                }
            }
        }
    }

    // ---- checksum ------------------------------------------------------------------------
    if (options.CheckChecksum && !image.IsImageLayout()) {
        const std::uint32_t computed = image.ComputeChecksum();
        if (image.Optional().CheckSum == 0) {
            report.Add(Severity::Info, "checksum.missing", "image checksum is zero");
        } else if (computed != image.Optional().CheckSum) {
            report.Add(Severity::Warning, "checksum.mismatch",
                       "stored checksum 0x" + Hex(image.Optional().CheckSum) +
                           " does not match the computed 0x" + Hex(computed));
        }
    }

    // ---- overlay -------------------------------------------------------------------------
    if (!image.IsImageLayout() && !image.Overlay().empty() &&
        !image.Directory(DirectoryIndex::Security).Present()) {
        report.Add(Severity::Info, "overlay.present",
                   "file has " + std::to_string(image.Overlay().size()) +
                       " bytes of unsigned overlay data",
                   image.OverlayOffset());
    }

    return report;
}

} // namespace wefe
