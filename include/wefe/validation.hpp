#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "wefe/types.hpp"

namespace wefe {

class PeImage;

enum class Severity : std::uint8_t {
    Info,
    Warning,
    Error,
};

[[nodiscard]] std::string_view ToString(Severity severity) noexcept;

struct Diagnostic {
    Severity Level = Severity::Error;
    std::string Code;
    std::string Message;
    std::optional<Rva> Rva;
    std::optional<FileOffset> Offset;

    [[nodiscard]] std::string ToString() const;
};

struct ValidationOptions {
    // Parse and cross-check every data directory.
    bool CheckDirectories = true;
    // Verify runtime function ranges and unwind records.
    bool CheckUnwind = true;
    // Compare the stored checksum with the computed one.
    bool CheckChecksum = true;
    // Report sections whose raw data is truncated or overlapping.
    bool CheckSections = true;
    // Treat recoverable oddities (missing security cookie, unsorted imports) as warnings.
    bool ReportMinorIssues = true;
};

struct ValidationReport {
    std::vector<Diagnostic> Diagnostics;

    [[nodiscard]] bool Ok() const noexcept { return !HasErrors(); }

    [[nodiscard]] bool HasErrors() const noexcept;

    [[nodiscard]] bool HasWarnings() const noexcept;

    [[nodiscard]] std::size_t ErrorCount() const noexcept;

    [[nodiscard]] std::size_t WarningCount() const noexcept;

    [[nodiscard]] std::size_t Count(Severity severity) const noexcept;

    void Add(Severity severity, std::string code, std::string message);

    void Add(Severity severity, std::string code, std::string message, Rva rva);

    void Add(Severity severity, std::string code, std::string message, FileOffset offset);

    [[nodiscard]] std::string ToString() const;
};

[[nodiscard]] ValidationReport Validate(const PeImage& image, const ValidationOptions& options = {});

} // namespace wefe
