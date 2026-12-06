#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "wefe/types.hpp"
#include "wefe/writer.hpp"

namespace wefe {

class PeImage;

enum class Severity : std::uint8_t {
    Info,
    Warning,
    Error,
};

[[nodiscard]] std::string_view ToString(Severity severity) noexcept;

// Diagnostic categories separate malformed input, unsupported features, inconsistent metadata and
// transformations that would write a contradictory image.
enum class DiagnosticKind : std::uint8_t {
    Structural,
    Bounds,
    Mapping,
    Layout,
    Directory,
    Consistency,
    Security,
    Unsupported,
    Modification,
    Reconstruction,
};

[[nodiscard]] std::string_view ToString(DiagnosticKind kind) noexcept;

struct Diagnostic {
    Severity Level = Severity::Error;
    DiagnosticKind Kind = DiagnosticKind::Structural;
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
    // Cross-check the COFF symbol and string tables.
    bool CheckCoffSymbols = true;
    // Cross-check SAFESEH, guard tables and signature state.
    bool CheckSecurityMetadata = true;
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

    void Add(DiagnosticKind kind, Severity severity, std::string code, std::string message);

    void Add(DiagnosticKind kind, Severity severity, std::string code, std::string message,
             Rva rva);

    [[nodiscard]] std::string ToString() const;
};

[[nodiscard]] ValidationReport Validate(const PeImage& image, const ValidationOptions& options = {});

// Serializes, reparses and validates the image. Failures in any step are reported as
// reconstruction diagnostics, not as silent success.
[[nodiscard]] ValidationReport ValidateReconstruction(const PeImage& image,
                                                      const WriteOptions& options = {});

} // namespace wefe
