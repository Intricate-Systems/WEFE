#pragma once

#include <cstdint>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>

namespace wefe {

enum class ErrorCode : std::uint32_t {
    Ok = 0,

    InvalidArgument,
    FileNotFound,
    IoFailure,
    FileTooSmall,
    BufferOverflow,

    InvalidDosHeader,
    InvalidPeSignature,
    InvalidCoffHeader,
    InvalidOptionalHeader,
    UnsupportedMachine,
    UnsupportedFormat,
    InvalidSectionTable,
    InvalidDataDirectory,
    InvalidAlignment,
    OverlappingSections,

    RvaOutOfRange,
    OffsetOutOfRange,
    TruncatedData,
    UnterminatedString,
    MalformedDirectory,
    LimitExceeded,

    NotFound,
    AlreadyExists,
    Conflict,
    LayoutConflict,
    UnsupportedOperation,
    InvalidState,
    ValidationFailure,
    InternalFailure,
};

class Error final : public std::runtime_error {
public:
    Error(ErrorCode code, std::string message)
        : std::runtime_error(std::move(message)), m_Code(code) {}

    Error(ErrorCode code, std::string message, std::uint64_t offset)
        : std::runtime_error(std::move(message)), m_Code(code), m_Offset(offset) {}

    [[nodiscard]] ErrorCode Code() const noexcept { return m_Code; }

    [[nodiscard]] const std::optional<std::uint64_t>& Offset() const noexcept { return m_Offset; }

private:
    ErrorCode m_Code;
    std::optional<std::uint64_t> m_Offset;
};

[[nodiscard]] std::string_view ToString(ErrorCode code) noexcept;

[[nodiscard]] bool IsRecoverable(ErrorCode code) noexcept;

} // namespace wefe
