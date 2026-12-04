#include "wefe/error.hpp"

namespace wefe {

std::string_view ToString(ErrorCode code) noexcept {
    switch (code) {
    case ErrorCode::Ok: return "ok";
    case ErrorCode::InvalidArgument: return "invalid argument";
    case ErrorCode::FileNotFound: return "file not found";
    case ErrorCode::IoFailure: return "i/o failure";
    case ErrorCode::FileTooSmall: return "file too small";
    case ErrorCode::BufferOverflow: return "buffer overflow";
    case ErrorCode::InvalidDosHeader: return "invalid dos header";
    case ErrorCode::InvalidPeSignature: return "invalid pe signature";
    case ErrorCode::InvalidCoffHeader: return "invalid coff header";
    case ErrorCode::InvalidOptionalHeader: return "invalid optional header";
    case ErrorCode::UnsupportedMachine: return "unsupported machine";
    case ErrorCode::UnsupportedFormat: return "unsupported format";
    case ErrorCode::InvalidSectionTable: return "invalid section table";
    case ErrorCode::InvalidDataDirectory: return "invalid data directory";
    case ErrorCode::InvalidAlignment: return "invalid alignment";
    case ErrorCode::OverlappingSections: return "overlapping sections";
    case ErrorCode::RvaOutOfRange: return "rva out of range";
    case ErrorCode::OffsetOutOfRange: return "offset out of range";
    case ErrorCode::TruncatedData: return "truncated data";
    case ErrorCode::UnterminatedString: return "unterminated string";
    case ErrorCode::MalformedDirectory: return "malformed directory";
    case ErrorCode::LimitExceeded: return "limit exceeded";
    case ErrorCode::NotFound: return "not found";
    case ErrorCode::AlreadyExists: return "already exists";
    case ErrorCode::Conflict: return "conflict";
    case ErrorCode::LayoutConflict: return "layout conflict";
    case ErrorCode::UnsupportedOperation: return "unsupported operation";
    case ErrorCode::InvalidState: return "invalid state";
    case ErrorCode::ValidationFailure: return "validation failure";
    case ErrorCode::InternalFailure: return "internal failure";
    }
    return "unknown error";
}

bool IsRecoverable(ErrorCode code) noexcept {
    switch (code) {
    case ErrorCode::MalformedDirectory:
    case ErrorCode::ValidationFailure:
    case ErrorCode::NotFound:
    case ErrorCode::UnsupportedOperation:
    case ErrorCode::LimitExceeded:
        return true;
    default:
        return false;
    }
}

} // namespace wefe
