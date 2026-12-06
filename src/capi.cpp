#include "wefe/capi.h"

#include <cstdio>
#include <cstring>
#include <exception>
#include <new>
#include <utility>
#include <string>
#include <vector>

#include "wefe/wefe.hpp"

struct wefe_error {
    int Code = 0;
    std::string Message;
};

struct wefe_image {
    wefe::PeImage Image;
    std::vector<std::string> Strings;
    std::vector<std::vector<wefe::ResourceIdentifier>> ResourcePaths;
};

struct wefe_report {
    wefe::ValidationReport Report;
    std::vector<std::string> Messages;
};

struct wefe_pinvoke_report {
    wefe::PInvokeReport Report;
};

struct wefe_transaction {
    explicit wefe_transaction(wefe::PeImage& image) : Transaction(image) {}
    wefe::ImageTransaction Transaction;
};

namespace {

wefe_error* MakeError(int code, const std::string& message) {
    auto* error = new (std::nothrow) wefe_error();
    if (error != nullptr) {
        error->Code = code;
        error->Message = message;
    }
    return error;
}

wefe_error* MakeError(const wefe::Error& error) {
    return MakeError(static_cast<int>(error.Code()), error.what());
}

wefe_error* MakeError(const std::exception& error) {
    return MakeError(static_cast<int>(wefe::ErrorCode::InternalFailure), error.what());
}

wefe_status_t Fail(wefe_error** out, int code, const std::string& message) {
    if (out != nullptr) {
        *out = MakeError(code, message);
    }
    return WEFE_ERROR;
}

wefe_status_t Fail(wefe_error** out, const wefe::Error& error) {
    if (out != nullptr) {
        *out = MakeError(error);
    }
    return WEFE_ERROR;
}

wefe_status_t Fail(wefe_error** out, const std::exception& error) {
    if (out != nullptr) {
        *out = MakeError(error);
    }
    return WEFE_ERROR;
}

std::string ResourceIdToString(const wefe::ResourceIdentifier& id) {
    return id.ToString();
}

void CopyText(char* destination, std::size_t size, const std::string& text) {
    if (destination == nullptr || size == 0) {
        return;
    }
    std::snprintf(destination, size, "%s", text.c_str());
}

} // namespace

extern "C" {

int wefe_error_code(const wefe_error* error) { return error == nullptr ? 0 : error->Code; }

const char* wefe_error_message(const wefe_error* error) {
    return error == nullptr ? "" : error->Message.c_str();
}

void wefe_error_free(wefe_error* error) { delete error; }

const char* wefe_error_code_name(int code) {
    return wefe::ToString(static_cast<wefe::ErrorCode>(code)).data();
}

const char* wefe_version_string(void) { return "1.0.0"; }

const char* wefe_machine_name(uint16_t machine) {
    switch (static_cast<wefe::Machine>(machine)) {
    case wefe::Machine::Amd64: return "amd64";
    case wefe::Machine::I386: return "i386";
    case wefe::Machine::Arm64: return "arm64";
    case wefe::Machine::Arm64Ec: return "arm64ec";
    case wefe::Machine::Arm: return "arm";
    case wefe::Machine::Ia64: return "ia64";
    case wefe::Machine::Unknown: return "unknown";
    default: return "other";
    }
}

const char* wefe_kind_name(int kind) {
    switch (kind) {
    case WEFE_KIND_USER_MODE: return "user-mode";
    case WEFE_KIND_KERNEL_DRIVER: return "kernel-driver";
    case WEFE_KIND_UEFI: return "uefi";
    case WEFE_KIND_NATIVE: return "native";
    case WEFE_KIND_BOOT: return "boot";
    default: return "unknown";
    }
}

wefe_status_t wefe_image_open(const char* path, wefe_image** out, wefe_error** error) {
    if (path == nullptr || out == nullptr) {
        return Fail(error, static_cast<int>(wefe::ErrorCode::InvalidArgument), "path and out are required");
    }
    *out = nullptr;
    try {
        auto* handle = new wefe_image();
        handle->Image = wefe::PeImage::FromFile(path);
        *out = handle;
        return WEFE_OK;
    } catch (const wefe::Error& caught) {
        return Fail(error, caught);
    } catch (const std::exception& caught) {
        return Fail(error, caught);
    }
}

wefe_status_t wefe_image_from_memory(const uint8_t* data, size_t size, wefe_image** out,
                                     wefe_error** error) {
    if (out == nullptr || (data == nullptr && size != 0)) {
        return Fail(error, static_cast<int>(wefe::ErrorCode::InvalidArgument), "invalid buffer");
    }
    *out = nullptr;
    try {
        wefe::Bytes buffer(data, data + size);
        auto* handle = new wefe_image();
        handle->Image = wefe::PeImage::FromBytes(std::move(buffer));
        *out = handle;
        return WEFE_OK;
    } catch (const wefe::Error& caught) {
        return Fail(error, caught);
    } catch (const std::exception& caught) {
        return Fail(error, caught);
    }
}

wefe_status_t wefe_image_from_mapped(const uint8_t* data, size_t size, uint64_t image_base,
                                     wefe_image** out, wefe_error** error) {
    if (out == nullptr || (data == nullptr && size != 0)) {
        return Fail(error, static_cast<int>(wefe::ErrorCode::InvalidArgument), "invalid buffer");
    }
    *out = nullptr;
    try {
        wefe::Bytes buffer(data, data + size);
        auto* handle = new wefe_image();
        handle->Image = wefe::PeImage::FromMappedImage(std::move(buffer), image_base);
        *out = handle;
        return WEFE_OK;
    } catch (const wefe::Error& caught) {
        return Fail(error, caught);
    } catch (const std::exception& caught) {
        return Fail(error, caught);
    }
}

void wefe_image_free(wefe_image* image) { delete image; }

uint16_t wefe_image_machine(const wefe_image* image) {
    return image == nullptr ? 0 : static_cast<uint16_t>(image->Image.MachineType());
}

uint16_t wefe_image_subsystem(const wefe_image* image) {
    return image == nullptr ? 0 : static_cast<uint16_t>(image->Image.SubsystemType());
}

int wefe_image_kind(const wefe_image* image) {
    if (image == nullptr) {
        return WEFE_KIND_UNKNOWN;
    }
    switch (image->Image.Kind()) {
    case wefe::ImageKind::UserMode: return WEFE_KIND_USER_MODE;
    case wefe::ImageKind::KernelDriver: return WEFE_KIND_KERNEL_DRIVER;
    case wefe::ImageKind::Uefi: return WEFE_KIND_UEFI;
    case wefe::ImageKind::Native: return WEFE_KIND_NATIVE;
    case wefe::ImageKind::Boot: return WEFE_KIND_BOOT;
    default: return WEFE_KIND_UNKNOWN;
    }
}

uint64_t wefe_image_base(const wefe_image* image) {
    return image == nullptr ? 0 : image->Image.ImageBase();
}

uint32_t wefe_image_entry_point(const wefe_image* image) {
    return image == nullptr ? 0 : image->Image.EntryPoint();
}

uint32_t wefe_image_section_alignment(const wefe_image* image) {
    return image == nullptr ? 0 : image->Image.SectionAlignment();
}

uint32_t wefe_image_file_alignment(const wefe_image* image) {
    return image == nullptr ? 0 : image->Image.FileAlignment();
}

uint32_t wefe_image_size_of_image(const wefe_image* image) {
    return image == nullptr ? 0 : image->Image.SizeOfImage();
}

uint32_t wefe_image_size_of_headers(const wefe_image* image) {
    return image == nullptr ? 0 : image->Image.SizeOfHeaders();
}

uint32_t wefe_image_checksum(const wefe_image* image) {
    return image == nullptr ? 0 : image->Image.Optional().CheckSum;
}

uint32_t wefe_image_computed_checksum(const wefe_image* image) {
    if (image == nullptr) {
        return 0;
    }
    try {
        return image->Image.ComputeChecksum();
    } catch (...) {
        return 0;
    }
}

uint32_t wefe_image_timestamp(const wefe_image* image) {
    return image == nullptr ? 0 : image->Image.Coff().TimeDateStamp;
}

int wefe_image_is_dll(const wefe_image* image) {
    return image != nullptr && image->Image.IsDll() ? 1 : 0;
}

int wefe_image_is_managed(const wefe_image* image) {
    return image != nullptr && image->Image.IsManaged() ? 1 : 0;
}

size_t wefe_section_count(const wefe_image* image) {
    return image == nullptr ? 0 : image->Image.SectionCount();
}

const char* wefe_section_name(const wefe_image* image, size_t index) {
    if (image == nullptr || index >= image->Image.SectionCount()) {
        return "";
    }
    return image->Image.Sections()[index].Name().c_str();
}

uint32_t wefe_section_virtual_address(const wefe_image* image, size_t index) {
    if (image == nullptr || index >= image->Image.SectionCount()) {
        return 0;
    }
    return image->Image.Sections()[index].VirtualAddress();
}

uint32_t wefe_section_virtual_size(const wefe_image* image, size_t index) {
    if (image == nullptr || index >= image->Image.SectionCount()) {
        return 0;
    }
    return image->Image.Sections()[index].VirtualSize();
}

uint32_t wefe_section_raw_size(const wefe_image* image, size_t index) {
    if (image == nullptr || index >= image->Image.SectionCount()) {
        return 0;
    }
    return image->Image.Sections()[index].SizeOfRawData();
}

uint32_t wefe_section_raw_offset(const wefe_image* image, size_t index) {
    if (image == nullptr || index >= image->Image.SectionCount()) {
        return 0;
    }
    return image->Image.Sections()[index].PointerToRawData();
}

uint32_t wefe_section_characteristics(const wefe_image* image, size_t index) {
    if (image == nullptr || index >= image->Image.SectionCount()) {
        return 0;
    }
    return wefe::Raw(image->Image.Sections()[index].Characteristics());
}

const uint8_t* wefe_section_data(const wefe_image* image, size_t index, size_t* size) {
    if (size != nullptr) {
        *size = 0;
    }
    if (image == nullptr || index >= image->Image.SectionCount()) {
        return nullptr;
    }
    const wefe::Bytes& data = image->Image.Sections()[index].Data();
    if (size != nullptr) {
        *size = data.size();
    }
    return data.data();
}

size_t wefe_export_count(const wefe_image* image) {
    if (image == nullptr) {
        return 0;
    }
    try {
        return image->Image.ExportDirectory().Count();
    } catch (...) {
        return 0;
    }
}

wefe_status_t wefe_export_at(const wefe_image* image, size_t index, const char** name,
                             uint32_t* ordinal, uint32_t* address, int* is_forwarder,
                             const char** forwarder) {
    if (image == nullptr) {
        return WEFE_ERROR;
    }
    const wefe::Exports& exports = image->Image.ExportDirectory();
    if (index >= exports.Count()) {
        return WEFE_ERROR;
    }
    const wefe::ExportSymbol& symbol = exports.Symbols()[index];
    if (name != nullptr) {
        *name = symbol.Name.c_str();
    }
    if (ordinal != nullptr) {
        *ordinal = symbol.Ordinal;
    }
    if (address != nullptr) {
        *address = symbol.Address;
    }
    if (is_forwarder != nullptr) {
        *is_forwarder = symbol.Forwarder ? 1 : 0;
    }
    if (forwarder != nullptr) {
        *forwarder = symbol.ForwarderName.c_str();
    }
    return WEFE_OK;
}

size_t wefe_import_library_count(const wefe_image* image) {
    if (image == nullptr) {
        return 0;
    }
    try {
        return image->Image.ImportDirectory().LibraryCount();
    } catch (...) {
        return 0;
    }
}

const char* wefe_import_library_name(const wefe_image* image, size_t index) {
    if (image == nullptr) {
        return "";
    }
    const wefe::Imports& imports = image->Image.ImportDirectory();
    if (index >= imports.LibraryCount()) {
        return "";
    }
    return imports.Libraries()[index].Name.c_str();
}

size_t wefe_import_symbol_count(const wefe_image* image, size_t library_index) {
    if (image == nullptr) {
        return 0;
    }
    const wefe::Imports& imports = image->Image.ImportDirectory();
    if (library_index >= imports.LibraryCount()) {
        return 0;
    }
    return imports.Libraries()[library_index].Symbols.size();
}

wefe_status_t wefe_import_symbol_at(const wefe_image* image, size_t library_index, size_t symbol_index,
                                    const char** name, uint16_t* ordinal, uint16_t* hint,
                                    int* by_ordinal, uint32_t* iat_rva) {
    if (image == nullptr) {
        return WEFE_ERROR;
    }
    const wefe::Imports& imports = image->Image.ImportDirectory();
    if (library_index >= imports.LibraryCount()) {
        return WEFE_ERROR;
    }
    const wefe::ImportLibrary& library = imports.Libraries()[library_index];
    if (symbol_index >= library.Symbols.size()) {
        return WEFE_ERROR;
    }
    const wefe::ImportSymbol& symbol = library.Symbols[symbol_index];
    if (name != nullptr) {
        *name = symbol.Name.c_str();
    }
    if (ordinal != nullptr) {
        *ordinal = symbol.Ordinal;
    }
    if (hint != nullptr) {
        *hint = symbol.Hint;
    }
    if (by_ordinal != nullptr) {
        *by_ordinal = symbol.ByOrdinal ? 1 : 0;
    }
    if (iat_rva != nullptr) {
        *iat_rva = symbol.IatRva;
    }
    return WEFE_OK;
}

size_t wefe_relocation_count(const wefe_image* image) {
    if (image == nullptr) {
        return 0;
    }
    try {
        return image->Image.RelocationDirectory().Count();
    } catch (...) {
        return 0;
    }
}

wefe_status_t wefe_relocation_at(const wefe_image* image, size_t index, uint32_t* address,
                                 uint8_t* type) {
    if (image == nullptr) {
        return WEFE_ERROR;
    }
    const wefe::Relocations& relocations = image->Image.RelocationDirectory();
    if (index >= relocations.Count()) {
        return WEFE_ERROR;
    }
    const wefe::RelocationEntry& entry = relocations.Entries()[index];
    if (address != nullptr) {
        *address = entry.Address;
    }
    if (type != nullptr) {
        *type = static_cast<uint8_t>(entry.Type);
    }
    return WEFE_OK;
}

size_t wefe_resource_count(const wefe_image* image) {
    if (image == nullptr) {
        return 0;
    }
    try {
        const_cast<wefe_image*>(image)->ResourcePaths.clear();
        const wefe::Resources& resources = image->Image.ResourceDirectory();
        std::size_t count = 0;
        resources.Enumerate([&count](const auto&, const wefe::ResourceDataEntry&) { ++count; });
        return count;
    } catch (...) {
        return 0;
    }
}

wefe_status_t wefe_resource_at(const wefe_image* image, size_t index, const char** type,
                               const char** name, uint32_t* language, size_t* size) {
    if (image == nullptr) {
        return WEFE_ERROR;
    }
    auto* mutable_image = const_cast<wefe_image*>(image);
    const wefe::Resources& resources = image->Image.ResourceDirectory();

    std::size_t current = 0;
    std::vector<wefe::ResourceIdentifier> found;
    bool matched = false;
    resources.Enumerate([&](const std::vector<wefe::ResourceIdentifier>& path,
                           const wefe::ResourceDataEntry& entry) {
        if (current++ != index || matched) {
            return;
        }
        found = path;
        if (size != nullptr) {
            *size = entry.Size;
        }
        matched = true;
    });

    if (!matched || found.size() < 3) {
        return WEFE_ERROR;
    }
    mutable_image->ResourcePaths.push_back(found);
    const std::vector<wefe::ResourceIdentifier>& stored = mutable_image->ResourcePaths.back();
    mutable_image->Strings.push_back(ResourceIdToString(stored[0]));
    mutable_image->Strings.push_back(ResourceIdToString(stored[1]));
    if (type != nullptr) {
        *type = mutable_image->Strings[mutable_image->Strings.size() - 2].c_str();
    }
    if (name != nullptr) {
        *name = mutable_image->Strings[mutable_image->Strings.size() - 1].c_str();
    }
    if (language != nullptr) {
        *language = stored[2].Id;
    }
    return WEFE_OK;
}

int wefe_has_tls(const wefe_image* image) {
    if (image == nullptr) {
        return 0;
    }
    try {
        return image->Image.Tls().Present() ? 1 : 0;
    } catch (...) {
        return 0;
    }
}

size_t wefe_tls_callback_count(const wefe_image* image) {
    if (image == nullptr) {
        return 0;
    }
    return image->Image.Tls().Callbacks().size();
}

uint32_t wefe_tls_callback_at(const wefe_image* image, size_t index) {
    if (image == nullptr || index >= image->Image.Tls().Callbacks().size()) {
        return 0;
    }
    return image->Image.Tls().Callbacks()[index];
}

size_t wefe_debug_entry_count(const wefe_image* image) {
    if (image == nullptr) {
        return 0;
    }
    try {
        return image->Image.Debug().Count();
    } catch (...) {
        return 0;
    }
}

wefe_status_t wefe_debug_entry_at(const wefe_image* image, size_t index, uint32_t* type,
                                  const char** pdb_path, uint32_t* size) {
    if (image == nullptr) {
        return WEFE_ERROR;
    }
    const wefe::DebugDirectory& debug = image->Image.Debug();
    if (index >= debug.Count()) {
        return WEFE_ERROR;
    }
    const wefe::DebugEntry& entry = debug.Entries()[index];
    if (type != nullptr) {
        *type = static_cast<uint32_t>(entry.Type);
    }
    if (pdb_path != nullptr) {
        *pdb_path = entry.PdbPath.c_str();
    }
    if (size != nullptr) {
        *size = entry.SizeOfData;
    }
    return WEFE_OK;
}

wefe_status_t wefe_add_debug_entry(wefe_image* image, uint32_t type, const uint8_t* data,
                                   size_t size, wefe_error** error) {
    if (image == nullptr || (data == nullptr && size != 0)) {
        return Fail(error, static_cast<int>(wefe::ErrorCode::InvalidArgument), "invalid argument");
    }
    try {
        wefe::DebugEntry entry;
        entry.Type = static_cast<wefe::DebugType>(type);
        if (size != 0) {
            entry.RawData.assign(data, data + size);
        }
        entry.SizeOfData = static_cast<uint32_t>(entry.RawData.size());
        image->Image.Debug().Add(std::move(entry));
        image->Image.MarkModified();
        return WEFE_OK;
    } catch (const wefe::Error& caught) {
        return Fail(error, caught);
    } catch (const std::exception& caught) {
        return Fail(error, caught);
    }
}

wefe_status_t wefe_remove_debug_entry(wefe_image* image, size_t index, int* removed,
                                      wefe_error** error) {
    if (image == nullptr) {
        return Fail(error, static_cast<int>(wefe::ErrorCode::InvalidArgument), "image is required");
    }
    try {
        const bool result = image->Image.Debug().Remove(index);
        if (result) {
            image->Image.MarkModified();
        }
        if (removed != nullptr) {
            *removed = result ? 1 : 0;
        }
        return WEFE_OK;
    } catch (const wefe::Error& caught) {
        return Fail(error, caught);
    }
}

wefe_status_t wefe_set_pdb_path(wefe_image* image, const char* path, const uint8_t* guid,
                                size_t guid_size, uint32_t age, wefe_error** error) {
    if (image == nullptr || path == nullptr) {
        return Fail(error, static_cast<int>(wefe::ErrorCode::InvalidArgument), "image and path are required");
    }
    try {
        wefe::Bytes guidBytes;
        if (guid != nullptr && guid_size != 0) {
            guidBytes.assign(guid, guid + guid_size);
        }
        image->Image.Debug().SetPdbPath(path, std::move(guidBytes), age);
        image->Image.MarkModified();
        return WEFE_OK;
    } catch (const wefe::Error& caught) {
        return Fail(error, caught);
    }
}

int wefe_has_load_config(const wefe_image* image) {
    if (image == nullptr) {
        return 0;
    }
    try {
        return image->Image.LoadConfig().Present() ? 1 : 0;
    } catch (...) {
        return 0;
    }
}

uint32_t wefe_load_config_structure_size(const wefe_image* image) {
    if (image == nullptr) {
        return 0;
    }
    return image->Image.LoadConfig().StructureSize();
}

const uint8_t* wefe_load_config_trailing(const wefe_image* image, size_t* size) {
    if (size != nullptr) {
        *size = 0;
    }
    if (image == nullptr) {
        return nullptr;
    }
    const wefe::Bytes& trailing = image->Image.LoadConfig().TrailingBytes();
    if (size != nullptr) {
        *size = trailing.size();
    }
    return trailing.empty() ? nullptr : trailing.data();
}

uint64_t wefe_security_cookie(const wefe_image* image) {
    if (image == nullptr) {
        return 0;
    }
    return image->Image.LoadConfig().SecurityCookie();
}

uint32_t wefe_guard_flags(const wefe_image* image) {
    if (image == nullptr) {
        return 0;
    }
    return image->Image.LoadConfig().GuardFlags();
}

int wefe_guard_cf_enabled(const wefe_image* image) {
    return image == nullptr ? 0 : (image->Image.LoadConfig().GuardCfEnabled() ? 1 : 0);
}

size_t wefe_guard_cf_function_count(const wefe_image* image) {
    if (image == nullptr) {
        return 0;
    }
    return image->Image.LoadConfig().GuardCfFunctions().size();
}

uint32_t wefe_guard_cf_function_at(const wefe_image* image, size_t index) {
    if (image == nullptr || index >= image->Image.LoadConfig().GuardCfFunctions().size()) {
        return 0;
    }
    return image->Image.LoadConfig().GuardCfFunctions()[index];
}

uint32_t wefe_guard_cf_function_flags_at(const wefe_image* image, size_t index) {
    if (image == nullptr) {
        return 0;
    }
    const wefe::LoadConfigDirectory& config = image->Image.LoadConfig();
    return index < config.GuardCfFunctionFlags().size() ? config.GuardCfFunctionFlags()[index]
                                                       : 0;
}

uint64_t wefe_guard_xfg_check_function(const wefe_image* image) {
    return image == nullptr ? 0 : image->Image.LoadConfig().GuardXfgCheckFunctionPointer();
}

uint64_t wefe_guard_xfg_dispatch_function(const wefe_image* image) {
    return image == nullptr ? 0 : image->Image.LoadConfig().GuardXfgDispatchFunctionPointer();
}

uint64_t wefe_guard_xfg_table_dispatch_function(const wefe_image* image) {
    return image == nullptr ? 0 : image->Image.LoadConfig().GuardXfgTableDispatchFunctionPointer();
}

uint64_t wefe_guard_memcpy_function(const wefe_image* image) {
    return image == nullptr ? 0 : image->Image.LoadConfig().GuardMemcpyFunctionPointer();
}

uint64_t wefe_uma_function_pointers(const wefe_image* image) {
    return image == nullptr ? 0 : image->Image.LoadConfig().UmaFunctionPointers();
}

int wefe_safe_seh_enabled(const wefe_image* image) {
    return image == nullptr ? 0 : (image->Image.LoadConfig().SafeSehEnabled() ? 1 : 0);
}

size_t wefe_runtime_function_count(const wefe_image* image) {
    if (image == nullptr) {
        return 0;
    }
    try {
        return image->Image.Exceptions().Count();
    } catch (...) {
        return 0;
    }
}

wefe_status_t wefe_runtime_function_at(const wefe_image* image, size_t index, uint32_t* begin,
                                       uint32_t* end, uint32_t* unwind) {
    if (image == nullptr) {
        return WEFE_ERROR;
    }
    const wefe::ExceptionDirectory& exceptions = image->Image.Exceptions();
    if (index >= exceptions.Count()) {
        return WEFE_ERROR;
    }
    const wefe::RuntimeFunction& function = exceptions.Functions()[index];
    if (begin != nullptr) {
        *begin = function.BeginAddress;
    }
    if (end != nullptr) {
        *end = function.EndAddress;
    }
    if (unwind != nullptr) {
        *unwind = function.UnwindInfoAddress;
    }
    return WEFE_OK;
}

size_t wefe_certificate_count(const wefe_image* image) {
    if (image == nullptr) {
        return 0;
    }
    try {
        return image->Image.CertificatesTable().Count();
    } catch (...) {
        return 0;
    }
}

wefe_status_t wefe_add_certificate(wefe_image* image, uint16_t type, const uint8_t* data,
                                   size_t size, wefe_error** error) {
    if (image == nullptr || (data == nullptr && size != 0)) {
        return Fail(error, static_cast<int>(wefe::ErrorCode::InvalidArgument), "invalid argument");
    }
    try {
        wefe::Bytes bytes;
        if (size != 0) {
            bytes.assign(data, data + size);
        }
        image->Image.CertificatesTable().Add(std::move(bytes),
                                             static_cast<wefe::CertificateType>(type));
        image->Image.MarkModified();
        return WEFE_OK;
    } catch (const wefe::Error& caught) {
        return Fail(error, caught);
    } catch (const std::exception& caught) {
        return Fail(error, caught);
    }
}

wefe_status_t wefe_remove_certificate(wefe_image* image, size_t index, int* removed,
                                      wefe_error** error) {
    if (image == nullptr) {
        return Fail(error, static_cast<int>(wefe::ErrorCode::InvalidArgument), "image is required");
    }
    try {
        const bool result = image->Image.CertificatesTable().Remove(index);
        if (result) {
            image->Image.MarkModified();
        }
        if (removed != nullptr) {
            *removed = result ? 1 : 0;
        }
        return WEFE_OK;
    } catch (const wefe::Error& caught) {
        return Fail(error, caught);
    }
}

wefe_status_t wefe_clear_certificates(wefe_image* image, wefe_error** error) {
    if (image == nullptr) {
        return Fail(error, static_cast<int>(wefe::ErrorCode::InvalidArgument), "image is required");
    }
    try {
        image->Image.CertificatesTable().Clear();
        image->Image.MarkModified();
        return WEFE_OK;
    } catch (const wefe::Error& caught) {
        return Fail(error, caught);
    }
}

wefe_status_t wefe_certificate_at(const wefe_image* image, size_t index, uint16_t* type,
                                  const uint8_t** data, size_t* size) {
    if (image == nullptr) {
        return WEFE_ERROR;
    }
    const wefe::Certificates& certificates = image->Image.CertificatesTable();
    if (index >= certificates.Count()) {
        return WEFE_ERROR;
    }
    const wefe::CertificateEntry& entry = certificates.Entries()[index];
    if (type != nullptr) {
        *type = entry.Type;
    }
    if (data != nullptr) {
        *data = entry.Data.data();
    }
    if (size != nullptr) {
        *size = entry.Data.size();
    }
    return WEFE_OK;
}

size_t wefe_delay_import_count(const wefe_image* image) {
    if (image == nullptr) {
        return 0;
    }
    try {
        return image->Image.DelayImportDirectory().Libraries().size();
    } catch (...) {
        return 0;
    }
}

const char* wefe_delay_import_name(const wefe_image* image, size_t index) {
    if (image == nullptr) {
        return "";
    }
    try {
        const wefe::DelayImports& imports = image->Image.DelayImportDirectory();
        if (index >= imports.Libraries().size()) {
            return "";
        }
        return imports.Libraries()[index].Name.c_str();
    } catch (...) {
        return "";
    }
}

size_t wefe_delay_import_symbol_count(const wefe_image* image, size_t index) {
    if (image == nullptr) {
        return 0;
    }
    try {
        const wefe::DelayImports& imports = image->Image.DelayImportDirectory();
        if (index >= imports.Libraries().size()) {
            return 0;
        }
        return imports.Libraries()[index].Symbols.size();
    } catch (...) {
        return 0;
    }
}

size_t wefe_bound_import_count(const wefe_image* image) {
    if (image == nullptr) {
        return 0;
    }
    try {
        return image->Image.BoundImportDirectory().Descriptors().size();
    } catch (...) {
        return 0;
    }
}

wefe_status_t wefe_bound_import_at(const wefe_image* image, size_t index, const char** module,
                                  uint32_t* timestamp, uint16_t* forwarder_count) {
    if (image == nullptr) {
        return WEFE_ERROR;
    }
    try {
        const wefe::BoundImports& bound = image->Image.BoundImportDirectory();
        if (index >= bound.Descriptors().size()) {
            return WEFE_ERROR;
        }
        const wefe::BoundImportDescriptor& descriptor = bound.Descriptors()[index];
        if (module != nullptr) {
            *module = descriptor.ModuleName.c_str();
        }
        if (timestamp != nullptr) {
            *timestamp = descriptor.TimeDateStamp;
        }
        if (forwarder_count != nullptr) {
            *forwarder_count = descriptor.ForwarderRefs;
        }
        return WEFE_OK;
    } catch (...) {
        return WEFE_ERROR;
    }
}

const char* wefe_clr_version(const wefe_image* image) {
    if (image == nullptr) {
        return "";
    }
    return image->Image.Clr().MetadataVersion().c_str();
}

const char* wefe_clr_module_name(const wefe_image* image) {
    if (image == nullptr) {
        return "";
    }
    return image->Image.Clr().ModuleName().c_str();
}

const uint8_t* wefe_clr_metadata(const wefe_image* image, size_t* size) {
    if (size != nullptr) {
        *size = 0;
    }
    if (image == nullptr) {
        return nullptr;
    }
    const wefe::Bytes& metadata = image->Image.Clr().Metadata();
    if (size != nullptr) {
        *size = metadata.size();
    }
    return metadata.empty() ? nullptr : metadata.data();
}

size_t wefe_clr_stream_count(const wefe_image* image) {
    return image == nullptr ? 0 : image->Image.Clr().Streams().size();
}

wefe_status_t wefe_clr_stream_at(const wefe_image* image, size_t index, const char** name,
                                 uint32_t* offset, uint32_t* size) {
    if (image == nullptr) {
        return WEFE_ERROR;
    }
    const wefe::ClrRuntime& clr = image->Image.Clr();
    if (index >= clr.Streams().size()) {
        return WEFE_ERROR;
    }
    const wefe::ClrStream& stream = clr.Streams()[index];
    if (name != nullptr) {
        *name = stream.Name.c_str();
    }
    if (offset != nullptr) {
        *offset = stream.Offset;
    }
    if (size != nullptr) {
        *size = stream.Size;
    }
    return WEFE_OK;
}

uint32_t wefe_clr_table_row_count(const wefe_image* image, uint8_t table) {
    if (image == nullptr) {
        return 0;
    }
    return image->Image.Clr().RowCount(table);
}

wefe_status_t wefe_clr_table_cell(const wefe_image* image, uint8_t table, uint32_t row,
                                  uint32_t column, uint32_t* value) {
    if (image == nullptr || value == nullptr) {
        return WEFE_ERROR;
    }
    const wefe::ClrTable* decoded = image->Image.Clr().FindTable(table);
    if (decoded == nullptr || row >= decoded->Rows.size() ||
        column >= decoded->Rows[row].size()) {
        return WEFE_ERROR;
    }
    *value = decoded->Rows[row][column];
    return WEFE_OK;
}

wefe_status_t wefe_clr_set_module_name(wefe_image* image, const char* name, wefe_error** error) {
    if (image == nullptr || name == nullptr) {
        return Fail(error, static_cast<int>(wefe::ErrorCode::InvalidArgument),
                    "image and name are required");
    }
    try {
        if (!image->Image.Clr().SetModuleName(name)) {
            return Fail(error, static_cast<int>(wefe::ErrorCode::InvalidState),
                        "image has no module metadata row to rename");
        }
        return WEFE_OK;
    } catch (const std::exception& exception) {
        return Fail(error, exception);
    }
}

wefe_status_t wefe_clr_serialize_metadata(const wefe_image* image, uint8_t** data, size_t* size,
                                          wefe_error** error) {
    if (image == nullptr || data == nullptr || size == nullptr) {
        return Fail(error, static_cast<int>(wefe::ErrorCode::InvalidArgument), "invalid argument");
    }
    *data = nullptr;
    *size = 0;
    try {
        const wefe::Bytes metadata = image->Image.Clr().SerializeMetadata();
        auto* buffer = new (std::nothrow) uint8_t[metadata.size()];
        if (buffer == nullptr) {
            return Fail(error, static_cast<int>(wefe::ErrorCode::LimitExceeded), "out of memory");
        }
        if (!metadata.empty()) {
            std::memcpy(buffer, metadata.data(), metadata.size());
        }
        *data = buffer;
        *size = metadata.size();
        return WEFE_OK;
    } catch (const std::exception& exception) {
        return Fail(error, exception);
    }
}

namespace {

wefe_status_t RunPInvokeAudit(const wefe_image* image, const char* const* search_directories,
                              size_t search_directory_count, int target_architecture,
                              wefe_pinvoke_report** out, wefe_error** error) {
    if (image == nullptr || out == nullptr) {
        return Fail(error, static_cast<int>(wefe::ErrorCode::InvalidArgument),
                    "image and output are required");
    }
    *out = nullptr;
    if (search_directory_count != 0 && search_directories == nullptr) {
        return Fail(error, static_cast<int>(wefe::ErrorCode::InvalidArgument),
                    "search directory array is null");
    }
    try {
        wefe::PInvokeAuditOptions options;
        for (size_t index = 0; index < search_directory_count; ++index) {
            if (search_directories[index] != nullptr && search_directories[index][0] != '\0') {
                options.SearchDirectories.emplace_back(search_directories[index]);
            }
        }
        switch (target_architecture) {
            case 0: options.TargetArchitectureOverride = wefe::PInvokeTargetArch::AnyCpu; break;
            case 1: options.TargetArchitectureOverride = wefe::PInvokeTargetArch::X86; break;
            case 2: options.TargetArchitectureOverride = wefe::PInvokeTargetArch::X64; break;
            case 3: options.TargetArchitectureOverride = wefe::PInvokeTargetArch::Arm64; break;
            case 4: options.TargetArchitectureOverride = wefe::PInvokeTargetArch::Unknown; break;
            default: break;
        }
        const wefe::PInvokeReport result = wefe::AuditPInvokes(image->Image, options);
        auto* report = new (std::nothrow) wefe_pinvoke_report();
        if (report == nullptr) {
            return Fail(error, static_cast<int>(wefe::ErrorCode::LimitExceeded), "out of memory");
        }
        report->Report = result;
        *out = report;
        return WEFE_OK;
    } catch (const std::exception& exception) {
        return Fail(error, exception);
    }
}

} // namespace

wefe_status_t wefe_pinvoke_audit(const wefe_image* image, const char* const* search_directories,
                                 size_t search_directory_count, wefe_pinvoke_report** out,
                                 wefe_error** error) {
    return RunPInvokeAudit(image, search_directories, search_directory_count, -1, out, error);
}

wefe_status_t wefe_pinvoke_audit_ex(const wefe_image* image,
                                    const char* const* search_directories,
                                    size_t search_directory_count, int target_architecture,
                                    wefe_pinvoke_report** out, wefe_error** error) {
    return RunPInvokeAudit(image, search_directories, search_directory_count, target_architecture,
                           out, error);
}

size_t wefe_pinvoke_binding_count(const wefe_pinvoke_report* report) {
    return report == nullptr ? 0 : report->Report.Bindings.size();
}

wefe_status_t wefe_pinvoke_binding_at(const wefe_pinvoke_report* report, size_t index,
                                      wefe_pinvoke_binding* out) {
    if (report == nullptr || out == nullptr || index >= report->Report.Bindings.size()) {
        return WEFE_ERROR;
    }
    const wefe::PInvokeBinding& binding = report->Report.Bindings[index];
    const wefe::PInvokeDeclaration& declaration = binding.Declaration;
    std::memset(out, 0, sizeof(*out));
    CopyText(out->managed_type, sizeof(out->managed_type), declaration.ManagedType);
    CopyText(out->managed_method, sizeof(out->managed_method), declaration.ManagedMethod);
    CopyText(out->module, sizeof(out->module), declaration.Module);
    CopyText(out->entry_point, sizeof(out->entry_point), declaration.EntryPoint);
    CopyText(out->resolved_export, sizeof(out->resolved_export), binding.ResolvedExport);
    CopyText(out->forwarder, sizeof(out->forwarder), binding.ForwarderTarget);
    CopyText(out->note, sizeof(out->note), binding.Note);
    CopyText(out->return_type, sizeof(out->return_type), declaration.ReturnType);
    out->mapping_flags = declaration.MappingFlags;
    out->ordinal = declaration.Ordinal;
    out->parameter_count = declaration.ParameterCount;
    out->resolved = binding.Resolved ? 1 : 0;
    out->by_ordinal = declaration.ByOrdinal ? 1 : 0;
    out->forwarded = binding.Forwarded ? 1 : 0;
    out->architecture_compatible = binding.ArchitectureCompatible ? 1 : 0;
    out->signature_valid = declaration.SignatureValid ? 1 : 0;
    out->supports_last_error = declaration.SupportsLastError ? 1 : 0;
    out->no_mangle = declaration.NoMangle ? 1 : 0;
    out->calling_convention = static_cast<int>(declaration.CallingConvention);
    out->charset = static_cast<int>(declaration.CharSet);
    CopyText(out->forwarder_chain, sizeof(out->forwarder_chain), binding.ForwarderChain);
    return WEFE_OK;
}

size_t wefe_pinvoke_issue_count(const wefe_pinvoke_report* report) {
    return report == nullptr ? 0 : report->Report.Issues.size();
}

wefe_status_t wefe_pinvoke_issue_at(const wefe_pinvoke_report* report, size_t index,
                                    wefe_pinvoke_issue* out) {
    if (report == nullptr || out == nullptr || index >= report->Report.Issues.size()) {
        return WEFE_ERROR;
    }
    const wefe::PInvokeIssue& issue = report->Report.Issues[index];
    std::memset(out, 0, sizeof(*out));
    out->severity = static_cast<int>(issue.Severity);
    CopyText(out->code, sizeof(out->code), issue.Code);
    CopyText(out->message, sizeof(out->message), issue.Message);
    CopyText(out->module, sizeof(out->module), issue.Module);
    CopyText(out->managed_method, sizeof(out->managed_method), issue.ManagedMethod);
    return WEFE_OK;
}

int wefe_pinvoke_ok(const wefe_pinvoke_report* report) {
    return report != nullptr && report->Report.Ok() ? 1 : 0;
}

int wefe_pinvoke_target_architecture(const wefe_pinvoke_report* report) {
    if (report == nullptr) {
        return 4;
    }
    switch (report->Report.TargetArchitecture) {
        case wefe::PInvokeTargetArch::AnyCpu: return 0;
        case wefe::PInvokeTargetArch::X86: return 1;
        case wefe::PInvokeTargetArch::X64: return 2;
        case wefe::PInvokeTargetArch::Arm64: return 3;
        case wefe::PInvokeTargetArch::Unknown: return 4;
    }
    return 4;
}

size_t wefe_pinvoke_struct_count(const wefe_pinvoke_report* report) {
    return report == nullptr ? 0 : report->Report.Structs.size();
}

wefe_status_t wefe_pinvoke_struct_at(const wefe_pinvoke_report* report, size_t index,
                                     wefe_pinvoke_struct* out) {
    if (report == nullptr || out == nullptr || index >= report->Report.Structs.size()) {
        return WEFE_ERROR;
    }
    const wefe::PInvokeStructLayout& layout = report->Report.Structs[index];
    std::memset(out, 0, sizeof(*out));
    CopyText(out->name, sizeof(out->name), layout.Name);
    out->size = layout.Size;
    out->declared_size = layout.DeclaredSize;
    out->pack = layout.Pack;
    out->explicit_layout = layout.Explicit ? 1 : 0;
    out->blittable = layout.Blittable ? 1 : 0;
    out->pointer_size_dependent = layout.PointerSizeDependent ? 1 : 0;
    out->field_count = layout.Fields.size();
    return WEFE_OK;
}

wefe_status_t wefe_pinvoke_struct_field_at(const wefe_pinvoke_report* report,
                                           size_t struct_index, size_t field_index,
                                           wefe_pinvoke_struct_field* out) {
    if (report == nullptr || out == nullptr || struct_index >= report->Report.Structs.size()) {
        return WEFE_ERROR;
    }
    const wefe::PInvokeStructLayout& layout = report->Report.Structs[struct_index];
    if (field_index >= layout.Fields.size()) {
        return WEFE_ERROR;
    }
    const wefe::PInvokeStructField& field = layout.Fields[field_index];
    std::memset(out, 0, sizeof(*out));
    CopyText(out->name, sizeof(out->name), field.Name);
    CopyText(out->type, sizeof(out->type), field.Type);
    out->offset = field.Offset;
    out->size = field.Size;
    out->blittable = field.Blittable ? 1 : 0;
    out->size_known = field.SizeKnown ? 1 : 0;
    return WEFE_OK;
}

size_t wefe_pinvoke_default_search_directories(int target_architecture, char (*out)[1024],
                                               size_t capacity) {
    wefe::PInvokeTargetArch target = wefe::PInvokeTargetArch::AnyCpu;
    switch (target_architecture) {
        case 1: target = wefe::PInvokeTargetArch::X86; break;
        case 2: target = wefe::PInvokeTargetArch::X64; break;
        case 3: target = wefe::PInvokeTargetArch::Arm64; break;
        case 4: target = wefe::PInvokeTargetArch::Unknown; break;
        default: break;
    }
    const std::vector<std::filesystem::path> directories =
        wefe::DefaultNativeSearchDirectories(target);
    size_t written = 0;
    for (const std::filesystem::path& directory : directories) {
        if (out == nullptr || written >= capacity) {
            break;
        }
        std::snprintf(out[written], 1024, "%s", directory.string().c_str());
        ++written;
    }
    return written;
}

void wefe_pinvoke_report_free(wefe_pinvoke_report* report) { delete report; }

void wefe_authenticode_result_init(wefe_authenticode_result* result) {
    if (result == nullptr) {
        return;
    }
    std::memset(result, 0, sizeof(*result));
}

wefe_status_t wefe_verify_authenticode(const wefe_image* image, const uint8_t* root_der,
                                       size_t root_size, wefe_authenticode_result* result,
                                       wefe_error** error) {
    if (image == nullptr || result == nullptr) {
        return Fail(error, static_cast<int>(wefe::ErrorCode::InvalidArgument), "invalid argument");
    }
    wefe_authenticode_result_init(result);
    try {
        wefe::AuthenticodeVerifyOptions options;
        if (root_der != nullptr && root_size > 0) {
            options.TrustedRoots.emplace_back(root_der, root_der + root_size);
        }
        const wefe::AuthenticodeVerification verification =
            wefe::VerifyAuthenticode(image->Image, options);
        result->signed_image = verification.Signed ? 1 : 0;
        result->digest_matches = verification.DigestMatches ? 1 : 0;
        result->signature_verified = verification.SignatureVerified ? 1 : 0;
        result->chain_verified = verification.ChainVerified ? 1 : 0;
        result->root_self_signed = verification.RootSelfSigned ? 1 : 0;
        result->root_trusted = verification.RootTrusted ? 1 : 0;
        result->timestamp_present = verification.TimestampPresent ? 1 : 0;
        result->digest_algorithm =
            verification.Algorithm == wefe::DigestAlgorithm::Sha256 ? 0 : 1;
        result->chain_length = verification.Chain.size();
        std::snprintf(result->signer_subject, sizeof(result->signer_subject), "%s",
                      verification.SignerSubject.c_str());
        std::snprintf(result->issuer_subject, sizeof(result->issuer_subject), "%s",
                      verification.IssuerSubject.c_str());
        std::snprintf(result->reason, sizeof(result->reason), "%s", verification.Reason.c_str());
        return WEFE_OK;
    } catch (const std::exception& exception) {
        return Fail(error, exception);
    }
}

int wefe_verify_signature_digest(const wefe_image* image) {
    if (image == nullptr) {
        return 0;
    }
    try {
        return wefe::VerifyAuthenticodeDigest(image->Image) ? 1 : 0;
    } catch (...) {
        return 0;
    }
}

wefe_status_t wefe_add_section(wefe_image* image, const char* name, const uint8_t* data, size_t size,
                               uint32_t characteristics, size_t* section_index, wefe_error** error) {
    if (image == nullptr || name == nullptr) {
        return Fail(error, static_cast<int>(wefe::ErrorCode::InvalidArgument), "image and name are required");
    }
    try {
        wefe::Bytes buffer;
        if (data != nullptr && size > 0) {
            buffer.assign(data, data + size);
        }
        wefe::Section section(name, static_cast<wefe::SectionCharacteristics>(characteristics));
        section.SetData(std::move(buffer));
        wefe::Section& added = image->Image.AddSection(std::move(section));
        if (section_index != nullptr) {
            for (size_t index = 0; index < image->Image.SectionCount(); ++index) {
                if (&image->Image.Sections()[index] == &added) {
                    *section_index = index;
                    break;
                }
            }
        }
        return WEFE_OK;
    } catch (const wefe::Error& caught) {
        return Fail(error, caught);
    } catch (const std::exception& caught) {
        return Fail(error, caught);
    }
}

wefe_status_t wefe_remove_section(wefe_image* image, const char* name, int* removed,
                                  wefe_error** error) {
    if (image == nullptr || name == nullptr) {
        return Fail(error, static_cast<int>(wefe::ErrorCode::InvalidArgument), "image and name are required");
    }
    try {
        const bool result = image->Image.RemoveSection(name);
        if (removed != nullptr) {
            *removed = result ? 1 : 0;
        }
        return WEFE_OK;
    } catch (const wefe::Error& caught) {
        return Fail(error, caught);
    }
}

wefe_status_t wefe_rename_section(wefe_image* image, const char* from, const char* to,
                                  wefe_error** error) {
    if (image == nullptr || from == nullptr || to == nullptr) {
        return Fail(error, static_cast<int>(wefe::ErrorCode::InvalidArgument), "invalid argument");
    }
    try {
        return image->Image.RenameSection(from, to) ? WEFE_OK : WEFE_ERROR;
    } catch (const wefe::Error& caught) {
        return Fail(error, caught);
    }
}

wefe_status_t wefe_set_entry_point(wefe_image* image, uint32_t rva, wefe_error** error) {
    if (image == nullptr) {
        return Fail(error, static_cast<int>(wefe::ErrorCode::InvalidArgument), "image is required");
    }
    try {
        image->Image.SetEntryPoint(rva);
        return WEFE_OK;
    } catch (const wefe::Error& caught) {
        return Fail(error, caught);
    }
}

wefe_status_t wefe_patch_bytes(wefe_image* image, uint32_t rva, const uint8_t* data, size_t size,
                               wefe_error** error) {
    if (image == nullptr || (data == nullptr && size != 0)) {
        return Fail(error, static_cast<int>(wefe::ErrorCode::InvalidArgument), "invalid argument");
    }
    try {
        image->Image.PatchBytes(rva, wefe::ByteView(data, size));
        return WEFE_OK;
    } catch (const wefe::Error& caught) {
        return Fail(error, caught);
    }
}

wefe_status_t wefe_add_export(wefe_image* image, const char* name, uint32_t rva, wefe_error** error) {
    if (image == nullptr || name == nullptr) {
        return Fail(error, static_cast<int>(wefe::ErrorCode::InvalidArgument), "invalid argument");
    }
    try {
        image->Image.AddExport(name, rva);
        return WEFE_OK;
    } catch (const wefe::Error& caught) {
        return Fail(error, caught);
    }
}

wefe_status_t wefe_add_forwarded_export(wefe_image* image, const char* name, const char* forwarder,
                                        wefe_error** error) {
    if (image == nullptr || name == nullptr || forwarder == nullptr) {
        return Fail(error, static_cast<int>(wefe::ErrorCode::InvalidArgument), "invalid argument");
    }
    try {
        image->Image.AddForwardedExport(name, forwarder);
        return WEFE_OK;
    } catch (const wefe::Error& caught) {
        return Fail(error, caught);
    }
}

wefe_status_t wefe_add_import(wefe_image* image, const char* library, const char* symbol,
                              uint16_t hint, uint32_t* iat_rva, wefe_error** error) {
    if (image == nullptr || library == nullptr || symbol == nullptr) {
        return Fail(error, static_cast<int>(wefe::ErrorCode::InvalidArgument), "invalid argument");
    }
    try {
        const wefe::Rva rva = image->Image.AddImport(library, symbol, hint);
        if (iat_rva != nullptr) {
            *iat_rva = rva;
        }
        return WEFE_OK;
    } catch (const wefe::Error& caught) {
        return Fail(error, caught);
    }
}

wefe_status_t wefe_add_import_ordinal(wefe_image* image, const char* library, uint16_t ordinal,
                                      uint32_t* iat_rva, wefe_error** error) {
    if (image == nullptr || library == nullptr) {
        return Fail(error, static_cast<int>(wefe::ErrorCode::InvalidArgument), "invalid argument");
    }
    try {
        const wefe::Rva rva = image->Image.AddImportOrdinal(library, ordinal);
        if (iat_rva != nullptr) {
            *iat_rva = rva;
        }
        return WEFE_OK;
    } catch (const wefe::Error& caught) {
        return Fail(error, caught);
    }
}

wefe_status_t wefe_add_delay_import(wefe_image* image, const char* library, const char* symbol,
                                    uint16_t hint, uint32_t* iat_rva, wefe_error** error) {
    if (image == nullptr || library == nullptr || symbol == nullptr) {
        return Fail(error, static_cast<int>(wefe::ErrorCode::InvalidArgument), "invalid argument");
    }
    try {
        const wefe::Rva rva = image->Image.AddDelayImport(library, symbol, hint);
        if (iat_rva != nullptr) {
            *iat_rva = rva;
        }
        return WEFE_OK;
    } catch (const wefe::Error& caught) {
        return Fail(error, caught);
    }
}

wefe_status_t wefe_add_relocation(wefe_image* image, uint32_t rva, uint8_t type, wefe_error** error) {
    if (image == nullptr) {
        return Fail(error, static_cast<int>(wefe::ErrorCode::InvalidArgument), "image is required");
    }
    try {
        image->Image.AddRelocation(rva, static_cast<wefe::RelocationType>(type));
        return WEFE_OK;
    } catch (const wefe::Error& caught) {
        return Fail(error, caught);
    }
}

wefe_status_t wefe_add_resource(wefe_image* image, uint32_t type, uint32_t name, uint32_t language,
                                const uint8_t* data, size_t size, wefe_error** error) {
    if (image == nullptr || (data == nullptr && size != 0)) {
        return Fail(error, static_cast<int>(wefe::ErrorCode::InvalidArgument), "invalid argument");
    }
    try {
        wefe::Bytes buffer;
        if (data != nullptr && size > 0) {
            buffer.assign(data, data + size);
        }
        image->Image.AddResource(static_cast<wefe::ResourceType>(type), name, language,
                                 std::move(buffer));
        return WEFE_OK;
    } catch (const wefe::Error& caught) {
        return Fail(error, caught);
    }
}

wefe_status_t wefe_add_resource_named(wefe_image* image, const char* type, const char* name,
                                      uint32_t language, const uint8_t* data, size_t size,
                                      wefe_error** error) {
    if (image == nullptr || type == nullptr || name == nullptr ||
        (data == nullptr && size != 0)) {
        return Fail(error, static_cast<int>(wefe::ErrorCode::InvalidArgument), "invalid argument");
    }
    try {
        wefe::Bytes buffer;
        if (data != nullptr && size > 0) {
            buffer.assign(data, data + size);
        }
        image->Image.AddResource(wefe::ResourceIdentifier::FromName(type),
                                 wefe::ResourceIdentifier::FromName(name), language,
                                 std::move(buffer));
        return WEFE_OK;
    } catch (const wefe::Error& caught) {
        return Fail(error, caught);
    }
}

wefe_status_t wefe_add_tls_callback(wefe_image* image, uint32_t rva, wefe_error** error) {
    if (image == nullptr) {
        return Fail(error, static_cast<int>(wefe::ErrorCode::InvalidArgument), "image is required");
    }
    try {
        image->Image.AddTlsCallback(rva);
        return WEFE_OK;
    } catch (const wefe::Error& caught) {
        return Fail(error, caught);
    }
}

wefe_status_t wefe_add_guard_cf_function(wefe_image* image, uint32_t rva, wefe_error** error) {
    if (image == nullptr) {
        return Fail(error, static_cast<int>(wefe::ErrorCode::InvalidArgument), "image is required");
    }
    try {
        image->Image.LoadConfig().AddGuardCfFunction(rva);
        image->Image.MarkModified();
        return WEFE_OK;
    } catch (const wefe::Error& caught) {
        return Fail(error, caught);
    }
}

wefe_status_t wefe_remove_guard_cf_function(wefe_image* image, uint32_t rva, int* removed,
                                            wefe_error** error) {
    if (image == nullptr) {
        return Fail(error, static_cast<int>(wefe::ErrorCode::InvalidArgument), "image is required");
    }
    try {
        const bool result = image->Image.LoadConfig().RemoveGuardCfFunction(rva);
        if (result) {
            image->Image.MarkModified();
        }
        if (removed != nullptr) {
            *removed = result ? 1 : 0;
        }
        return WEFE_OK;
    } catch (const wefe::Error& caught) {
        return Fail(error, caught);
    }
}

wefe_status_t wefe_set_guard_cf_function_flags(wefe_image* image, uint32_t rva, uint32_t flags,
                                               wefe_error** error) {
    if (image == nullptr) {
        return Fail(error, static_cast<int>(wefe::ErrorCode::InvalidArgument), "image is required");
    }
    try {
        image->Image.LoadConfig().SetGuardCfFunctionFlags(rva, flags);
        image->Image.MarkModified();
        return WEFE_OK;
    } catch (const wefe::Error& caught) {
        return Fail(error, caught);
    }
}

wefe_status_t wefe_remove_tls_callback(wefe_image* image, uint32_t rva, int* removed,
                                       wefe_error** error) {
    if (image == nullptr) {
        return Fail(error, static_cast<int>(wefe::ErrorCode::InvalidArgument), "image is required");
    }
    try {
        const bool result = image->Image.Tls().RemoveCallback(rva);
        if (result) {
            image->Image.MarkModified();
        }
        if (removed != nullptr) {
            *removed = result ? 1 : 0;
        }
        return WEFE_OK;
    } catch (const wefe::Error& caught) {
        return Fail(error, caught);
    }
}

wefe_status_t wefe_add_bound_import(wefe_image* image, const char* module, uint32_t timestamp,
                                    wefe_error** error) {
    if (image == nullptr || module == nullptr || module[0] == '\0') {
        return Fail(error, static_cast<int>(wefe::ErrorCode::InvalidArgument),
                    "image and module name are required");
    }
    try {
        image->Image.BoundImportDirectory().Add(module, timestamp);
        image->Image.MarkModified();
        return WEFE_OK;
    } catch (const wefe::Error& caught) {
        return Fail(error, caught);
    }
}

wefe_status_t wefe_clear_bound_imports(wefe_image* image, wefe_error** error) {
    if (image == nullptr) {
        return Fail(error, static_cast<int>(wefe::ErrorCode::InvalidArgument), "image is required");
    }
    try {
        image->Image.BoundImportDirectory().Clear();
        image->Image.MarkModified();
        return WEFE_OK;
    } catch (const wefe::Error& caught) {
        return Fail(error, caught);
    }
}

wefe_status_t wefe_register_unwind(wefe_image* image, uint32_t begin, uint32_t end,
                                   wefe_error** error) {
    if (image == nullptr) {
        return Fail(error, static_cast<int>(wefe::ErrorCode::InvalidArgument), "image is required");
    }
    try {
        image->Image.Exceptions().AddLeafFunction(begin, end);
        image->Image.MarkModified();
        return WEFE_OK;
    } catch (const wefe::Error& caught) {
        return Fail(error, caught);
    }
}

void wefe_write_options_init(wefe_write_options* options) {
    if (options == nullptr) {
        return;
    }
    options->recompute_checksum = 1;
    options->preserve_overlay = 1;
    options->allow_relayout = 0;
    options->metadata_section_name = ".wefedata";
    options->preserve_dos_stub = 1;
    options->update_debug_file_offsets = 1;
    options->scrub_removed_sections = 1;
    options->timestamp = 0;
    options->section_alignment = 0;
    options->file_alignment = 0;
}

extern "C++" {
namespace {

wefe::WriteOptions ToOptions(const wefe_write_options* options) {
    wefe::WriteOptions result;
    if (options != nullptr) {
        result.RecomputeChecksum = options->recompute_checksum != 0;
        result.PreserveOverlay = options->preserve_overlay != 0;
        result.AllowRelayout = options->allow_relayout != 0;
        if (options->metadata_section_name != nullptr && options->metadata_section_name[0] != '\0') {
            result.MetadataSectionName = options->metadata_section_name;
        }
        result.PreserveDosStub = options->preserve_dos_stub != 0;
        result.UpdateDebugFileOffsets = options->update_debug_file_offsets != 0;
        result.ScrubRemovedSections = options->scrub_removed_sections != 0;
        result.Timestamp = options->timestamp;
        if (options->section_alignment != 0) {
            result.SectionAlignment = options->section_alignment;
        }
        if (options->file_alignment != 0) {
            result.FileAlignment = options->file_alignment;
        }
    }
    return result;
}

} // namespace
} // extern "C++"

wefe_status_t wefe_serialize(const wefe_image* image, const wefe_write_options* options,
                             uint8_t** data, size_t* size, wefe_error** error) {
    if (image == nullptr || data == nullptr || size == nullptr) {
        return Fail(error, static_cast<int>(wefe::ErrorCode::InvalidArgument), "invalid argument");
    }
    *data = nullptr;
    *size = 0;
    try {
        const wefe::WriteResult result = image->Image.Build(ToOptions(options));
        auto* buffer = new (std::nothrow) uint8_t[result.Data.size()];
        if (buffer == nullptr) {
            return Fail(error, static_cast<int>(wefe::ErrorCode::InternalFailure), "allocation failed");
        }
        std::memcpy(buffer, result.Data.data(), result.Data.size());
        *data = buffer;
        *size = result.Data.size();
        return WEFE_OK;
    } catch (const wefe::Error& caught) {
        return Fail(error, caught);
    } catch (const std::exception& caught) {
        return Fail(error, caught);
    }
}

wefe_status_t wefe_save(const wefe_image* image, const wefe_write_options* options, const char* path,
                        wefe_error** error) {
    if (image == nullptr || path == nullptr) {
        return Fail(error, static_cast<int>(wefe::ErrorCode::InvalidArgument), "invalid argument");
    }
    try {
        image->Image.SaveToFile(path, ToOptions(options));
        return WEFE_OK;
    } catch (const wefe::Error& caught) {
        return Fail(error, caught);
    } catch (const std::exception& caught) {
        return Fail(error, caught);
    }
}

void wefe_free_bytes(uint8_t* data) { delete[] data; }

wefe_status_t wefe_validate(const wefe_image* image, wefe_report** report, wefe_error** error) {
    if (image == nullptr || report == nullptr) {
        return Fail(error, static_cast<int>(wefe::ErrorCode::InvalidArgument), "invalid argument");
    }
    *report = nullptr;
    try {
        auto* handle = new wefe_report();
        handle->Report = image->Image.Validate();
        for (const wefe::Diagnostic& diagnostic : handle->Report.Diagnostics) {
            handle->Messages.push_back(diagnostic.ToString());
        }
        *report = handle;
        return WEFE_OK;
    } catch (const wefe::Error& caught) {
        return Fail(error, caught);
    } catch (const std::exception& caught) {
        return Fail(error, caught);
    }
}

size_t wefe_report_error_count(const wefe_report* report) {
    return report == nullptr ? 0 : report->Report.ErrorCount();
}

size_t wefe_report_warning_count(const wefe_report* report) {
    return report == nullptr ? 0 : report->Report.WarningCount();
}

size_t wefe_report_message_count(const wefe_report* report) {
    return report == nullptr ? 0 : report->Messages.size();
}

const char* wefe_report_message_at(const wefe_report* report, size_t index, int* severity) {
    if (report == nullptr || index >= report->Messages.size()) {
        return "";
    }
    if (severity != nullptr) {
        *severity = static_cast<int>(report->Report.Diagnostics[index].Level);
    }
    return report->Messages[index].c_str();
}

void wefe_report_free(wefe_report* report) { delete report; }

const char* wefe_export_module_name(const wefe_image* image) {
    if (image == nullptr) {
        return "";
    }
    return image->Image.ExportDirectory().ModuleName().c_str();
}

wefe_status_t wefe_remove_export(wefe_image* image, const char* name, int* removed,
                                 wefe_error** error) {
    if (image == nullptr || name == nullptr) {
        return Fail(error, static_cast<int>(wefe::ErrorCode::InvalidArgument), "invalid argument");
    }
    try {
        const bool result = image->Image.ExportDirectory().Remove(name);
        if (result) {
            image->Image.MarkModified();
        }
        if (removed != nullptr) {
            *removed = result ? 1 : 0;
        }
        return WEFE_OK;
    } catch (const wefe::Error& caught) {
        return Fail(error, caught);
    }
}

wefe_status_t wefe_remove_import_library(wefe_image* image, const char* name, int* removed,
                                         wefe_error** error) {
    if (image == nullptr || name == nullptr) {
        return Fail(error, static_cast<int>(wefe::ErrorCode::InvalidArgument), "invalid argument");
    }
    try {
        const bool result = image->Image.ImportDirectory().RemoveLibrary(name);
        if (result) {
            image->Image.MarkModified();
        }
        if (removed != nullptr) {
            *removed = result ? 1 : 0;
        }
        return WEFE_OK;
    } catch (const wefe::Error& caught) {
        return Fail(error, caught);
    }
}

const uint8_t* wefe_resource_data(const wefe_image* image, size_t index, size_t* size) {
    if (image == nullptr) {
        return nullptr;
    }
    const wefe::Bytes* data = nullptr;
    std::size_t current = 0;
    image->Image.ResourceDirectory().Enumerate(
        [&data, &current, index](const std::vector<wefe::ResourceIdentifier>&,
                                 const wefe::ResourceDataEntry& entry) {
            if (current++ == index) {
                data = &entry.Data;
            }
        });
    if (data == nullptr) {
        return nullptr;
    }
    if (size != nullptr) {
        *size = data->size();
    }
    return data->data();
}

wefe_status_t wefe_remove_resource(wefe_image* image, uint32_t type, uint32_t name,
                                   uint32_t language, int* removed, wefe_error** error) {
    if (image == nullptr) {
        return Fail(error, static_cast<int>(wefe::ErrorCode::InvalidArgument), "image is required");
    }
    try {
        const bool result = image->Image.ResourceDirectory().Remove(
            wefe::ResourceIdentifier::FromId(type), wefe::ResourceIdentifier::FromId(name),
            language);
        if (result) {
            image->Image.MarkModified();
        }
        if (removed != nullptr) {
            *removed = result ? 1 : 0;
        }
        return WEFE_OK;
    } catch (const wefe::Error& caught) {
        return Fail(error, caught);
    }
}

const uint8_t* wefe_tls_template(const wefe_image* image, size_t* size) {
    if (image == nullptr) {
        return nullptr;
    }
    const wefe::Bytes& data = image->Image.Tls().TemplateData();
    if (size != nullptr) {
        *size = data.size();
    }
    return data.data();
}

wefe_status_t wefe_set_tls_template(wefe_image* image, const uint8_t* data, size_t size,
                                    wefe_error** error) {
    if (image == nullptr || (data == nullptr && size != 0)) {
        return Fail(error, static_cast<int>(wefe::ErrorCode::InvalidArgument), "invalid argument");
    }
    try {
        image->Image.Tls().SetTemplateData(size == 0 ? wefe::Bytes{}
                                                     : wefe::Bytes(data, data + size));
        image->Image.MarkModified();
        return WEFE_OK;
    } catch (const wefe::Error& caught) {
        return Fail(error, caught);
    }
}

uint64_t wefe_guard_cf_check_function(const wefe_image* image) {
    return image == nullptr ? 0 : image->Image.LoadConfig().GuardCfCheckFunctionPointer();
}

uint64_t wefe_guard_cf_dispatch_function(const wefe_image* image) {
    return image == nullptr ? 0 : image->Image.LoadConfig().GuardCfDispatchFunctionPointer();
}

uint32_t wefe_guard_function_stride(const wefe_image* image) {
    return image == nullptr ? 0 : image->Image.LoadConfig().GuardFunctionTableStride();
}

size_t wefe_guard_address_taken_iat_count(const wefe_image* image) {
    return image == nullptr ? 0 : image->Image.LoadConfig().AddressTakenIatEntries().size();
}

uint32_t wefe_guard_address_taken_iat_at(const wefe_image* image, size_t index) {
    if (image == nullptr || index >= image->Image.LoadConfig().AddressTakenIatEntries().size()) {
        return 0;
    }
    return image->Image.LoadConfig().AddressTakenIatEntries()[index];
}

size_t wefe_guard_long_jump_count(const wefe_image* image) {
    return image == nullptr ? 0 : image->Image.LoadConfig().LongJumpTargets().size();
}

uint32_t wefe_guard_long_jump_at(const wefe_image* image, size_t index) {
    if (image == nullptr || index >= image->Image.LoadConfig().LongJumpTargets().size()) {
        return 0;
    }
    return image->Image.LoadConfig().LongJumpTargets()[index];
}

size_t wefe_guard_eh_continuation_count(const wefe_image* image) {
    return image == nullptr ? 0 : image->Image.LoadConfig().EhContinuations().size();
}

uint32_t wefe_guard_eh_continuation_at(const wefe_image* image, size_t index) {
    if (image == nullptr || index >= image->Image.LoadConfig().EhContinuations().size()) {
        return 0;
    }
    return image->Image.LoadConfig().EhContinuations()[index];
}

uint64_t wefe_se_handler_table(const wefe_image* image) {
    return image == nullptr ? 0 : image->Image.LoadConfig().SafeSehTable();
}

uint64_t wefe_se_handler_count(const wefe_image* image) {
    return image == nullptr ? 0 : image->Image.LoadConfig().SafeSehCount();
}

size_t wefe_safe_seh_handler_count(const wefe_image* image) {
    return image == nullptr ? 0 : image->Image.LoadConfig().SafeSehHandlers().size();
}

uint32_t wefe_safe_seh_handler_at(const wefe_image* image, size_t index) {
    if (image == nullptr || index >= image->Image.LoadConfig().SafeSehHandlers().size()) {
        return 0;
    }
    return image->Image.LoadConfig().SafeSehHandlers()[index];
}

uint16_t wefe_code_integrity_flags(const wefe_image* image) {
    return image == nullptr ? 0 : image->Image.LoadConfig().CodeIntegrityInfo().Flags;
}

uint16_t wefe_code_integrity_catalog(const wefe_image* image) {
    return image == nullptr ? 0 : image->Image.LoadConfig().CodeIntegrityInfo().Catalog;
}

uint32_t wefe_code_integrity_catalog_offset(const wefe_image* image) {
    return image == nullptr ? 0 : image->Image.LoadConfig().CodeIntegrityInfo().CatalogOffset;
}

size_t wefe_enclave_import_count(const wefe_image* image) {
    return image == nullptr ? 0 : image->Image.LoadConfig().EnclaveConfig().Imports.size();
}

uint32_t wefe_enclave_policy_flags(const wefe_image* image) {
    return image == nullptr ? 0 : image->Image.LoadConfig().EnclaveConfig().PolicyFlags;
}

uint64_t wefe_enclave_size(const wefe_image* image) {
    return image == nullptr ? 0 : image->Image.LoadConfig().EnclaveConfig().EnclaveSize;
}

size_t wefe_volatile_access_count(const wefe_image* image) {
    return image == nullptr ? 0
                            : image->Image.LoadConfig().VolatileMetadataInfo().AccessTable.size();
}

uint32_t wefe_volatile_access_at(const wefe_image* image, size_t index) {
    if (image == nullptr) {
        return 0;
    }
    const auto& table = image->Image.LoadConfig().VolatileMetadataInfo().AccessTable;
    return index < table.size() ? table[index] : 0;
}

size_t wefe_volatile_range_count(const wefe_image* image) {
    return image == nullptr ? 0
                            : image->Image.LoadConfig().VolatileMetadataInfo().InfoRanges.size();
}

wefe_status_t wefe_volatile_range_at(const wefe_image* image, size_t index, uint32_t* address,
                                     uint32_t* size) {
    if (image == nullptr) {
        return WEFE_ERROR;
    }
    const auto& ranges = image->Image.LoadConfig().VolatileMetadataInfo().InfoRanges;
    if (index >= ranges.size()) {
        return WEFE_ERROR;
    }
    if (address != nullptr) {
        *address = ranges[index].Address;
    }
    if (size != nullptr) {
        *size = ranges[index].Size;
    }
    return WEFE_OK;
}

size_t wefe_dynamic_relocation_block_count(const wefe_image* image) {
    return image == nullptr ? 0
                            : image->Image.LoadConfig().DynamicRelocations().Blocks.size();
}

wefe_status_t wefe_dynamic_relocation_block_at(const wefe_image* image, size_t index,
                                               uint64_t* symbol, const uint8_t** fixups,
                                               size_t* size) {
    if (image == nullptr) {
        return WEFE_ERROR;
    }
    const auto& blocks = image->Image.LoadConfig().DynamicRelocations().Blocks;
    if (index >= blocks.size()) {
        return WEFE_ERROR;
    }
    if (symbol != nullptr) {
        *symbol = blocks[index].Symbol;
    }
    if (fixups != nullptr) {
        *fixups = blocks[index].Fixups.empty() ? nullptr : blocks[index].Fixups.data();
    }
    if (size != nullptr) {
        *size = blocks[index].Fixups.size();
    }
    return WEFE_OK;
}

size_t wefe_unwind_code_count(const wefe_image* image, size_t function_index) {
    if (image == nullptr) {
        return 0;
    }
    const wefe::ExceptionDirectory& exceptions = image->Image.Exceptions();
    if (function_index >= exceptions.Count()) {
        return 0;
    }
    const std::optional<wefe::UnwindInfo> info = exceptions.ParseUnwindInfo(
        image->Image, exceptions.Functions()[function_index].UnwindInfoAddress);
    return info.has_value() ? info->Codes.size() : 0;
}

wefe_status_t wefe_unwind_info(const wefe_image* image, size_t function_index, uint8_t* version,
                               uint8_t* flags, uint8_t* prolog_size, uint8_t* frame_register,
                               uint8_t* frame_offset, uint32_t* handler_rva, int* handler_kind,
                               uint32_t* chained_begin, uint32_t* chained_end,
                               uint32_t* chained_unwind, size_t* scope_count) {
    if (image == nullptr) {
        return WEFE_ERROR;
    }
    const wefe::ExceptionDirectory& exceptions = image->Image.Exceptions();
    if (function_index >= exceptions.Count()) {
        return WEFE_ERROR;
    }
    const std::optional<wefe::UnwindInfo> info = exceptions.ParseUnwindInfo(
        image->Image, exceptions.Functions()[function_index].UnwindInfoAddress);
    if (!info.has_value()) {
        return WEFE_ERROR;
    }
    if (version != nullptr) *version = info->Version;
    if (flags != nullptr) *flags = static_cast<uint8_t>(info->Flags);
    if (prolog_size != nullptr) *prolog_size = info->SizeOfProlog;
    if (frame_register != nullptr) *frame_register = info->FrameRegister;
    if (frame_offset != nullptr) *frame_offset = info->FrameOffset;
    if (handler_rva != nullptr) *handler_rva = info->HandlerRva;
    if (handler_kind != nullptr) *handler_kind = static_cast<int>(info->HandlerKind);
    if (chained_begin != nullptr) {
        *chained_begin = info->ChainedFunction.has_value() ? info->ChainedFunction->BeginAddress : 0;
    }
    if (chained_end != nullptr) {
        *chained_end = info->ChainedFunction.has_value() ? info->ChainedFunction->EndAddress : 0;
    }
    if (chained_unwind != nullptr) {
        *chained_unwind =
            info->ChainedFunction.has_value() ? info->ChainedFunction->UnwindInfoAddress : 0;
    }
    if (scope_count != nullptr) *scope_count = info->Scopes.size();
    return WEFE_OK;
}

wefe_status_t wefe_unwind_code_at(const wefe_image* image, size_t function_index,
                                  size_t code_index, uint8_t* code_offset, uint8_t* opcode,
                                  uint8_t* opinfo, uint32_t* extra) {
    if (image == nullptr) {
        return WEFE_ERROR;
    }
    const wefe::ExceptionDirectory& exceptions = image->Image.Exceptions();
    if (function_index >= exceptions.Count()) {
        return WEFE_ERROR;
    }
    const std::optional<wefe::UnwindInfo> info = exceptions.ParseUnwindInfo(
        image->Image, exceptions.Functions()[function_index].UnwindInfoAddress);
    if (!info.has_value() || code_index >= info->Codes.size()) {
        return WEFE_ERROR;
    }
    const wefe::UnwindCode& code = info->Codes[code_index];
    if (code_offset != nullptr) *code_offset = code.CodeOffset;
    if (opcode != nullptr) *opcode = static_cast<uint8_t>(code.Opcode);
    if (opinfo != nullptr) *opinfo = code.OpInfo;
    if (extra != nullptr) *extra = code.Extra;
    return WEFE_OK;
}

wefe_status_t wefe_funcinfo_summary(const wefe_image* image, size_t function_index,
                                    uint32_t* funcinfo_rva, int32_t* max_state,
                                    size_t* unwind_map_entries, size_t* try_blocks,
                                    size_t* catch_handlers, size_t* ip_entries) {
    if (image == nullptr) {
        return WEFE_ERROR;
    }
    const wefe::ExceptionDirectory& exceptions = image->Image.Exceptions();
    if (function_index >= exceptions.Count()) {
        return WEFE_ERROR;
    }
    const std::optional<wefe::UnwindInfo> info = exceptions.ParseUnwindInfo(
        image->Image, exceptions.Functions()[function_index].UnwindInfoAddress);
    if (!info.has_value() || !info->FuncInfoRecord.has_value()) {
        return WEFE_ERROR;
    }
    const wefe::MsvcFuncInfo& funcInfo = *info->FuncInfoRecord;
    if (funcinfo_rva != nullptr) *funcinfo_rva = funcInfo.FunctionRva;
    if (max_state != nullptr) *max_state = funcInfo.MaxState;
    if (unwind_map_entries != nullptr) *unwind_map_entries = funcInfo.UnwindMap.size();
    if (try_blocks != nullptr) *try_blocks = funcInfo.TryBlocks.size();
    if (catch_handlers != nullptr) {
        std::size_t count = 0;
        for (const wefe::MsvcTryBlock& block : funcInfo.TryBlocks) {
            count += block.Handlers.size();
        }
        *catch_handlers = count;
    }
    if (ip_entries != nullptr) *ip_entries = funcInfo.IpToStateMap.size();
    return WEFE_OK;
}

wefe_status_t wefe_try_block_at(const wefe_image* image, size_t function_index,
                                size_t block_index, int32_t* try_low, int32_t* try_high,
                                int32_t* catch_high, size_t* handler_count) {
    if (image == nullptr) {
        return WEFE_ERROR;
    }
    const wefe::ExceptionDirectory& exceptions = image->Image.Exceptions();
    if (function_index >= exceptions.Count()) {
        return WEFE_ERROR;
    }
    const std::optional<wefe::UnwindInfo> info = exceptions.ParseUnwindInfo(
        image->Image, exceptions.Functions()[function_index].UnwindInfoAddress);
    if (!info.has_value() || !info->FuncInfoRecord.has_value() ||
        block_index >= info->FuncInfoRecord->TryBlocks.size()) {
        return WEFE_ERROR;
    }
    const wefe::MsvcTryBlock& block = info->FuncInfoRecord->TryBlocks[block_index];
    if (try_low != nullptr) *try_low = block.TryLow;
    if (try_high != nullptr) *try_high = block.TryHigh;
    if (catch_high != nullptr) *catch_high = block.CatchHigh;
    if (handler_count != nullptr) *handler_count = block.Handlers.size();
    return WEFE_OK;
}

wefe_status_t wefe_catch_handler_at(const wefe_image* image, size_t function_index,
                                    size_t block_index, size_t handler_index,
                                    uint32_t* adjectives, uint32_t* type_rva,
                                    int32_t* object_offset, uint32_t* handler_rva) {
    if (image == nullptr) {
        return WEFE_ERROR;
    }
    const wefe::ExceptionDirectory& exceptions = image->Image.Exceptions();
    if (function_index >= exceptions.Count()) {
        return WEFE_ERROR;
    }
    const std::optional<wefe::UnwindInfo> info = exceptions.ParseUnwindInfo(
        image->Image, exceptions.Functions()[function_index].UnwindInfoAddress);
    if (!info.has_value() || !info->FuncInfoRecord.has_value() ||
        block_index >= info->FuncInfoRecord->TryBlocks.size()) {
        return WEFE_ERROR;
    }
    const wefe::MsvcTryBlock& block = info->FuncInfoRecord->TryBlocks[block_index];
    if (handler_index >= block.Handlers.size()) {
        return WEFE_ERROR;
    }
    const wefe::MsvcHandler& handler = block.Handlers[handler_index];
    if (adjectives != nullptr) *adjectives = handler.Adjectives;
    if (type_rva != nullptr) *type_rva = handler.TypeRva;
    if (object_offset != nullptr) *object_offset = handler.CatchObjectOffset;
    if (handler_rva != nullptr) *handler_rva = handler.HandlerRva;
    return WEFE_OK;
}

wefe_status_t wefe_scope_entry_at(const wefe_image* image, size_t function_index,
                                  size_t scope_index, uint32_t* begin, uint32_t* end,
                                  uint32_t* handler, uint32_t* jump) {
    if (image == nullptr) {
        return WEFE_ERROR;
    }
    const wefe::ExceptionDirectory& exceptions = image->Image.Exceptions();
    if (function_index >= exceptions.Count()) {
        return WEFE_ERROR;
    }
    const std::optional<wefe::UnwindInfo> info = exceptions.ParseUnwindInfo(
        image->Image, exceptions.Functions()[function_index].UnwindInfoAddress);
    if (!info.has_value() || scope_index >= info->Scopes.size()) {
        return WEFE_ERROR;
    }
    const wefe::ScopeTableEntry& scope = info->Scopes[scope_index];
    if (begin != nullptr) *begin = scope.BeginAddress;
    if (end != nullptr) *end = scope.EndAddress;
    if (handler != nullptr) *handler = scope.HandlerAddress;
    if (jump != nullptr) *jump = scope.JumpTarget;
    return WEFE_OK;
}

int wefe_has_coff_symbols(const wefe_image* image) {
    return image == nullptr ? 0 : (image->Image.SymbolTable().Present() ? 1 : 0);
}

size_t wefe_coff_symbol_count(const wefe_image* image) {
    return image == nullptr ? 0 : image->Image.SymbolTable().Symbols().size();
}

wefe_status_t wefe_coff_symbol_at(const wefe_image* image, size_t index, const char** name,
                                  uint32_t* value, int16_t* section_number, uint16_t* type,
                                  uint8_t* storage_class, uint8_t* auxiliary_count) {
    if (image == nullptr || index >= image->Image.SymbolTable().Symbols().size()) {
        return WEFE_ERROR;
    }
    const wefe::CoffSymbol& symbol = image->Image.SymbolTable().Symbols()[index];
    if (name != nullptr) *name = symbol.Name.c_str();
    if (value != nullptr) *value = symbol.Value;
    if (section_number != nullptr) *section_number = symbol.SectionNumber;
    if (type != nullptr) *type = symbol.Type;
    if (storage_class != nullptr) *storage_class = symbol.StorageClass;
    if (auxiliary_count != nullptr) *auxiliary_count = symbol.AuxiliaryCount;
    return WEFE_OK;
}

size_t wefe_coff_string_count(const wefe_image* image) {
    return image == nullptr ? 0 : image->Image.SymbolTable().Strings().size();
}

const char* wefe_coff_string_at(const wefe_image* image, size_t index) {
    if (image == nullptr || index >= image->Image.SymbolTable().Strings().size()) {
        return "";
    }
    return image->Image.SymbolTable().Strings()[index].c_str();
}

int wefe_clr_il_only(const wefe_image* image) {
    return image == nullptr ? 0 : (image->Image.Clr().IsIlOnly() ? 1 : 0);
}

int wefe_clr_strong_name_signed(const wefe_image* image) {
    return image == nullptr ? 0 : (image->Image.Clr().IsStrongNameSigned() ? 1 : 0);
}

uint32_t wefe_clr_flags(const wefe_image* image) {
    return image == nullptr ? 0 : image->Image.Clr().Header().Flags;
}

uint32_t wefe_clr_entry_point_token(const wefe_image* image) {
    return image == nullptr ? 0 : image->Image.Clr().Header().EntryPointToken;
}

int wefe_signature_state(const wefe_image* image) {
    if (image == nullptr) {
        return 0;
    }
    switch (image->Image.SignatureStateOf()) {
    case wefe::SignatureState::Unsigned: return 0;
    case wefe::SignatureState::DigestMatches: return 1;
    case wefe::SignatureState::DigestMismatch: return 2;
    case wefe::SignatureState::InvalidatedByModification: return 3;
    }
    return 0;
}

wefe_status_t wefe_set_guard_flags(wefe_image* image, uint32_t flags, wefe_error** error) {
    if (image == nullptr) {
        return Fail(error, static_cast<int>(wefe::ErrorCode::InvalidArgument), "image is required");
    }
    try {
        image->Image.LoadConfig().SetGuardFlags(flags);
        image->Image.MarkModified();
        return WEFE_OK;
    } catch (const wefe::Error& caught) {
        return Fail(error, caught);
    }
}

wefe_status_t wefe_set_guard_function_pointers(wefe_image* image, uint64_t check,
                                               uint64_t dispatch, wefe_error** error) {
    if (image == nullptr) {
        return Fail(error, static_cast<int>(wefe::ErrorCode::InvalidArgument), "image is required");
    }
    try {
        image->Image.LoadConfig().SetGuardFunctionPointers(check, dispatch);
        image->Image.MarkModified();
        return WEFE_OK;
    } catch (const wefe::Error& caught) {
        return Fail(error, caught);
    }
}

wefe_status_t wefe_set_code_integrity(wefe_image* image, uint16_t flags, uint16_t catalog,
                                      uint32_t catalog_offset, wefe_error** error) {
    if (image == nullptr) {
        return Fail(error, static_cast<int>(wefe::ErrorCode::InvalidArgument), "image is required");
    }
    try {
        wefe::CodeIntegrity integrity;
        integrity.Flags = flags;
        integrity.Catalog = catalog;
        integrity.CatalogOffset = catalog_offset;
        image->Image.LoadConfig().SetCodeIntegrity(integrity);
        image->Image.MarkModified();
        return WEFE_OK;
    } catch (const wefe::Error& caught) {
        return Fail(error, caught);
    }
}

wefe_status_t wefe_set_security_cookie(wefe_image* image, uint64_t cookie, wefe_error** error) {
    if (image == nullptr) {
        return Fail(error, static_cast<int>(wefe::ErrorCode::InvalidArgument), "image is required");
    }
    try {
        image->Image.LoadConfig().SetSecurityCookie(cookie);
        image->Image.MarkModified();
        return WEFE_OK;
    } catch (const wefe::Error& caught) {
        return Fail(error, caught);
    }
}

wefe_status_t wefe_add_guard_address_taken_iat(wefe_image* image, uint32_t rva,
                                               wefe_error** error) {
    if (image == nullptr) {
        return Fail(error, static_cast<int>(wefe::ErrorCode::InvalidArgument), "image is required");
    }
    try {
        image->Image.LoadConfig().AddAddressTakenIatEntry(rva);
        image->Image.MarkModified();
        return WEFE_OK;
    } catch (const wefe::Error& caught) {
        return Fail(error, caught);
    }
}

wefe_status_t wefe_remove_guard_address_taken_iat(wefe_image* image, uint32_t rva, int* removed,
                                                  wefe_error** error) {
    if (image == nullptr) {
        return Fail(error, static_cast<int>(wefe::ErrorCode::InvalidArgument), "image is required");
    }
    try {
        const bool result = image->Image.LoadConfig().RemoveAddressTakenIatEntry(rva);
        if (result) {
            image->Image.MarkModified();
        }
        if (removed != nullptr) {
            *removed = result ? 1 : 0;
        }
        return WEFE_OK;
    } catch (const wefe::Error& caught) {
        return Fail(error, caught);
    }
}

wefe_status_t wefe_add_guard_long_jump(wefe_image* image, uint32_t rva, wefe_error** error) {
    if (image == nullptr) {
        return Fail(error, static_cast<int>(wefe::ErrorCode::InvalidArgument), "image is required");
    }
    try {
        image->Image.LoadConfig().AddLongJumpTarget(rva);
        image->Image.MarkModified();
        return WEFE_OK;
    } catch (const wefe::Error& caught) {
        return Fail(error, caught);
    }
}

wefe_status_t wefe_remove_guard_long_jump(wefe_image* image, uint32_t rva, int* removed,
                                          wefe_error** error) {
    if (image == nullptr) {
        return Fail(error, static_cast<int>(wefe::ErrorCode::InvalidArgument), "image is required");
    }
    try {
        const bool result = image->Image.LoadConfig().RemoveLongJumpTarget(rva);
        if (result) {
            image->Image.MarkModified();
        }
        if (removed != nullptr) {
            *removed = result ? 1 : 0;
        }
        return WEFE_OK;
    } catch (const wefe::Error& caught) {
        return Fail(error, caught);
    }
}

wefe_status_t wefe_add_guard_eh_continuation(wefe_image* image, uint32_t rva,
                                             wefe_error** error) {
    if (image == nullptr) {
        return Fail(error, static_cast<int>(wefe::ErrorCode::InvalidArgument), "image is required");
    }
    try {
        image->Image.LoadConfig().AddEhContinuation(rva);
        image->Image.MarkModified();
        return WEFE_OK;
    } catch (const wefe::Error& caught) {
        return Fail(error, caught);
    }
}

wefe_status_t wefe_remove_guard_eh_continuation(wefe_image* image, uint32_t rva, int* removed,
                                                wefe_error** error) {
    if (image == nullptr) {
        return Fail(error, static_cast<int>(wefe::ErrorCode::InvalidArgument), "image is required");
    }
    try {
        const bool result = image->Image.LoadConfig().RemoveEhContinuation(rva);
        if (result) {
            image->Image.MarkModified();
        }
        if (removed != nullptr) {
            *removed = result ? 1 : 0;
        }
        return WEFE_OK;
    } catch (const wefe::Error& caught) {
        return Fail(error, caught);
    }
}

wefe_status_t wefe_add_safeseh_handler(wefe_image* image, uint32_t rva, wefe_error** error) {
    if (image == nullptr) {
        return Fail(error, static_cast<int>(wefe::ErrorCode::InvalidArgument), "image is required");
    }
    try {
        image->Image.LoadConfig().AddSafeSehHandler(rva);
        image->Image.MarkModified();
        return WEFE_OK;
    } catch (const wefe::Error& caught) {
        return Fail(error, caught);
    }
}

wefe_status_t wefe_remove_safeseh_handler(wefe_image* image, uint32_t rva, int* removed,
                                          wefe_error** error) {
    if (image == nullptr) {
        return Fail(error, static_cast<int>(wefe::ErrorCode::InvalidArgument), "image is required");
    }
    try {
        const bool result = image->Image.LoadConfig().RemoveSafeSehHandler(rva);
        if (result) {
            image->Image.MarkModified();
        }
        if (removed != nullptr) {
            *removed = result ? 1 : 0;
        }
        return WEFE_OK;
    } catch (const wefe::Error& caught) {
        return Fail(error, caught);
    }
}

wefe_status_t wefe_set_unwind_range(wefe_image* image, uint32_t begin, uint32_t end, int* updated,
                                    wefe_error** error) {
    if (image == nullptr) {
        return Fail(error, static_cast<int>(wefe::ErrorCode::InvalidArgument), "image is required");
    }
    try {
        const bool result = image->Image.Exceptions().SetFunctionRange(begin, end);
        if (result) {
            image->Image.MarkModified();
        }
        if (updated != nullptr) {
            *updated = result ? 1 : 0;
        }
        return WEFE_OK;
    } catch (const wefe::Error& caught) {
        return Fail(error, caught);
    }
}

wefe_status_t wefe_add_unwind(wefe_image* image, uint32_t begin, uint32_t end,
                              const uint8_t* info, size_t size, wefe_error** error) {
    if (image == nullptr || (info == nullptr && size != 0)) {
        return Fail(error, static_cast<int>(wefe::ErrorCode::InvalidArgument), "invalid argument");
    }
    try {
        image->Image.Exceptions().AddFunction(
            begin, end, size == 0 ? wefe::Bytes{} : wefe::Bytes(info, info + size));
        image->Image.MarkModified();
        return WEFE_OK;
    } catch (const wefe::Error& caught) {
        return Fail(error, caught);
    }
}

wefe_status_t wefe_remove_unwind(wefe_image* image, uint32_t begin, int* removed,
                                 wefe_error** error) {
    if (image == nullptr) {
        return Fail(error, static_cast<int>(wefe::ErrorCode::InvalidArgument), "image is required");
    }
    try {
        const bool result = image->Image.Exceptions().RemoveFunction(begin);
        if (result) {
            image->Image.MarkModified();
        }
        if (removed != nullptr) {
            *removed = result ? 1 : 0;
        }
        return WEFE_OK;
    } catch (const wefe::Error& caught) {
        return Fail(error, caught);
    }
}

wefe_status_t wefe_replace_section_data(wefe_image* image, const char* name,
                                        const uint8_t* data, size_t size, wefe_error** error) {
    if (image == nullptr || name == nullptr || (data == nullptr && size != 0)) {
        return Fail(error, static_cast<int>(wefe::ErrorCode::InvalidArgument), "invalid argument");
    }
    try {
        const bool replaced = image->Image.ReplaceSectionData(
            name, size == 0 ? wefe::Bytes{} : wefe::Bytes(data, data + size));
        if (!replaced) {
            return Fail(error, static_cast<int>(wefe::ErrorCode::NotFound),
                        std::string("section '") + name + "' does not exist");
        }
        image->Image.MarkModified();
        return WEFE_OK;
    } catch (const wefe::Error& caught) {
        return Fail(error, caught);
    }
}

wefe_status_t wefe_set_section_characteristics(wefe_image* image, const char* name,
                                               uint32_t characteristics, wefe_error** error) {
    if (image == nullptr || name == nullptr) {
        return Fail(error, static_cast<int>(wefe::ErrorCode::InvalidArgument), "invalid argument");
    }
    try {
        wefe::Section* section = image->Image.FindSection(name);
        if (section == nullptr) {
            return Fail(error, static_cast<int>(wefe::ErrorCode::NotFound),
                        std::string("section '") + name + "' does not exist");
        }
        section->SetCharacteristics(static_cast<wefe::SectionCharacteristics>(characteristics));
        image->Image.MarkModified();
        return WEFE_OK;
    } catch (const wefe::Error& caught) {
        return Fail(error, caught);
    }
}

wefe_status_t wefe_serialize_mapped(const wefe_image* image, const wefe_write_options* options,
                                    uint8_t** data, size_t* size, wefe_error** error) {
    if (image == nullptr || data == nullptr || size == nullptr) {
        return Fail(error, static_cast<int>(wefe::ErrorCode::InvalidArgument), "invalid argument");
    }
    *data = nullptr;
    *size = 0;
    try {
        const wefe::Bytes mapped = image->Image.MappedImage(ToOptions(options));
        auto* buffer = new (std::nothrow) uint8_t[mapped.size()];
        if (buffer == nullptr) {
            return Fail(error, static_cast<int>(wefe::ErrorCode::InternalFailure),
                        "allocation failed");
        }
        std::memcpy(buffer, mapped.data(), mapped.size());
        *data = buffer;
        *size = mapped.size();
        return WEFE_OK;
    } catch (const wefe::Error& caught) {
        return Fail(error, caught);
    } catch (const std::exception& caught) {
        return Fail(error, caught);
    }
}

wefe_status_t wefe_transaction_begin(wefe_image* image, wefe_transaction** out,
                                     wefe_error** error) {
    if (image == nullptr || out == nullptr) {
        return Fail(error, static_cast<int>(wefe::ErrorCode::InvalidArgument), "invalid argument");
    }
    *out = nullptr;
    try {
        auto* transaction = new (std::nothrow) wefe_transaction(image->Image);
        if (transaction == nullptr) {
            return Fail(error, static_cast<int>(wefe::ErrorCode::InternalFailure),
                        "allocation failed");
        }
        *out = transaction;
        return WEFE_OK;
    } catch (const wefe::Error& caught) {
        return Fail(error, caught);
    } catch (const std::exception& caught) {
        return Fail(error, caught);
    }
}

wefe_status_t wefe_transaction_commit(wefe_transaction* transaction, wefe_error** error) {
    if (transaction == nullptr) {
        return Fail(error, static_cast<int>(wefe::ErrorCode::InvalidArgument),
                    "transaction is required");
    }
    transaction->Transaction.Commit();
    return WEFE_OK;
}

wefe_status_t wefe_transaction_rollback(wefe_transaction* transaction, wefe_error** error) {
    if (transaction == nullptr) {
        return Fail(error, static_cast<int>(wefe::ErrorCode::InvalidArgument),
                    "transaction is required");
    }
    transaction->Transaction.Rollback();
    return WEFE_OK;
}

void wefe_transaction_free(wefe_transaction* transaction) { delete transaction; }

} // extern "C"
