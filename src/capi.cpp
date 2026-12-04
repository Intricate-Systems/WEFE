#include "wefe/capi.h"

#include <cstring>
#include <exception>
#include <new>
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

uint32_t wefe_clr_table_row_count(const wefe_image* image, uint8_t table) {
    if (image == nullptr) {
        return 0;
    }
    return image->Image.Clr().RowCount(table);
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

} // extern "C"
