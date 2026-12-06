#ifndef WEFE_CAPI_H
#define WEFE_CAPI_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#if defined(_WIN32)
#if defined(WEFE_SHARED) && defined(WEFE_BUILDING_LIBRARY)
#define WEFE_API __declspec(dllexport)
#elif defined(WEFE_SHARED)
#define WEFE_API __declspec(dllimport)
#else
#define WEFE_API
#endif
#else
#if defined(WEFE_SHARED)
#define WEFE_API __attribute__((visibility("default")))
#else
#define WEFE_API
#endif
#endif

typedef int wefe_status_t;

#define WEFE_OK 0
#define WEFE_ERROR 1

typedef struct wefe_image wefe_image;
typedef struct wefe_error wefe_error;
typedef struct wefe_report wefe_report;

/* Image kinds reported by wefe_image_kind. */
#define WEFE_KIND_UNKNOWN 0
#define WEFE_KIND_USER_MODE 1
#define WEFE_KIND_KERNEL_DRIVER 2
#define WEFE_KIND_UEFI 3
#define WEFE_KIND_NATIVE 4
#define WEFE_KIND_BOOT 5

/* Relocation types accepted by wefe_add_relocation. */
#define WEFE_RELOC_ABSOLUTE 0
#define WEFE_RELOC_HIGH 1
#define WEFE_RELOC_LOW 2
#define WEFE_RELOC_HIGHLOW 3
#define WEFE_RELOC_HIGHADJ 4
#define WEFE_RELOC_DIR64 10

/* Resource type ids (Win32 RT_* values) accepted by wefe_add_resource. */
#define WEFE_RT_CURSOR 1
#define WEFE_RT_BITMAP 2
#define WEFE_RT_ICON 3
#define WEFE_RT_MENU 4
#define WEFE_RT_DIALOG 5
#define WEFE_RT_STRING 6
#define WEFE_RT_MANIFEST 24

/* Section characteristic flags (IMAGE_SCN_* values). */
#define WEFE_SCN_CNT_CODE 0x00000020u
#define WEFE_SCN_CNT_INITIALIZED_DATA 0x00000040u
#define WEFE_SCN_CNT_UNINITIALIZED_DATA 0x00000080u
#define WEFE_SCN_MEM_DISCARDABLE 0x02000000u
#define WEFE_SCN_MEM_EXECUTE 0x20000000u
#define WEFE_SCN_MEM_READ 0x40000000u
#define WEFE_SCN_MEM_WRITE 0x80000000u

/* ---- errors ------------------------------------------------------------------------- */

WEFE_API int wefe_error_code(const wefe_error* error);
WEFE_API const char* wefe_error_message(const wefe_error* error);
WEFE_API void wefe_error_free(wefe_error* error);
WEFE_API const char* wefe_error_code_name(int code);

/* ---- library ------------------------------------------------------------------------ */

WEFE_API const char* wefe_version_string(void);
WEFE_API const char* wefe_machine_name(uint16_t machine);
WEFE_API const char* wefe_kind_name(int kind);

/* ---- loading ------------------------------------------------------------------------ */

WEFE_API wefe_status_t wefe_image_open(const char* path, wefe_image** out, wefe_error** error);
WEFE_API wefe_status_t wefe_image_from_memory(const uint8_t* data, size_t size, wefe_image** out,
                                              wefe_error** error);
WEFE_API wefe_status_t wefe_image_from_mapped(const uint8_t* data, size_t size, uint64_t image_base,
                                              wefe_image** out, wefe_error** error);
WEFE_API void wefe_image_free(wefe_image* image);

/* ---- header inspection -------------------------------------------------------------- */

WEFE_API uint16_t wefe_image_machine(const wefe_image* image);
WEFE_API uint16_t wefe_image_subsystem(const wefe_image* image);
WEFE_API int wefe_image_kind(const wefe_image* image);
WEFE_API uint64_t wefe_image_base(const wefe_image* image);
WEFE_API uint32_t wefe_image_entry_point(const wefe_image* image);
WEFE_API uint32_t wefe_image_section_alignment(const wefe_image* image);
WEFE_API uint32_t wefe_image_file_alignment(const wefe_image* image);
WEFE_API uint32_t wefe_image_size_of_image(const wefe_image* image);
WEFE_API uint32_t wefe_image_size_of_headers(const wefe_image* image);
WEFE_API uint32_t wefe_image_checksum(const wefe_image* image);
WEFE_API uint32_t wefe_image_computed_checksum(const wefe_image* image);
WEFE_API uint32_t wefe_image_timestamp(const wefe_image* image);
WEFE_API int wefe_image_is_dll(const wefe_image* image);
WEFE_API int wefe_image_is_managed(const wefe_image* image);

/* ---- sections ------------------------------------------------------------------------ */

WEFE_API size_t wefe_section_count(const wefe_image* image);
WEFE_API const char* wefe_section_name(const wefe_image* image, size_t index);
WEFE_API uint32_t wefe_section_virtual_address(const wefe_image* image, size_t index);
WEFE_API uint32_t wefe_section_virtual_size(const wefe_image* image, size_t index);
WEFE_API uint32_t wefe_section_raw_size(const wefe_image* image, size_t index);
WEFE_API uint32_t wefe_section_raw_offset(const wefe_image* image, size_t index);
WEFE_API uint32_t wefe_section_characteristics(const wefe_image* image, size_t index);
WEFE_API const uint8_t* wefe_section_data(const wefe_image* image, size_t index, size_t* size);

/* ---- directories ---------------------------------------------------------------------- */

WEFE_API size_t wefe_export_count(const wefe_image* image);
WEFE_API const char* wefe_export_module_name(const wefe_image* image);
WEFE_API wefe_status_t wefe_export_at(const wefe_image* image, size_t index, const char** name,
                                      uint32_t* ordinal, uint32_t* address, int* is_forwarder,
                                      const char** forwarder);
WEFE_API wefe_status_t wefe_remove_export(wefe_image* image, const char* name, int* removed,
                                          wefe_error** error);

WEFE_API size_t wefe_import_library_count(const wefe_image* image);
WEFE_API const char* wefe_import_library_name(const wefe_image* image, size_t index);
WEFE_API size_t wefe_import_symbol_count(const wefe_image* image, size_t library_index);
WEFE_API wefe_status_t wefe_import_symbol_at(const wefe_image* image, size_t library_index,
                                             size_t symbol_index, const char** name,
                                             uint16_t* ordinal, uint16_t* hint, int* by_ordinal,
                                             uint32_t* iat_rva);
WEFE_API wefe_status_t wefe_remove_import_library(wefe_image* image, const char* name,
                                                  int* removed, wefe_error** error);

WEFE_API size_t wefe_relocation_count(const wefe_image* image);
WEFE_API wefe_status_t wefe_relocation_at(const wefe_image* image, size_t index, uint32_t* address,
                                          uint8_t* type);

WEFE_API size_t wefe_resource_count(const wefe_image* image);
WEFE_API wefe_status_t wefe_resource_at(const wefe_image* image, size_t index, const char** type,
                                        const char** name, uint32_t* language, size_t* size);
WEFE_API const uint8_t* wefe_resource_data(const wefe_image* image, size_t index, size_t* size);
WEFE_API wefe_status_t wefe_remove_resource(wefe_image* image, uint32_t type, uint32_t name,
                                            uint32_t language, int* removed, wefe_error** error);

WEFE_API int wefe_has_tls(const wefe_image* image);
WEFE_API size_t wefe_tls_callback_count(const wefe_image* image);
WEFE_API uint32_t wefe_tls_callback_at(const wefe_image* image, size_t index);
WEFE_API const uint8_t* wefe_tls_template(const wefe_image* image, size_t* size);
WEFE_API wefe_status_t wefe_set_tls_template(wefe_image* image, const uint8_t* data, size_t size,
                                             wefe_error** error);

WEFE_API size_t wefe_debug_entry_count(const wefe_image* image);
WEFE_API wefe_status_t wefe_debug_entry_at(const wefe_image* image, size_t index, uint32_t* type,
                                           const char** pdb_path, uint32_t* size);
WEFE_API wefe_status_t wefe_add_debug_entry(wefe_image* image, uint32_t type,
                                            const uint8_t* data, size_t size,
                                            wefe_error** error);
WEFE_API wefe_status_t wefe_remove_debug_entry(wefe_image* image, size_t index, int* removed,
                                               wefe_error** error);
WEFE_API wefe_status_t wefe_set_pdb_path(wefe_image* image, const char* path,
                                         const uint8_t* guid, size_t guid_size, uint32_t age,
                                         wefe_error** error);

WEFE_API int wefe_has_load_config(const wefe_image* image);
WEFE_API uint32_t wefe_load_config_structure_size(const wefe_image* image);
WEFE_API const uint8_t* wefe_load_config_trailing(const wefe_image* image, size_t* size);
WEFE_API uint64_t wefe_security_cookie(const wefe_image* image);
WEFE_API uint32_t wefe_guard_flags(const wefe_image* image);
WEFE_API int wefe_guard_cf_enabled(const wefe_image* image);
WEFE_API size_t wefe_guard_cf_function_count(const wefe_image* image);
WEFE_API uint32_t wefe_guard_cf_function_at(const wefe_image* image, size_t index);
WEFE_API uint32_t wefe_guard_cf_function_flags_at(const wefe_image* image, size_t index);
WEFE_API uint64_t wefe_guard_cf_check_function(const wefe_image* image);
WEFE_API uint64_t wefe_guard_cf_dispatch_function(const wefe_image* image);
WEFE_API uint64_t wefe_guard_xfg_check_function(const wefe_image* image);
WEFE_API uint64_t wefe_guard_xfg_dispatch_function(const wefe_image* image);
WEFE_API uint64_t wefe_guard_xfg_table_dispatch_function(const wefe_image* image);
WEFE_API uint64_t wefe_guard_memcpy_function(const wefe_image* image);
WEFE_API uint64_t wefe_uma_function_pointers(const wefe_image* image);
WEFE_API uint32_t wefe_guard_function_stride(const wefe_image* image);
WEFE_API size_t wefe_guard_address_taken_iat_count(const wefe_image* image);
WEFE_API uint32_t wefe_guard_address_taken_iat_at(const wefe_image* image, size_t index);
WEFE_API size_t wefe_guard_long_jump_count(const wefe_image* image);
WEFE_API uint32_t wefe_guard_long_jump_at(const wefe_image* image, size_t index);
WEFE_API size_t wefe_guard_eh_continuation_count(const wefe_image* image);
WEFE_API uint32_t wefe_guard_eh_continuation_at(const wefe_image* image, size_t index);
WEFE_API uint64_t wefe_se_handler_table(const wefe_image* image);
WEFE_API uint64_t wefe_se_handler_count(const wefe_image* image);
WEFE_API int wefe_safe_seh_enabled(const wefe_image* image);
WEFE_API size_t wefe_safe_seh_handler_count(const wefe_image* image);
WEFE_API uint32_t wefe_safe_seh_handler_at(const wefe_image* image, size_t index);
WEFE_API uint16_t wefe_code_integrity_flags(const wefe_image* image);
WEFE_API uint16_t wefe_code_integrity_catalog(const wefe_image* image);
WEFE_API uint32_t wefe_code_integrity_catalog_offset(const wefe_image* image);
WEFE_API size_t wefe_enclave_import_count(const wefe_image* image);
WEFE_API uint32_t wefe_enclave_policy_flags(const wefe_image* image);
WEFE_API uint64_t wefe_enclave_size(const wefe_image* image);
WEFE_API size_t wefe_volatile_access_count(const wefe_image* image);
WEFE_API uint32_t wefe_volatile_access_at(const wefe_image* image, size_t index);
WEFE_API size_t wefe_volatile_range_count(const wefe_image* image);
WEFE_API wefe_status_t wefe_volatile_range_at(const wefe_image* image, size_t index,
                                              uint32_t* address, uint32_t* size);
WEFE_API size_t wefe_dynamic_relocation_block_count(const wefe_image* image);
WEFE_API wefe_status_t wefe_dynamic_relocation_block_at(const wefe_image* image, size_t index,
                                                        uint64_t* symbol, const uint8_t** fixups,
                                                        size_t* size);

WEFE_API size_t wefe_runtime_function_count(const wefe_image* image);
WEFE_API wefe_status_t wefe_runtime_function_at(const wefe_image* image, size_t index,
                                                uint32_t* begin, uint32_t* end, uint32_t* unwind);
WEFE_API size_t wefe_unwind_code_count(const wefe_image* image, size_t function_index);
WEFE_API wefe_status_t wefe_unwind_info(const wefe_image* image, size_t function_index,
                                        uint8_t* version, uint8_t* flags, uint8_t* prolog_size,
                                        uint8_t* frame_register, uint8_t* frame_offset,
                                        uint32_t* handler_rva, int* handler_kind,
                                        uint32_t* chained_begin, uint32_t* chained_end,
                                        uint32_t* chained_unwind, size_t* scope_count);
WEFE_API wefe_status_t wefe_unwind_code_at(const wefe_image* image, size_t function_index,
                                           size_t code_index, uint8_t* code_offset,
                                           uint8_t* opcode, uint8_t* opinfo, uint32_t* extra);
WEFE_API wefe_status_t wefe_scope_entry_at(const wefe_image* image, size_t function_index,
                                           size_t scope_index, uint32_t* begin, uint32_t* end,
                                           uint32_t* handler, uint32_t* jump);

/* Decoded MSVC C++ FuncInfo for a runtime function (magic 0x19930520, 0x19930521, 0x19930522). */
WEFE_API wefe_status_t wefe_funcinfo_summary(const wefe_image* image, size_t function_index,
                                             uint32_t* funcinfo_rva, int32_t* max_state,
                                             size_t* unwind_map_entries, size_t* try_blocks,
                                             size_t* catch_handlers, size_t* ip_entries);
WEFE_API wefe_status_t wefe_try_block_at(const wefe_image* image, size_t function_index,
                                         size_t block_index, int32_t* try_low, int32_t* try_high,
                                         int32_t* catch_high, size_t* handler_count);
WEFE_API wefe_status_t wefe_catch_handler_at(const wefe_image* image, size_t function_index,
                                             size_t block_index, size_t handler_index,
                                             uint32_t* adjectives, uint32_t* type_rva,
                                             int32_t* object_offset, uint32_t* handler_rva);

/* ---- coff symbols -------------------------------------------------------------------- */

WEFE_API int wefe_has_coff_symbols(const wefe_image* image);
WEFE_API size_t wefe_coff_symbol_count(const wefe_image* image);
WEFE_API wefe_status_t wefe_coff_symbol_at(const wefe_image* image, size_t index,
                                           const char** name, uint32_t* value,
                                           int16_t* section_number, uint16_t* type,
                                           uint8_t* storage_class, uint8_t* auxiliary_count);
WEFE_API size_t wefe_coff_string_count(const wefe_image* image);
WEFE_API const char* wefe_coff_string_at(const wefe_image* image, size_t index);

WEFE_API size_t wefe_certificate_count(const wefe_image* image);
WEFE_API wefe_status_t wefe_certificate_at(const wefe_image* image, size_t index, uint16_t* type,
                                           const uint8_t** data, size_t* size);
WEFE_API wefe_status_t wefe_add_certificate(wefe_image* image, uint16_t type,
                                            const uint8_t* data, size_t size,
                                            wefe_error** error);
WEFE_API wefe_status_t wefe_remove_certificate(wefe_image* image, size_t index, int* removed,
                                               wefe_error** error);
WEFE_API wefe_status_t wefe_clear_certificates(wefe_image* image, wefe_error** error);

WEFE_API size_t wefe_delay_import_count(const wefe_image* image);
WEFE_API const char* wefe_delay_import_name(const wefe_image* image, size_t index);
WEFE_API size_t wefe_delay_import_symbol_count(const wefe_image* image, size_t index);

WEFE_API size_t wefe_bound_import_count(const wefe_image* image);
WEFE_API wefe_status_t wefe_bound_import_at(const wefe_image* image, size_t index,
                                            const char** module, uint32_t* timestamp,
                                            uint16_t* forwarder_count);

WEFE_API const char* wefe_clr_version(const wefe_image* image);
WEFE_API const char* wefe_clr_module_name(const wefe_image* image);
WEFE_API const uint8_t* wefe_clr_metadata(const wefe_image* image, size_t* size);
WEFE_API size_t wefe_clr_stream_count(const wefe_image* image);
WEFE_API wefe_status_t wefe_clr_stream_at(const wefe_image* image, size_t index,
                                          const char** name, uint32_t* offset,
                                          uint32_t* size);
WEFE_API uint32_t wefe_clr_table_row_count(const wefe_image* image, uint8_t table);
/* One decoded metadata table cell. Returns WEFE_ERROR when the row or column does not exist. */
WEFE_API wefe_status_t wefe_clr_table_cell(const wefe_image* image, uint8_t table, uint32_t row,
                                           uint32_t column, uint32_t* value);
/* Rewrites the Module table name; the image must then be serialized to publish the metadata. */
WEFE_API wefe_status_t wefe_clr_set_module_name(wefe_image* image, const char* name,
                                                wefe_error** error);
/* Rebuilds the metadata root for inspection; the returned buffer is freed with wefe_free_bytes. */
WEFE_API wefe_status_t wefe_clr_serialize_metadata(const wefe_image* image, uint8_t** data,
                                                   size_t* size, wefe_error** error);
WEFE_API int wefe_clr_il_only(const wefe_image* image);
WEFE_API int wefe_clr_strong_name_signed(const wefe_image* image);
WEFE_API uint32_t wefe_clr_flags(const wefe_image* image);
WEFE_API uint32_t wefe_clr_entry_point_token(const wefe_image* image);

/* ---- p/invoke audit ----------------------------------------------------------------- */

typedef struct wefe_pinvoke_report wefe_pinvoke_report;

/* One resolved (or failed) ImplMap declaration. Text is truncated to the fixed buffers. */
typedef struct wefe_pinvoke_binding {
    char managed_type[256];
    char managed_method[128];
    char module[128];
    char entry_point[128];
    char resolved_export[128];
    char forwarder[256];
    char note[256];
    char return_type[64];
    uint32_t mapping_flags;
    uint32_t ordinal;
    uint32_t parameter_count;
    int resolved;
    int by_ordinal;
    int forwarded;
    int architecture_compatible;
    int signature_valid;
    int supports_last_error;
    int no_mangle;
    int calling_convention; /* 0 not-specified, 1 winapi, 2 cdecl, 3 stdcall, 4 thiscall, 5 fastcall */
    int charset;            /* 0 not-specified, 2 ansi, 4 unicode, 6 auto */
    char forwarder_chain[512]; /* every hop, e.g. "kernel32.dll!Sleep -> KERNELBASE.dll!Sleep" */
} wefe_pinvoke_binding;

/* One instance field of a value type used in a P/Invoke signature. */
typedef struct wefe_pinvoke_struct_field {
    char name[128];
    char type[128];
    uint32_t offset;
    uint32_t size;
    int blittable;
    int size_known;
} wefe_pinvoke_struct_field;

/* CLR layout of a value type marshalled through a P/Invoke signature. */
typedef struct wefe_pinvoke_struct {
    char name[256];
    uint32_t size;
    uint32_t declared_size; /* StructLayout(Size = ...), 0 when not specified */
    uint16_t pack;
    int explicit_layout;
    int blittable;
    int pointer_size_dependent;
    size_t field_count;
} wefe_pinvoke_struct;

typedef struct wefe_pinvoke_issue {
    int severity; /* 0 info, 1 warning, 2 error */
    char code[64];
    char message[512];
    char module[128];
    char managed_method[128];
} wefe_pinvoke_issue;

/* Audits every ImplMap row without loading a DLL. Directories are searched in order. */
WEFE_API wefe_status_t wefe_pinvoke_audit(const wefe_image* image,
                                          const char* const* search_directories,
                                          size_t search_directory_count,
                                          wefe_pinvoke_report** out, wefe_error** error);
/* Same audit, but resolved for an explicit target architecture instead of the one detected from
 * the assembly. target_architecture: -1 detect, 0 anycpu, 1 x86, 2 x64, 3 arm64, 4 unknown. */
WEFE_API wefe_status_t wefe_pinvoke_audit_ex(const wefe_image* image,
                                             const char* const* search_directories,
                                             size_t search_directory_count,
                                             int target_architecture,
                                             wefe_pinvoke_report** out, wefe_error** error);
WEFE_API size_t wefe_pinvoke_binding_count(const wefe_pinvoke_report* report);
WEFE_API wefe_status_t wefe_pinvoke_binding_at(const wefe_pinvoke_report* report, size_t index,
                                               wefe_pinvoke_binding* out);
WEFE_API size_t wefe_pinvoke_issue_count(const wefe_pinvoke_report* report);
WEFE_API wefe_status_t wefe_pinvoke_issue_at(const wefe_pinvoke_report* report, size_t index,
                                             wefe_pinvoke_issue* out);
WEFE_API int wefe_pinvoke_ok(const wefe_pinvoke_report* report);
/* 0 anycpu, 1 x86, 2 x64, 3 arm64, 4 unknown. */
WEFE_API int wefe_pinvoke_target_architecture(const wefe_pinvoke_report* report);
WEFE_API size_t wefe_pinvoke_struct_count(const wefe_pinvoke_report* report);
WEFE_API wefe_status_t wefe_pinvoke_struct_at(const wefe_pinvoke_report* report, size_t index,
                                              wefe_pinvoke_struct* out);
WEFE_API wefe_status_t wefe_pinvoke_struct_field_at(const wefe_pinvoke_report* report,
                                                    size_t struct_index, size_t field_index,
                                                    wefe_pinvoke_struct_field* out);
/* Search directories the Windows loader uses for a process of the given width, most specific
 * first: SysWOW64 for x86, System32 for x64 and arm64. Writes up to capacity paths into out
 * (sized PATH_MAX) and returns the number written. */
WEFE_API size_t wefe_pinvoke_default_search_directories(int target_architecture,
                                                        char (*out)[1024], size_t capacity);
WEFE_API void wefe_pinvoke_report_free(wefe_pinvoke_report* report);

/* Returns 1 when the digest stored in the signature matches the image contents. */
WEFE_API int wefe_verify_signature_digest(const wefe_image* image);

/* 0 unsigned, 1 digest matches, 2 digest mismatch, 3 invalidated by modification. */
WEFE_API int wefe_signature_state(const wefe_image* image);

/* Full Authenticode verification. Fixed buffers keep the result allocation free. */
typedef struct wefe_authenticode_result {
    int signed_image;
    int digest_matches;
    int signature_verified;
    int chain_verified;
    int root_self_signed;
    int root_trusted;
    int timestamp_present;
    int digest_algorithm; /* 0 sha256, 1 sha1 */
    size_t chain_length;
    char signer_subject[256];
    char issuer_subject[256];
    char reason[256];
} wefe_authenticode_result;

WEFE_API void wefe_authenticode_result_init(wefe_authenticode_result* result);
/* root_der/root_size optionally supply a DER encoded trust anchor. */
WEFE_API wefe_status_t wefe_verify_authenticode(const wefe_image* image, const uint8_t* root_der,
                                                size_t root_size,
                                                wefe_authenticode_result* result,
                                                wefe_error** error);

/* ---- modification -------------------------------------------------------------------- */

WEFE_API wefe_status_t wefe_add_section(wefe_image* image, const char* name, const uint8_t* data,
                                        size_t size, uint32_t characteristics, size_t* section_index,
                                        wefe_error** error);
WEFE_API wefe_status_t wefe_remove_section(wefe_image* image, const char* name, int* removed,
                                           wefe_error** error);
WEFE_API wefe_status_t wefe_rename_section(wefe_image* image, const char* from, const char* to,
                                          wefe_error** error);
WEFE_API wefe_status_t wefe_set_entry_point(wefe_image* image, uint32_t rva, wefe_error** error);
WEFE_API wefe_status_t wefe_patch_bytes(wefe_image* image, uint32_t rva, const uint8_t* data,
                                        size_t size, wefe_error** error);
WEFE_API wefe_status_t wefe_add_export(wefe_image* image, const char* name, uint32_t rva,
                                       wefe_error** error);
WEFE_API wefe_status_t wefe_add_forwarded_export(wefe_image* image, const char* name,
                                                 const char* forwarder, wefe_error** error);
WEFE_API wefe_status_t wefe_add_import(wefe_image* image, const char* library, const char* symbol,
                                       uint16_t hint, uint32_t* iat_rva, wefe_error** error);
WEFE_API wefe_status_t wefe_add_import_ordinal(wefe_image* image, const char* library,
                                               uint16_t ordinal, uint32_t* iat_rva,
                                               wefe_error** error);
WEFE_API wefe_status_t wefe_add_delay_import(wefe_image* image, const char* library,
                                             const char* symbol, uint16_t hint,
                                             uint32_t* iat_rva, wefe_error** error);
WEFE_API wefe_status_t wefe_add_relocation(wefe_image* image, uint32_t rva, uint8_t type,
                                           wefe_error** error);
WEFE_API wefe_status_t wefe_add_resource(wefe_image* image, uint32_t type, uint32_t name,
                                         uint32_t language, const uint8_t* data, size_t size,
                                         wefe_error** error);
WEFE_API wefe_status_t wefe_add_resource_named(wefe_image* image, const char* type,
                                               const char* name, uint32_t language,
                                               const uint8_t* data, size_t size,
                                               wefe_error** error);
WEFE_API wefe_status_t wefe_add_tls_callback(wefe_image* image, uint32_t rva, wefe_error** error);
WEFE_API wefe_status_t wefe_remove_tls_callback(wefe_image* image, uint32_t rva, int* removed,
                                                wefe_error** error);
WEFE_API wefe_status_t wefe_add_guard_cf_function(wefe_image* image, uint32_t rva,
                                                  wefe_error** error);
WEFE_API wefe_status_t wefe_remove_guard_cf_function(wefe_image* image, uint32_t rva,
                                                     int* removed, wefe_error** error);
WEFE_API wefe_status_t wefe_set_guard_cf_function_flags(wefe_image* image, uint32_t rva,
                                                        uint32_t flags, wefe_error** error);
WEFE_API wefe_status_t wefe_register_unwind(wefe_image* image, uint32_t begin, uint32_t end,
                                            wefe_error** error);
WEFE_API wefe_status_t wefe_set_unwind_range(wefe_image* image, uint32_t begin, uint32_t end,
                                             int* updated, wefe_error** error);
WEFE_API wefe_status_t wefe_add_bound_import(wefe_image* image, const char* module,
                                             uint32_t timestamp, wefe_error** error);
WEFE_API wefe_status_t wefe_clear_bound_imports(wefe_image* image, wefe_error** error);
WEFE_API wefe_status_t wefe_set_guard_flags(wefe_image* image, uint32_t flags,
                                            wefe_error** error);
WEFE_API wefe_status_t wefe_set_guard_function_pointers(wefe_image* image, uint64_t check,
                                                        uint64_t dispatch, wefe_error** error);
WEFE_API wefe_status_t wefe_set_code_integrity(wefe_image* image, uint16_t flags,
                                               uint16_t catalog, uint32_t catalog_offset,
                                               wefe_error** error);
WEFE_API wefe_status_t wefe_set_security_cookie(wefe_image* image, uint64_t cookie,
                                                wefe_error** error);
WEFE_API wefe_status_t wefe_add_guard_address_taken_iat(wefe_image* image, uint32_t rva,
                                                        wefe_error** error);
WEFE_API wefe_status_t wefe_remove_guard_address_taken_iat(wefe_image* image, uint32_t rva,
                                                           int* removed, wefe_error** error);
WEFE_API wefe_status_t wefe_add_guard_long_jump(wefe_image* image, uint32_t rva,
                                                wefe_error** error);
WEFE_API wefe_status_t wefe_remove_guard_long_jump(wefe_image* image, uint32_t rva,
                                                   int* removed, wefe_error** error);
WEFE_API wefe_status_t wefe_add_guard_eh_continuation(wefe_image* image, uint32_t rva,
                                                      wefe_error** error);
WEFE_API wefe_status_t wefe_remove_guard_eh_continuation(wefe_image* image, uint32_t rva,
                                                         int* removed, wefe_error** error);
WEFE_API wefe_status_t wefe_add_safeseh_handler(wefe_image* image, uint32_t rva,
                                                wefe_error** error);
WEFE_API wefe_status_t wefe_remove_safeseh_handler(wefe_image* image, uint32_t rva,
                                                   int* removed, wefe_error** error);
WEFE_API wefe_status_t wefe_add_unwind(wefe_image* image, uint32_t begin, uint32_t end,
                                       const uint8_t* info, size_t size, wefe_error** error);
WEFE_API wefe_status_t wefe_remove_unwind(wefe_image* image, uint32_t begin, int* removed,
                                          wefe_error** error);
WEFE_API wefe_status_t wefe_replace_section_data(wefe_image* image, const char* name,
                                                 const uint8_t* data, size_t size,
                                                 wefe_error** error);
WEFE_API wefe_status_t wefe_set_section_characteristics(wefe_image* image, const char* name,
                                                        uint32_t characteristics,
                                                        wefe_error** error);

/* ---- output -------------------------------------------------------------------------- */

typedef struct wefe_write_options {
    int recompute_checksum;
    int preserve_overlay;
    int allow_relayout;
    const char* metadata_section_name;
    int preserve_dos_stub;
    int update_debug_file_offsets;
    int scrub_removed_sections;
    uint32_t timestamp;
    uint32_t section_alignment; /* 0 keeps the image value */
    uint32_t file_alignment;    /* 0 keeps the image value */
} wefe_write_options;

WEFE_API void wefe_write_options_init(wefe_write_options* options);
WEFE_API wefe_status_t wefe_serialize(const wefe_image* image, const wefe_write_options* options,
                                      uint8_t** data, size_t* size, wefe_error** error);
WEFE_API wefe_status_t wefe_save(const wefe_image* image, const wefe_write_options* options,
                                 const char* path, wefe_error** error);
WEFE_API wefe_status_t wefe_serialize_mapped(const wefe_image* image,
                                             const wefe_write_options* options, uint8_t** data,
                                             size_t* size, wefe_error** error);
WEFE_API void wefe_free_bytes(uint8_t* data);

/* ---- transactions -------------------------------------------------------------------- */

typedef struct wefe_transaction wefe_transaction;
WEFE_API wefe_status_t wefe_transaction_begin(wefe_image* image, wefe_transaction** out,
                                              wefe_error** error);
WEFE_API wefe_status_t wefe_transaction_commit(wefe_transaction* transaction, wefe_error** error);
WEFE_API wefe_status_t wefe_transaction_rollback(wefe_transaction* transaction,
                                                 wefe_error** error);
WEFE_API void wefe_transaction_free(wefe_transaction* transaction);

/* ---- validation ---------------------------------------------------------------------- */

WEFE_API wefe_status_t wefe_validate(const wefe_image* image, wefe_report** report,
                                     wefe_error** error);
WEFE_API size_t wefe_report_error_count(const wefe_report* report);
WEFE_API size_t wefe_report_warning_count(const wefe_report* report);
WEFE_API size_t wefe_report_message_count(const wefe_report* report);
WEFE_API const char* wefe_report_message_at(const wefe_report* report, size_t index, int* severity);
WEFE_API void wefe_report_free(wefe_report* report);

#ifdef __cplusplus
} /* extern "C" */
#endif

#endif /* WEFE_CAPI_H */
