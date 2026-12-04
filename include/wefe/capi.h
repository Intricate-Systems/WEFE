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
WEFE_API wefe_status_t wefe_export_at(const wefe_image* image, size_t index, const char** name,
                                      uint32_t* ordinal, uint32_t* address, int* is_forwarder,
                                      const char** forwarder);

WEFE_API size_t wefe_import_library_count(const wefe_image* image);
WEFE_API const char* wefe_import_library_name(const wefe_image* image, size_t index);
WEFE_API size_t wefe_import_symbol_count(const wefe_image* image, size_t library_index);
WEFE_API wefe_status_t wefe_import_symbol_at(const wefe_image* image, size_t library_index,
                                             size_t symbol_index, const char** name,
                                             uint16_t* ordinal, uint16_t* hint, int* by_ordinal,
                                             uint32_t* iat_rva);

WEFE_API size_t wefe_relocation_count(const wefe_image* image);
WEFE_API wefe_status_t wefe_relocation_at(const wefe_image* image, size_t index, uint32_t* address,
                                          uint8_t* type);

WEFE_API size_t wefe_resource_count(const wefe_image* image);
WEFE_API wefe_status_t wefe_resource_at(const wefe_image* image, size_t index, const char** type,
                                        const char** name, uint32_t* language, size_t* size);

WEFE_API int wefe_has_tls(const wefe_image* image);
WEFE_API size_t wefe_tls_callback_count(const wefe_image* image);
WEFE_API uint32_t wefe_tls_callback_at(const wefe_image* image, size_t index);

WEFE_API size_t wefe_debug_entry_count(const wefe_image* image);
WEFE_API wefe_status_t wefe_debug_entry_at(const wefe_image* image, size_t index, uint32_t* type,
                                           const char** pdb_path, uint32_t* size);

WEFE_API int wefe_has_load_config(const wefe_image* image);
WEFE_API uint64_t wefe_security_cookie(const wefe_image* image);
WEFE_API uint32_t wefe_guard_flags(const wefe_image* image);
WEFE_API size_t wefe_guard_cf_function_count(const wefe_image* image);
WEFE_API uint32_t wefe_guard_cf_function_at(const wefe_image* image, size_t index);

WEFE_API size_t wefe_runtime_function_count(const wefe_image* image);
WEFE_API wefe_status_t wefe_runtime_function_at(const wefe_image* image, size_t index,
                                                uint32_t* begin, uint32_t* end, uint32_t* unwind);

WEFE_API size_t wefe_certificate_count(const wefe_image* image);
WEFE_API wefe_status_t wefe_certificate_at(const wefe_image* image, size_t index, uint16_t* type,
                                           const uint8_t** data, size_t* size);

WEFE_API size_t wefe_delay_import_count(const wefe_image* image);
WEFE_API const char* wefe_delay_import_name(const wefe_image* image, size_t index);
WEFE_API size_t wefe_delay_import_symbol_count(const wefe_image* image, size_t index);

WEFE_API size_t wefe_bound_import_count(const wefe_image* image);
WEFE_API wefe_status_t wefe_bound_import_at(const wefe_image* image, size_t index,
                                            const char** module, uint32_t* timestamp,
                                            uint16_t* forwarder_count);

WEFE_API const char* wefe_clr_version(const wefe_image* image);
WEFE_API const char* wefe_clr_module_name(const wefe_image* image);
WEFE_API uint32_t wefe_clr_table_row_count(const wefe_image* image, uint8_t table);

/* Returns 1 when the digest stored in the signature matches the image contents. */
WEFE_API int wefe_verify_signature_digest(const wefe_image* image);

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
WEFE_API wefe_status_t wefe_add_relocation(wefe_image* image, uint32_t rva, uint8_t type,
                                           wefe_error** error);
WEFE_API wefe_status_t wefe_add_resource(wefe_image* image, uint32_t type, uint32_t name,
                                         uint32_t language, const uint8_t* data, size_t size,
                                         wefe_error** error);
WEFE_API wefe_status_t wefe_add_tls_callback(wefe_image* image, uint32_t rva, wefe_error** error);
WEFE_API wefe_status_t wefe_add_guard_cf_function(wefe_image* image, uint32_t rva,
                                                  wefe_error** error);
WEFE_API wefe_status_t wefe_register_unwind(wefe_image* image, uint32_t begin, uint32_t end,
                                            wefe_error** error);
WEFE_API wefe_status_t wefe_add_bound_import(wefe_image* image, const char* module,
                                             uint32_t timestamp, wefe_error** error);
WEFE_API wefe_status_t wefe_clear_bound_imports(wefe_image* image, wefe_error** error);

/* ---- output -------------------------------------------------------------------------- */

typedef struct wefe_write_options {
    int recompute_checksum;
    int preserve_overlay;
    int allow_relayout;
    const char* metadata_section_name;
} wefe_write_options;

WEFE_API void wefe_write_options_init(wefe_write_options* options);
WEFE_API wefe_status_t wefe_serialize(const wefe_image* image, const wefe_write_options* options,
                                      uint8_t** data, size_t* size, wefe_error** error);
WEFE_API wefe_status_t wefe_save(const wefe_image* image, const wefe_write_options* options,
                                 const char* path, wefe_error** error);
WEFE_API void wefe_free_bytes(uint8_t* data);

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
