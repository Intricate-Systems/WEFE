# C ABI

`include/wefe/capi.h` is the stable C interface. It is plain C99, it exports only functions, and it
hides every C++ type behind opaque handles. A C program needs no C++ compiler to link against it,
only the library.

```c
#include "wefe/capi.h"

wefe_image* image = NULL;
wefe_error* error = NULL;
if (wefe_image_open("app.exe", &image, &error) != WEFE_OK) {
    fprintf(stderr, "%s\n", wefe_error_message(error));
    wefe_error_free(error);
    return 1;
}
wefe_image_free(image);
```

## Ownership

Three rules cover the whole header.

* `wefe_image*` is owned by the caller and released with `wefe_image_free`.
* Strings and byte pointers returned by getters point into the image and stay valid until the image
  is freed or modified. Copy them if you need them longer.
* Buffers that the library allocates for you, such as `wefe_error`, `wefe_report` and the output of
  `wefe_serialize`, come with their own free function.

Passing a null handle to a getter is allowed and returns zero or an empty string. Passing a null
handle to a function that changes the image returns `WEFE_ERROR`.

## Errors

Every function that can fail takes a `wefe_error**` as its last argument. On failure it stores a
freshly allocated error and returns `WEFE_ERROR`. The error holds a numeric code, a message and a
free function:

```c
int code = wefe_error_code(error);
const char* name = wefe_error_code_name(code);
```

`wefe_error_code_name` returns a stable name such as `LayoutConflict` or `TruncatedData`, which is
what you want to compare against or log. The numeric values match `wefe::ErrorCode` in the C++
header.

## Inspection

```c
const char* version = wefe_version_string();
uint16_t machine = wefe_image_machine(image);
uint32_t entry = wefe_image_entry_point(image);
int managed = wefe_image_is_managed(image);

for (size_t i = 0; i < wefe_section_count(image); ++i) {
    const char* name = wefe_section_name(image, i);
    uint32_t rva = wefe_section_virtual_address(image, i);
    size_t size = 0;
    const uint8_t* data = wefe_section_data(image, i, &size);
    (void)name; (void)rva; (void)data; (void)size;
}
```

Indexed getters return `WEFE_ERROR` when the index is out of range. Count functions return zero
for a null image, so a loop like the one above is safe.

## Directories

The C ABI covers every parsed directory:

| Group | Functions |
| --- | --- |
| Exports | `wefe_export_count`, `wefe_export_at` |
| Imports | `wefe_import_library_count`, `wefe_import_library_name`, `wefe_import_symbol_count`, `wefe_import_symbol_at` |
| Delay imports | `wefe_delay_import_count`, `wefe_delay_import_name`, `wefe_delay_import_symbol_count` |
| Bound imports | `wefe_bound_import_count`, `wefe_bound_import_at` |
| Relocations | `wefe_relocation_count`, `wefe_relocation_at` |
| Resources | `wefe_resource_count`, `wefe_resource_at` |
| TLS | `wefe_has_tls`, `wefe_tls_callback_count`, `wefe_tls_callback_at` |
| Debug | `wefe_debug_entry_count`, `wefe_debug_entry_at` |
| Load config | `wefe_has_load_config`, `wefe_load_config_structure_size`, `wefe_load_config_trailing`, `wefe_security_cookie`, `wefe_guard_flags`, `wefe_guard_cf_enabled`, `wefe_guard_cf_function_count`, `wefe_guard_cf_function_at`, `wefe_guard_cf_function_flags_at`, `wefe_guard_cf_check_function`, `wefe_guard_cf_dispatch_function`, `wefe_guard_xfg_check_function`, `wefe_guard_xfg_dispatch_function`, `wefe_guard_xfg_table_dispatch_function`, `wefe_guard_memcpy_function`, `wefe_uma_function_pointers`, `wefe_enclave_import_count`, `wefe_enclave_policy_flags`, `wefe_enclave_size`, `wefe_volatile_access_count`, `wefe_volatile_access_at`, `wefe_volatile_range_count`, `wefe_volatile_range_at`, `wefe_dynamic_relocation_block_count`, `wefe_dynamic_relocation_block_at`, `wefe_guard_function_stride`, `wefe_guard_address_taken_iat_count`, `wefe_guard_address_taken_iat_at`, `wefe_guard_long_jump_count`, `wefe_guard_long_jump_at`, `wefe_guard_eh_continuation_count`, `wefe_guard_eh_continuation_at`, `wefe_se_handler_table`, `wefe_se_handler_count`, `wefe_safe_seh_enabled`, `wefe_safe_seh_handler_count`, `wefe_safe_seh_handler_at`, `wefe_code_integrity_flags`, `wefe_code_integrity_catalog`, `wefe_code_integrity_catalog_offset` |
| Unwind | `wefe_runtime_function_count`, `wefe_runtime_function_at`, `wefe_unwind_code_count`, `wefe_unwind_info`, `wefe_unwind_code_at`, `wefe_scope_entry_at`, `wefe_funcinfo_summary`, `wefe_try_block_at`, `wefe_catch_handler_at` |
| COFF | `wefe_has_coff_symbols`, `wefe_coff_symbol_count`, `wefe_coff_symbol_at`, `wefe_coff_string_count`, `wefe_coff_string_at` |
| Certificates | `wefe_certificate_count`, `wefe_certificate_at`, `wefe_verify_signature_digest`, `wefe_verify_authenticode`, `wefe_authenticode_result_init` |
| CLR | `wefe_clr_version`, `wefe_clr_module_name`, `wefe_clr_metadata`, `wefe_clr_stream_count`, `wefe_clr_stream_at`, `wefe_clr_table_row_count`, `wefe_clr_table_cell`, `wefe_clr_set_module_name`, `wefe_clr_serialize_metadata` |

`wefe_verify_signature_digest` returns 1 when the digest inside the signature matches the current
bytes of the image, and 0 when the image is unsigned or the digest does not match.
`wefe_signature_state` returns the richer `wefe::SignatureState` value: 0 unsigned, 1 digest
matches, 2 digest mismatch, 3 invalidated by an in-memory modification.

```c
wefe_authenticode_result verification;
wefe_authenticode_result_init(&verification);
wefe_verify_authenticode(image, root_der, root_size, &verification, &error);
if (verification.signature_verified && verification.chain_verified) {
    /* verification.signer_subject, verification.reason are fixed 256 byte buffers */
}
```

`wefe_verify_authenticode` checks the digest binding, the RSA signature over the authenticated
attributes and the certificate chain. `root_der` is an optional DER trust anchor; without one,
`chain_verified` reports the cryptographic chain and `root_trusted` stays 0.

## P/Invoke audit

```c
char system[4][1024];
const size_t system_count = wefe_pinvoke_default_search_directories(1, system, 4); /* x86 */
wefe_pinvoke_report* report = NULL;
/* -1 detects the target architecture, 1 forces x86, which searches SysWOW64. */
if (wefe_pinvoke_audit_ex(image, (const char* const*)system, system_count, 1, &report, &error) ==
    WEFE_OK) {
    for (size_t i = 0; i < wefe_pinvoke_binding_count(report); ++i) {
        wefe_pinvoke_binding binding;
        if (wefe_pinvoke_binding_at(report, i, &binding) == WEFE_OK && !binding.resolved) {
            /* binding.managed_method and binding.entry_point name the broken declaration */
        }
    }
    int ok = wefe_pinvoke_ok(report);
    wefe_pinvoke_report_free(report);
}
```

The C report exposes the same bindings as the C++ API: resolution, ordinal, forwarder chain,
architecture and signature flags, plus the calling convention and charset as the raw enum values.
Return types are truncated into a fixed buffer and parameter types are not exposed; use the C++ API
when you need the full managed signature. Issue severity is 0 for info, 1 for warning and 2 for
error.

`wefe_pinvoke_struct_count` and `wefe_pinvoke_struct_at` return the CLR layout of each value type
used in a signature (size, pack, explicit layout, blittability, pointer-size dependence), and
`wefe_pinvoke_struct_field_at` walks the fields with their offsets and sizes.
`wefe_pinvoke_default_search_directories` fills a caller array with the same directories
`DefaultNativeSearchDirectories` returns, so a C caller does not have to hardcode System32.

## Modification

```c
wefe_add_export(image, "Entry", 0x1000, &error);
wefe_add_import(image, "USER32.dll", "MessageBoxA", 0, &iat_rva, &error);
wefe_add_relocation(image, rva, WEFE_RELOC_DIR64, &error);
wefe_patch_bytes(image, rva, bytes, size, &error);
wefe_set_entry_point(image, rva, &error);
wefe_add_bound_import(image, "KERNEL32.dll", 0x65432100u, &error);
wefe_clear_bound_imports(image, &error);
wefe_set_guard_flags(image, 0x00000400u, &error); // CF function table present
wefe_set_guard_function_pointers(image, check_va, dispatch_va, &error);
wefe_add_guard_cf_function(image, rva, &error);
wefe_set_guard_cf_function_flags(image, rva, 1, &error);
wefe_remove_guard_cf_function(image, rva, &removed, &error);
wefe_set_security_cookie(image, cookie, &error);
wefe_add_guard_address_taken_iat(image, iat_rva, &error);
wefe_remove_guard_address_taken_iat(image, iat_rva, &removed, &error);
wefe_add_guard_long_jump(image, rva, &error);
wefe_add_guard_eh_continuation(image, rva, &error);
wefe_add_safeseh_handler(image, rva, &error);
wefe_remove_safeseh_handler(image, rva, &removed, &error);
wefe_set_code_integrity(image, 0, 0, 0, &error);
wefe_add_unwind(image, begin_rva, end_rva, info, info_size, &error);
wefe_set_unwind_range(image, begin_rva, new_end_rva, &updated, &error);
wefe_remove_unwind(image, begin_rva, &removed, &error);
wefe_add_tls_callback(image, rva, &error);
wefe_remove_tls_callback(image, rva, &removed, &error);
wefe_add_debug_entry(image, 0, data, size, &error);
wefe_remove_debug_entry(image, index, &removed, &error);
wefe_set_pdb_path(image, "build\\app.pdb", guid, 16, 1, &error);
wefe_add_certificate(image, 2, pkcs7, pkcs7_size, &error);
wefe_remove_certificate(image, 0, &removed, &error);
wefe_clear_certificates(image, &error);
wefe_clr_set_module_name(image, "Renamed.Module", &error);
wefe_clr_serialize_metadata(image, &metadata, &metadata_size, &error);
/* metadata is freed with wefe_free_bytes once serialization has published it */
wefe_replace_section_data(image, ".text", data, size, &error);
wefe_set_section_characteristics(image, ".text", characteristics, &error);
wefe_remove_export(image, "Entry", &removed, &error);
wefe_remove_import_library(image, "USER32.dll", &removed, &error);
```

Adding an import writes the IAT slot RVA to the out parameter. That address is reserved when the
call happens, so you can embed it in code before the file exists.

## Transactions

```c
wefe_transaction* transaction = NULL;
if (wefe_transaction_begin(image, &transaction, &error) == WEFE_OK) {
    wefe_set_guard_flags(image, 0x00000400u, &error);
    wefe_add_guard_cf_function(image, entry, &error);
    wefe_report* report = NULL;
    if (wefe_validate(image, &report, &error) == WEFE_OK && wefe_report_error_count(report) == 0) {
        wefe_transaction_commit(transaction, &error);
    } else {
        wefe_transaction_rollback(transaction, &error);
    }
    wefe_report_free(report);
    wefe_transaction_free(transaction);
}
```

The transaction owns a snapshot of the image. `wefe_transaction_rollback` restores it,
`wefe_transaction_commit` keeps the edits, and `wefe_transaction_free` rolls back if neither was
called. Commit and rollback both release the snapshot, so free the handle afterwards. Only one
transaction may be open on an image at a time; a second `wefe_transaction_begin` returns
`WEFE_ERROR`.

## Output

```c
wefe_write_options options;
wefe_write_options_init(&options);
options.recompute_checksum = 1;
options.preserve_overlay = 1;
options.preserve_dos_stub = 1;
options.allow_relayout = 0;
options.update_debug_file_offsets = 1;
options.scrub_removed_sections = 1;
options.timestamp = 0;                /* keep the original timestamp */
options.section_alignment = 0;        /* keep the image alignment */
options.file_alignment = 0;           /* keep the image alignment */
options.metadata_section_name = ".wefedata";

uint8_t* data = NULL;
size_t size = 0;
if (wefe_serialize(image, &options, &data, &size, &error) == WEFE_OK) {
    fwrite(data, 1, size, stdout);
    wefe_free_bytes(data);
}
wefe_save(image, &options, "out.exe", &error);
```

`wefe_serialize_mapped` produces the loader layout instead of a file: section data is expanded to
`VirtualSize`, gaps are zero filled and the header is padded to `SectionAlignment`. Parse it back
with `wefe_image_from_mapped`.

Passing a null options pointer uses the same defaults as `wefe_write_options_init`.

## Validation

```c
wefe_report* report = NULL;
if (wefe_validate(image, &report, &error) == WEFE_OK) {
    for (size_t i = 0; i < wefe_report_message_count(report); ++i) {
        int severity = 0;
        const char* text = wefe_report_message_at(report, i, &severity);
        printf("%d %s\n", severity, text);
    }
    wefe_report_free(report);
}
```

Severity values match `wefe::Severity`: 0 for info, 1 for warning and 2 for error.

## Threading

An image handle is not thread safe. Reading from one image on several threads at once is not
supported either, because directory parsing is lazy and mutates the image object. Use one image per
thread, or serialize access yourself. Independent images on independent threads are fine.
