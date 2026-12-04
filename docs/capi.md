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
| Load config | `wefe_has_load_config`, `wefe_security_cookie`, `wefe_guard_flags`, `wefe_guard_cf_function_count`, `wefe_guard_cf_function_at` |
| Unwind | `wefe_runtime_function_count`, `wefe_runtime_function_at` |
| Certificates | `wefe_certificate_count`, `wefe_certificate_at`, `wefe_verify_signature_digest` |
| CLR | `wefe_clr_version`, `wefe_clr_module_name`, `wefe_clr_table_row_count` |

`wefe_verify_signature_digest` returns 1 when the digest inside the signature matches the current
bytes of the image, and 0 when the image is unsigned or the digest does not match. It does not
validate the certificate chain.

## Modification

```c
wefe_add_export(image, "Entry", 0x1000, &error);
wefe_add_import(image, "USER32.dll", "MessageBoxA", 0, &iat_rva, &error);
wefe_add_relocation(image, rva, WEFE_RELOC_DIR64, &error);
wefe_patch_bytes(image, rva, bytes, size, &error);
wefe_set_entry_point(image, rva, &error);
wefe_add_bound_import(image, "KERNEL32.dll", 0x65432100u, &error);
wefe_clear_bound_imports(image, &error);
```

Adding an import writes the IAT slot RVA to the out parameter. That address is reserved when the
call happens, so you can embed it in code before the file exists.

## Output

```c
wefe_write_options options;
wefe_write_options_init(&options);
options.recompute_checksum = 1;
options.allow_relayout = 0;
options.metadata_section_name = ".wefedata";

uint8_t* data = NULL;
size_t size = 0;
if (wefe_serialize(image, &options, &data, &size, &error) == WEFE_OK) {
    fwrite(data, 1, size, stdout);
    wefe_free_bytes(data);
}
wefe_save(image, &options, "out.exe", &error);
```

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
