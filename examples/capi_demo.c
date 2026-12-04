/* Demonstrates the stable C API: load, inspect, modify, serialize and validate. */

#include <stdio.h>
#include <string.h>

#include "wefe/capi.h"

static void print_error(wefe_error* error) {
    fprintf(stderr, "error %d (%s): %s\n", wefe_error_code(error),
            wefe_error_code_name(wefe_error_code(error)), wefe_error_message(error));
    wefe_error_free(error);
}

int main(int argc, char** argv) {
    wefe_image* image = NULL;
    wefe_error* error = NULL;

    if (argc < 2) {
        fprintf(stderr, "usage: %s <image>\n", argv[0]);
        return 2;
    }

    if (wefe_image_open(argv[1], &image, &error) != WEFE_OK) {
        print_error(error);
        return 1;
    }

    printf("wefe %s\n", wefe_version_string());
    printf("machine %s, kind %s, subsystem %u\n", wefe_machine_name(wefe_image_machine(image)),
           wefe_kind_name(wefe_image_kind(image)), (unsigned)wefe_image_subsystem(image));
    printf("image base 0x%llx, entry point 0x%x\n", (unsigned long long)wefe_image_base(image),
           wefe_image_entry_point(image));
    printf("checksum stored 0x%x computed 0x%x\n", wefe_image_checksum(image),
           wefe_image_computed_checksum(image));

    printf("\nsections (%zu):\n", wefe_section_count(image));
    for (size_t index = 0; index < wefe_section_count(image); ++index) {
        size_t size = 0;
        wefe_section_data(image, index, &size);
        printf("  %-10s rva 0x%08x size 0x%08x flags 0x%08x\n", wefe_section_name(image, index),
               wefe_section_virtual_address(image, index), wefe_section_raw_size(image, index),
               wefe_section_characteristics(image, index));
        (void)size;
    }

    printf("\nexports (%zu):\n", wefe_export_count(image));
    for (size_t index = 0; index < wefe_export_count(image); ++index) {
        const char* name = NULL;
        uint32_t ordinal = 0;
        uint32_t address = 0;
        int forwarder = 0;
        const char* forwarder_name = NULL;
        if (wefe_export_at(image, index, &name, &ordinal, &address, &forwarder, &forwarder_name) ==
            WEFE_OK) {
            printf("  [%u] %s at 0x%x%s%s\n", ordinal, name, address, forwarder ? " -> " : "",
                   forwarder ? forwarder_name : "");
        }
    }

    printf("\nimports (%zu libraries):\n", wefe_import_library_count(image));
    for (size_t library = 0; library < wefe_import_library_count(image); ++library) {
        printf("  %s (%zu symbols)\n", wefe_import_library_name(image, library),
               wefe_import_symbol_count(image, library));
    }

    /* Add a section and an import, then serialize the modified image. */
    {
        static const uint8_t payload[] = {0xDE, 0xAD, 0xBE, 0xEF};
        size_t section_index = 0;
        uint32_t iat = 0;
        if (wefe_add_section(image, ".capi", payload, sizeof(payload),
                             WEFE_SCN_CNT_INITIALIZED_DATA | WEFE_SCN_MEM_READ, &section_index,
                             &error) != WEFE_OK) {
            print_error(error);
            wefe_image_free(image);
            return 1;
        }
        if (wefe_add_import(image, "KERNEL32.dll", "Sleep", 0, &iat, &error) != WEFE_OK) {
            print_error(error);
            wefe_image_free(image);
            return 1;
        }
        printf("\nadded section index %zu and import slot 0x%x\n", section_index, iat);
    }

    {
        uint8_t* output = NULL;
        size_t output_size = 0;
        wefe_write_options options;
        wefe_write_options_init(&options);
        if (wefe_serialize(image, &options, &output, &output_size, &error) != WEFE_OK) {
            print_error(error);
            wefe_image_free(image);
            return 1;
        }
        printf("serialized modified image: %zu bytes\n", output_size);

        {
            wefe_image* reparsed = NULL;
            if (wefe_image_from_memory(output, output_size, &reparsed, &error) == WEFE_OK) {
                wefe_report* report = NULL;
                if (wefe_validate(reparsed, &report, &error) == WEFE_OK) {
                    printf("validation: %zu error(s), %zu warning(s)\n",
                           wefe_report_error_count(report), wefe_report_warning_count(report));
                    wefe_report_free(report);
                } else {
                    print_error(error);
                }
                wefe_image_free(reparsed);
            } else {
                print_error(error);
            }
        }
        wefe_free_bytes(output);
    }

    wefe_image_free(image);
    return 0;
}
