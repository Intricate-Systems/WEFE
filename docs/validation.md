# Validation

Validation answers one question: would Windows still load and run this file? It parses the image
again from the model, cross checks what the headers claim against what the directories contain, and
reports every finding with a code, a message and, where possible, an RVA or a file offset.

```cpp
const wefe::ValidationReport report = image.Validate();
if (!report.Ok()) {
    std::printf("%s\n", report.ToString().c_str());
}
```

`Ok()` means no errors were found. Warnings are allowed and do not block a write, because real
images routinely contain things that are legal but unusual.

## Severities

| Severity | Meaning |
| --- | --- |
| `Info` | Worth knowing, not a problem. For example a missing checksum on a file that is still being built. |
| `Warning` | Legal but odd. Unsorted imports, a section that is writable and executable, a missing security cookie. |
| `Error` | The loader would reject the image or a directory is unreadable. |

`Add` and the report helpers are public, so a tool can build its own report with the same types.

## What is checked

Headers and layout:

| Code | Finding |
| --- | --- |
| `header.dos` | DOS magic is missing |
| `header.magic` | the optional header is not PE32+ |
| `header.machine` | the machine is not AMD64 |
| `header.alignment` | section or file alignment is not a valid power of two |
| `header.characteristics` | characteristics contradict the image kind |
| `section.truncated` | raw data extends past the end of the file |
| `section.overlap` | two sections claim the same bytes |
| `section.alignment` | a raw pointer or size is not file aligned |
| `section.name` | a name is not NUL terminated or is duplicated |
| `section.order` | virtual addresses are not ascending |
| `section.permissions` | a section is writable and executable |
| `sections.empty` | there are no sections |
| `entry.missing`, `entry.unmapped` | the entry point is zero or outside every section |

Directories:

| Code | Finding |
| --- | --- |
| `import.unparsed`, `export.unparsed`, `resource.unparsed`, `relocation.unparsed`, `tls.unparsed`, `unwind.unparsed`, `debug.unparsed`, `loadconfig.unparsed`, `clr.unparsed` | a present directory could not be decoded |
| `directory.unmapped`, `directory.size` | the directory RVA or size does not fit the image |
| `directory.security` | the security entry is not a file offset or not 8-byte aligned |
| `import.iat`, `import.hint` | an import thunk or hint/name entry is invalid |
| `export.address`, `export.forwarder` | an export RVA or forwarder string is invalid |
| `relocation.unmapped`, `relocation.truncated` | a relocation points nowhere or its block is cut short |
| `unwind.missing`, `unwind.unmapped`, `unwind.version`, `unwind.malformed` | runtime functions or unwind records are inconsistent |
| `tls.callback` | a TLS callback RVA is not mapped |
| `checksum.missing`, `checksum.mismatch` | the stored checksum is zero or does not match |

Consistency codes (`import.consistency`, `export.consistency`, `resource.consistency`,
`relocation.consistency`, `tls.consistency`, `unwind.consistency`, `debug.consistency`,
`loadconfig.consistency`, `certificate.consistency`, `clr.consistency`) come from each directory's
own `ConsistencyIssues()`, which checks things like a guard table whose count does not match its
entries, a certificate whose length is not a multiple of eight, or a CLR image without a table
stream.

## Tuning the checks

```cpp
wefe::ValidationOptions options;
options.CheckChecksum = false;   // the checksum will be written later
options.CheckUnwind = false;     // skip unwind cross checks on images without exception data
options.ReportMinorIssues = false;
const wefe::ValidationReport report = image.Validate(options);
```

`ReportMinorIssues` covers the findings that are legal but worth mentioning. Turning it off gives
you a short list of things that are actually broken.

## In a build or CI pipeline

```cpp
wefe::PeImage image = wefe::PeImage::FromFile(path);
const wefe::ValidationReport report = image.Validate();
for (const wefe::Diagnostic& diagnostic : report.Diagnostics) {
    std::fprintf(stderr, "%s\n", diagnostic.ToString().c_str());
}
return report.Ok() ? 0 : 1;
```

The CLI does the same thing and exits with 1 on errors:

```sh
wefe validate app.exe || exit 1
```

## What validation does not promise

Validation checks structure and internal consistency. It does not prove the code runs, it does not
verify certificate trust, and it does not check that the image matches a known good build. An image
can validate cleanly and still crash once loaded, which is why the tests also round trip every
modification through the writer and parse the result again.
