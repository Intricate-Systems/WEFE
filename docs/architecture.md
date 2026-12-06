# Architecture

WEFE is built around one idea: an image is a single owned model, and everything else is a view of
that model. Parsing fills the model, edits change the model, and writing turns the model back into
a file. There is no second representation of a directory and no global parser state, so two images
can be open at the same time without interfering.

## PeImage

`wefe::PeImage` owns the file bytes, the parsed headers, the section table, the overlay and one
lazily created object per data directory.

Headers are always parsed. Directories are parsed the first time you ask for them:

```cpp
image.Directory(wefe::DirectoryIndex::Reloc);   // raw directory entry, always available
image.RelocationDirectory();                    // parses the blocks on first call
```

Every directory object follows the same shape. `Present()` says the directory entry is non-zero,
`Parsed()` says the structure was understood, `Modified()` says WEFE changed it, `Warning()` says
why a directory is only partly understood, and `Status()` returns the whole picture as a
`DirectoryStatus` with a `State()` that can be `Absent`, `Preserved`, `Unparsed`, `Parsed`,
`PartiallyParsed`, `Malformed` or `Rebuilt`.

A directory that cannot be decoded is never dropped silently. The parse stops at the damaged point,
keeps what it understood, sets a warning and leaves `Parsed()` false, so a caller can decide between
preserving the bytes and refusing to write.

The model keeps the original file bytes for the whole lifetime of the object. That is what makes
byte-for-byte preservation possible: anything WEFE does not touch is copied from the original file
rather than regenerated.

COFF symbols and their string table are parsed on demand from those original bytes and are
read-only. They are preserved rather than regenerated, and the writer adjusts the symbol table
pointer when the overlay moves.

## Sections

`wefe::Section` owns its header and its raw data. Edits go through `AppendData`, `Patch`,
`SetData` or `ResizeRaw`, and the section marks itself dirty. Map lookups such as
`FindSectionByRva` and `OffsetFromRva` are answered from the section table, so they stay correct
after a section is added.

`AcquireDataSection` returns a section with a name you pick (`.wefeimp` and `.wefetls` are the
usual ones) and creates it if needed. Injected imports, TLS index slots, metadata and injected code
all live in sections created this way, which keeps the original sections untouched.

## Writing

`wefe::ImageWriter` is the only component that produces file bytes. It works in three steps.

1. Take a copy of the section table and pad each section to the file alignment.
2. Rebuild the directories that are marked as modified. Each rebuilt directory is a
   `DirectoryBlob`, a byte buffer plus a list of fields that hold RVAs, VAs or file offsets. The
   writer places all blobs in one appended section, then resolves every recorded field for the
   final location of that blob.
3. Lay out the file: headers, sections, overlay, certificate table, checksum.

The writer copies the original file up to the overlay when the layout is not repacked, so gaps
between sections and any padding inside the header region survive even though they are not part of
any section. Removed sections have their old byte ranges scrubbed when
`WriteOptions::ScrubRemovedSections` is on. If republishing metadata needs one more section header
and the table would no longer fit before the first section's raw data, the writer repacks the file
instead of writing headers over section bytes.

The default layout policy is append only. Existing sections keep their file offsets, new sections
go after the last one, and rebuilt directories go into a new metadata section. That policy is what
makes the result safe for code that was already linked against fixed RVAs. When a section has to
grow and there is no room, the write fails with `ErrorCode::LayoutConflict` unless the caller sets
`WriteOptions::AllowRelayout`, in which case the writer repacks every section and reports it in
`WriteResult::RelaidOut`.

## Directory blobs

A `DirectoryBlob` stores internal pointers relative to the start of the blob and remembers where
they are:

```cpp
blob.PutU32(offset, tableRva);   // placeholder built from the image's current layout
blob.AddRvaPatch(offset);        // the writer turns this into a real RVA later
```

`PatchKind` covers the cases that appear in PE files: plain RVAs, absolute VAs, file offsets
derived from an RVA, the high-bit RVA used by exception handlers, and RVAs that have to become VAs.
When the writer knows where the blob lands, it walks the patch list once and fixes every field.
Directories that point at parts of the original file (cloned strings, for example) do not need a
patch, because those bytes do not move.

This is why directories can be rebuilt without a separate linker or a fixed layout pass: the blob
is position independent until the writer places it.

## Transactions

`PeImage::Transaction()` takes a deep clone of the whole image and returns an `ImageTransaction`.
Edits continue to happen on the live image. `Commit()` throws the snapshot away; `Rollback()`
replaces the live image with the snapshot; the destructor rolls back if neither was called, so an
exception in the middle of a transformation cannot leave a half-edited image behind. The clone is
the entire model, not a reparse of bytes, so a rollback also restores warnings, parsed directories
and pending edits exactly as they were.

Only one transaction can be open at a time. A rollback invalidates references to directory objects
obtained before it, because the objects belong to the replaced model.

## Instrumentation

`wefe::Instrumenter` sits on top of `PeImage` and does the bookkeeping that code injection needs:

* it creates or reuses the injection section,
* it emits bytes and returns the RVA they will have,
* it installs an entry point trampoline or a function hook,
* it registers unwind data, guard CF entries and new exports for the injected code.

It does not try to understand instruction boundaries. If you hook a function you are responsible
for knowing that the first five bytes can be replaced, and for relocating whatever was there. The
`CodeWriter` class and the helpers in `wefe/x64.hpp` cover the encodings needed for stubs,
trampolines and jumps.

## Builder

`wefe::ImageBuilder` makes complete images from a description: sections, imports, exports,
relocations, TLS and headers. The test suite uses it so that tests do not depend on a Windows
toolchain or on checked-in binaries, and tools can use it to create fixtures with known contents.

## Error handling

`wefe::Error` carries an `ErrorCode` and a message. Codes that mean "this input is broken"
(for example `TruncatedData`, `InvalidPeSignature`, `UnmappedRva`) are distinct from codes that mean
"this operation is not possible" (for example `LayoutConflict`, `UnsupportedFormat`). The C ABI
converts the same error into a heap allocated `wefe_error` with a numeric code, a message and a
free function.

No component calls `abort`, `assert` or `exit` on input driven paths. Allocation failures surface
as `std::bad_alloc`, which the C ABI catches and reports as `ErrorCode::InternalFailure` with the
allocation message, rather than letting an exception cross the ABI boundary.
