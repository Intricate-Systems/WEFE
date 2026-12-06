# Reconstruction

Writing a file is the part where a binary library either keeps its promises or quietly loses data.
WEFE follows three rules: existing sections keep their place by default, changed directories are
published somewhere new instead of being patched in place, and anything WEFE did not understand is
copied through untouched.

## Append only by default

The writer starts from the original section table. Sections that did not change keep their file
offset and their raw size. New sections are placed after the last existing one. Nothing is moved,
so every RVA and every file offset that already exists in the image stays correct.

This matters for code that was linked against fixed addresses. Bytes between sections and padding
inside the header region are copied from the original file, so an unmodified write keeps them even
though they belong to no section. If a section grew in place and there is no room, the write fails
with `ErrorCode::LayoutConflict` instead of silently overlapping something. Setting
`WriteOptions::AllowRelayout` changes the policy: every section is repacked in order, new offsets
and RVAs are assigned, and `WriteResult::RelaidOut` is set so the caller knows that addresses
moved.

Republishing metadata adds one section header. If that header would no longer fit in front of the
first section's raw data, the writer repacks automatically even without `AllowRelayout`, because
the alternative is writing the section table over real bytes.

## Directory republishing

Directories are not patched in place. When a directory is marked as modified, the writer serializes
it into a `DirectoryBlob`, packs all blobs into one new section, and then points the data directory
entry at it.

The metadata section is named `.wefedata` by default. Section names are limited to eight characters,
so the default name is truncated to `.wefedat`. If a section with the chosen name already exists,
the writer appends a number and tries again, which is how several rebuilds of the same image can
coexist. `WriteOptions::MetadataSectionName` changes the base name.

The metadata section is included in `SizeOfHeaders` and in `NumberOfSections`, and its data is
file aligned. A rebuilt directory that is smaller than the original leaves the original bytes in
place; nothing is truncated.

Inside a blob, pointers are stored as offsets from the blob start and listed as patches. When the
writer knows the final base RVA it resolves each patch in one pass:

| Patch kind | Field |
| --- | --- |
| `Rva` | 32-bit RVA inside the rebuilt directory |
| `Va` | 64-bit absolute address |
| `FileOffsetFromRva` | 32-bit file offset of an RVA |
| `RvaWithHighBit` | exception handler RVA with the scope-table flag |
| `RvaToVa` | value that was an RVA and must become an absolute address |

Data that lives outside the blob (strings kept from the original file, for example) needs no patch,
because those bytes do not move. This split is what lets a rebuilt export directory reference
existing name strings without copying them.

## What is preserved

* The DOS stub, unless `PreserveDosStub` is off.
* The overlay, including the bytes around the certificate table. `PreserveOverlay` controls this.
* The certificate chain, unless it was modified.
* CLR metadata, byte for byte, unless a table or heap was edited. Edited metadata is rebuilt into
the same metadata section and the CLR header is patched to point at its new RVA and size.
* Every directory that was not touched, byte for byte.
* The `Rich` header block.
* COFF symbols and their string table, with `PointerToSymbolTable` remapped when the overlay moves.
* Section contents, including padding.
* Gaps between sections and padding inside the header region.

Certificate bytes are preserved by default, but a modification that covers signed bytes makes the
signature invalid. `WriteResult::SignatureInvalidated` is set when that happens and
`SignatureStateOf()` then returns `InvalidatedByModification`; WEFE does not pretend the file is
still signed. Rewriting CLR metadata changes signed bytes too, so a strong name signature or an
Authenticode signature no longer covers the output; `VerifyAuthenticode` reports the digest
mismatch instead of accepting the old signature.

When something cannot be preserved, it is named. `WriteResult::Discarded` lists each dropped piece,
for example an overlay that the caller asked to drop. Nothing is lost without a line of text saying
so.

## Checksum and other header fields

`WriteOptions::RecomputeChecksum` defaults to true and recomputes the standard PE checksum after the
file is assembled. `WriteOptions::Timestamp` overwrites the COFF timestamp when it is non-zero.
`UpdateDebugFileOffsets` keeps the debug directory's file pointers consistent when a payload is
rebuilt and moves. `ScrubRemovedSections` zeroes the bytes of removed sections instead of leaving
old contents behind. `DeclaredSize` controls the directory entry size for a rebuilt directory; the
exception directory uses the runtime function table size, not the size of the unwind payloads it
references.

## Determinism

Writing the same image twice with the same options produces the same bytes. There is no randomness,
no clock read and no dependence on hash table order: blobs are built in a fixed directory order and
the writer lays them out in that same order. The test suite relies on this, and it is also what
makes a no-op write byte identical to its input when `RecomputeChecksum` is off; with it on, only
the PE checksum field changes. A serialize, reparse, serialize cycle on a modified image produces
the same bytes as the first write, which is checked by the tests.

## Reading the result back

```cpp
wefe::WriteResult result = image.Build();
wefe::PeImage written = wefe::PeImage::FromBytes(std::move(result.Data));
const wefe::ValidationReport report = written.Validate();
```

Round tripping through `FromBytes` is the honest check. If the file still parses, still validates
and still resolves every directory it claims, the rebuild worked. The test suite does exactly that
for every modification it exercises.
