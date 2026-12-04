# Reconstruction

Writing a file is the part where a binary library either keeps its promises or quietly loses data.
WEFE follows three rules: existing sections keep their place by default, changed directories are
published somewhere new instead of being patched in place, and anything WEFE did not understand is
copied through untouched.

## Append only by default

The writer starts from the original section table. Sections that did not change keep their file
offset and their raw size. New sections are placed after the last existing one. Nothing is moved,
so every RVA and every file offset that already exists in the image stays correct.

This matters for code that was linked against fixed addresses. If a section grew in place and there
is no room, the write fails with `ErrorCode::LayoutConflict` instead of silently overlapping
something. Setting `WriteOptions::AllowRelayout` changes the policy: every section is repacked in
order, new offsets and RVAs are assigned, and `WriteResult::RelaidOut` is set so the caller knows
that addresses moved.

## Directory republishing

Directories are not patched in place. When a directory is marked as modified, the writer serializes
it into a `DirectoryBlob`, packs all blobs into one new section, and then points the data directory
entry at it.

The metadata section is named `.wefedata` by default. Section names are limited to eight characters,
so the default name is truncated to `.wefedat`. If a section with the chosen name already exists,
the writer appends a number and tries again, which is how several rebuilds of the same image can
coexist. `WriteOptions::MetadataSectionName` changes the base name.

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
* Every directory that was not touched, byte for byte.
* The `Rich` header block.
* Section contents, including padding.

When something cannot be preserved, it is named. `WriteResult::Discarded` lists each dropped piece,
for example an overlay that the caller asked to drop. Nothing is lost without a line of text saying
so.

## Checksum and other header fields

`WriteOptions::RecomputeChecksum` defaults to true and recomputes the standard PE checksum after the
file is assembled. `WriteOptions::Timestamp` overwrites the COFF timestamp when it is non-zero.
`UpdateDebugFileOffsets` keeps the debug directory's file pointers consistent when a payload is
rebuilt and moves. `ScrubRemovedSections` zeroes the bytes of removed sections instead of leaving
old contents behind.

## Determinism

Writing the same image twice with the same options produces the same bytes. There is no randomness,
no clock read and no dependence on hash table order: blobs are built in a fixed directory order and
the writer lays them out in that same order. The test suite relies on this, and it is also what
makes a no-op write byte identical to its input.

## Reading the result back

```cpp
wefe::WriteResult result = image.Build();
wefe::PeImage written = wefe::PeImage::FromBytes(std::move(result.Data));
const wefe::ValidationReport report = written.Validate();
```

Round tripping through `FromBytes` is the honest check. If the file still parses, still validates
and still resolves every directory it claims, the rebuild worked. The test suite does exactly that
for every modification it exercises.
