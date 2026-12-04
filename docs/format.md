# Format notes

This is a short reference for the structures WEFE reads and writes. It only covers what the code
actually touches, and it points out the places where the PE format has details that are easy to get
wrong. Everything here is little endian, and every structure is PE32+ (64-bit).

## Headers

The file starts with the DOS header, whose only important fields are the magic (`MZ`) and the offset
of the PE signature at `0x3C`. Bytes between the end of the DOS header and the signature are the DOS
stub. WEFE keeps them as an opaque block and writes them back unchanged.

The PE signature (`PE\0\0`) is followed by the COFF header and the optional header. WEFE accepts the
PE32+ magic only (`0x20B`). The optional header covers the entry point, image base, section and file
alignment, stack and heap sizes, subsystem, DLL characteristics, the checksum at offset 64 and the
data directory table at offset 112.

Sections follow the optional header. WEFE validates the names (eight bytes, no leading NUL and no
duplicate), the alignment of raw pointers and sizes, and the relationship between `SizeOfImage` and
the section extents. It recalculates `SizeOfImage` and `SizeOfHeaders` when it writes.

## Imports

The import directory is an array of 20-byte descriptors followed by a zero descriptor:

```text
OriginalFirstThunk   RVA of the lookup table (ILT)
TimeDateStamp        zero for normal imports
ForwarderChain       chain index for forwarded imports
Name                 RVA of the DLL name
FirstThunk           RVA of the address table (IAT)
```

Each table is an array of 64-bit thunks ending with zero. Bit 63 set means "import by ordinal" and
the low 16 bits hold the ordinal. Otherwise the thunk is an RVA of a hint/name entry: a 16-bit hint
followed by the symbol name and a NUL.

When WEFE adds a symbol to an existing DLL it writes a new descriptor for that DLL with its own ILT
and IAT, and keeps a few empty slots after the terminator so more symbols can be appended without
moving anything. That keeps the IAT addresses of existing call sites valid. The new descriptor holds
up to sixteen added symbols; a larger request raises `ErrorCode::LimitExceeded` instead of
producing a half built table.

## Delay imports

Delay import descriptors are 32 bytes:

```text
Attributes           bit 0 set means the fields are RVAs, clear means they are VAs
Name                 RVA of the DLL name
ModuleHandle         RVA of the module handle slot
AddressTable         RVA of the IAT
NameTable            RVA of the INT
BoundAddressTable    RVA of the bound IAT, usually zero
UnloadAddressTable   RVA of the unload IAT, usually zero
TimeDateStamp        zero unless bound
```

WEFE writes RVA-based descriptors, so a descriptor read from a VA-based image is converted when it
is serialized. Symbols are read the same way as normal imports.

## Bound imports

A bound import descriptor is 8 bytes:

```text
TimeDateStamp         build timestamp of the DLL the image was bound against
OffsetModuleName      offset of the module name, relative to the directory start
NumberOfModuleForwarderRefs
```

Each descriptor is followed by its forwarder entries, which are 8 bytes each: a timestamp followed
by four zero bytes. The array ends with a zeroed descriptor. Module names live after the descriptor
array, and the offsets are counted from the beginning of the directory, not from the start of the
file.

WEFE reads the whole chain, including forwarder timestamps, and writes it back in the same shape.
Bound imports are only valid for one exact build of the target DLL, so WEFE offers `Clear()` and
`Add()` but does not try to recompute timestamps for you.

## Exports

The export directory holds the module name, the ordinal base, counts and three arrays: function
RVAs, name RVAs and name ordinals. An entry whose function RVA falls inside the export directory
itself is a forwarder, and the RVA points at a string such as `NTDLL.RtlAllocateHeap`.

WEFE derives the ordinal of every named export from the name ordinal array, resolves forwarder
strings, and can add both normal and forwarded exports. When it rebuilds the directory it keeps the
original ordinal base and sorts the arrays the way the loader expects.

## Base relocations

Relocations are stored in blocks:

```text
PageRVA              page base the entries apply to
BlockSize            size of the block including this header
entries              16-bit values: top 4 bits type, low 12 bits offset
```

WEFE handles the AMD64 types: `ABSOLUTE` (0, padding), `HIGH` (1), `LOW` (2), `HIGHLOW` (3),
`HIGHADJ` (4) and `DIR64` (10). Padding entries at the end of a block are not counted as
relocations. Applying relocations in memory is supported and reports overflow when a 32-bit
displacement does not fit after the delta.

## Resources

The resource directory is a tree with three levels: type, name and language. Every node starts with
a header that holds the number of named entries, the number of ID entries, and then 8-byte entries.
An entry stores a name (either an ID or a high-bit flagged offset to a UTF-16 string) and either a
subdirectory offset or a leaf offset, both relative to the resource directory base.

Leaves carry a data RVA, a size and a code page. WEFE parses arbitrary depth, keeps the payload as
opaque bytes, and rebuilds the tree with base-relative offsets. Version information, manifests and
icons are not compiled or interpreted; they are data.

## TLS

The TLS directory holds the start and end of the template, the address of the index, the address of
the callback array and a zero fill size. In PE32+ the template fields are 64-bit values.
`AddressOfCallBacks` is an absolute VA, not an RVA, which is the detail most tools get wrong.

WEFE reads the callback array up to its terminator, can add callbacks, and creates the whole
directory plus its index slot when the image has no TLS at all.

## Exception data

The exception directory is an array of 12-byte runtime function entries:

```text
BeginAddress
EndAddress
UnwindInfoAddress
```

`UnwindInfoAddress` points at a version 1 or 2 `UNWIND_INFO` structure: a version and flags byte, a
prolog size, a count of unwind codes, a frame register byte, then the codes. Codes are two bytes
each, except the ones that carry a 16-bit or 32-bit extra value, and the array is padded to an even
number of slots. WEFE decodes push, allocate, frame pointer, save, epilog, machine frame and
XMM save operations.

An exception handler adds a 4-byte handler RVA after the codes, and the scope table that follows
starts with magic 1, then the entry count and 16-byte entries. Chained records set flag bit 2 and
store a second runtime function entry after the codes.

WEFE can add a leaf record, a record built from pushes, or a record from bytes you supply. It
serializes generated records into the rebuilt directory and patches their RVAs.

## Load configuration

The load configuration starts with its own size, which is how the loader knows how many fields are
present. WEFE understands the structure up to offset `0x140`, including:

* security cookie and SE handler table,
* guard CF check and dispatch pointers, the guard function table and its count,
* the guard flags word, where the top four bits give the extra bytes per table entry,
* address taken IAT, long jump target, EH continuation, XFG and memcpy pointers,
* dynamic value relocation table offset and section,
* enclave and volatile metadata pointers.

Fields beyond `0x140` are kept as trailing bytes and written back unchanged, so a newer structure
revision survives a rebuild even though WEFE does not interpret it.

## Debug entries

The debug directory is an array of 28-byte entries with type, size, address and file pointer fields.
WEFE handles CodeView records (`RSDS` with GUID, age and PDB path, and `NB10` with signature, offset
and age), POGO and SPGO records, and VC feature records. Reproducible build information is kept as
raw payload. When the writer moves a payload it updates the file pointer field unless
`WriteOptions::UpdateDebugFileOffsets` is off.

## Certificates

The security directory is not an RVA. Its address is a file offset and its size covers the whole
`WIN_CERTIFICATE` chain:

```text
dwLength             length including this header
wRevision            0x0100 or 0x0200
wCertificateType     0x0002 for PKCS#7 signed data
bCertificate         DER encoded PKCS#7
```

Entries start on 8-byte boundaries and the chain is padded to 8 bytes.

The Authenticode digest is computed over the file with the checksum field and the security
directory entry zeroed, sections hashed in ascending file offset order, the overlay hashed up to the
certificate table, and the header size padding appended. `ComputeAuthenticodeDigest` implements that
walk for SHA-256 and SHA-1.

`ExtractAuthenticodeDigest` walks the DER of the signature down to the `SpcIndirectDataContent`
digest, and `VerifyAuthenticodeDigest` compares it with the digest of the current bytes. That check
tells you whether the signature covers this file. It does not check the certificate chain or the
RSA signature, which needs a crypto library and a trust store.

## CLR metadata

The CLR directory points at a 72-byte header with the metadata RVA and size, flags, entry point
token and the addresses of resources, the strong name signature, vtable fixups and the managed
native header.

The metadata root starts with `BSJB`, then a version length and version string padded to four bytes,
then flags and the stream count. Each stream header holds an offset, a size and a NUL terminated
name; the name is padded to four bytes. WEFE exposes every stream and its payload.

The table stream (`#~` or `#-`) starts with a reserved word, major and minor version, a heap size
byte, a reserved byte, a 64-bit valid mask, a 64-bit sorted mask, then a row count for every table
present. Table rows follow at the next four byte boundary. WEFE decodes the heap widths, the row
counts of all 64 tables and the module name from the Module table, and reads the `#Strings`,
`#Blob`, `#US` and `#GUID` heaps, including the compressed integer prefixes.

## Rich header

The Rich header sits between the DOS stub and the PE signature inside the `DanS` block. WEFE locates
it, verifies the XOR key, decodes the compiler build entries and keeps the raw block for rebuilding.

## Overlay

Everything after the last section that is not part of the certificate table is overlay. WEFE keeps
it as bytes, splits it around the certificate table when one exists, and appends it again on write
unless the caller turns overlay preservation off, in which case it is reported in
`WriteResult::Discarded`.
