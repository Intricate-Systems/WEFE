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

Leaves carry a data RVA, a size and a code page. WEFE parses the directory tree up to the
`MaxResourceDepth` safety limit (eight levels), keeps the payload as opaque bytes, and rebuilds the
tree with base-relative offsets. Version information, manifests and icons are not compiled or
interpreted; they are data.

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

An exception handler adds a 4-byte handler RVA after the codes, then the language-specific data.
On AMD64 that data is itself a 4-byte RVA: the format of the target is chosen by the handler. When
the target begins with an MSVC FuncInfo magic (`0x19930520`, `0x19930521` or `0x19930522`), WEFE
decodes the whole record. On AMD64 the referenced tables are image-relative RVAs: the state unwind
map (to-state and action), the try block map (try low/high, catch high, handler count and array),
and the IP-to-state map. Each catch handler carries its adjectives, the type descriptor RVA (zero
for a catch-all), the catch object displacement and the handler RVA. Magic `0x19930521` adds the
exception specification list and `0x19930522` adds the EH flags. Every count is bounded, every table
is read through the mapped image, and unmapped handler or type RVAs are reported by validation.
Inline magic and
`__C_specific_handler` data (a count followed by 16-byte scope records: begin, end, handler, jump
target) are both recognised. A scope count is accepted only when the table fits before the next
runtime function's unwind record, so compact handler data cannot be mistaken for a huge table.
`__CxxFrameHandler4` uses a compact FuncInfo with no magic and variable-length maps; WEFE preserves
it as an opaque payload with its RVA and leading bytes exposed rather than guessing. Chained
records set flag bit 2 and store a second runtime function entry after the codes; WEFE walks the
chain with a visited-RVA set, so a malformed cycle terminates instead of looping.

WEFE can add a leaf record, a record built from pushes, or a record from bytes you supply, change a
function's begin and end RVAs, and remove a record by begin address. It serializes generated
records into the rebuilt directory and patches their RVAs; the exception directory size covers the
runtime function table only, not the unwind payloads it points at.

## Load configuration

The load configuration starts with its own size, which is how the loader knows how many fields are
present. WEFE understands the structure up to offset `0x148`, including:

* security cookie and SE handler table (SAFESEH),
* guard CF check and dispatch pointers, the guard function table and its count,
* the guard flags word, where the top four bits give the extra bytes per table entry,
* address taken IAT, long jump target, EH continuation, XFG and memcpy pointers,
* dynamic value relocation table offset and its version 1 symbol/fixup blocks,
* the enclave configuration and its import identity list,
* volatile metadata versions, access tables and info range tables,
* `UmaFunctionPointers` at `0x140`, the last field of the `0x148` revision.

Fields beyond `0x148` are kept as trailing bytes and written back unchanged, so a newer structure
revision survives a rebuild even though WEFE does not interpret it. The auxiliary structures are
parsed read only: their pointers are preserved through a rebuild, and WEFE does not synthesize new
enclave, volatile or dynamic relocation records.

SAFESEH is an x86 mechanism. Its table is a sorted list of RVA/2 entries addressed through an
image-relative VA, and WEFE parses, validates, edits and serializes it when an image carries one,
but it is not an AMD64 mitigation and WEFE never reports it as one. On AMD64 the equivalent
protection is CFG, described below.

Guard tables are arrays of RVAs. The top nibble of `GuardFlags` gives the number of extra bytes per
entry, so a stride of eight means a four-byte RVA followed by four flag bytes. WEFE derives the
stride from that nibble, reads and writes the flag bytes, and sorts the tables when entries change.
`GuardFlags` also carries presence bits for the CF function table, the long-jump targets and the EH
continuation table. The address-taken IAT table has no separate presence bit. The serializer keeps
the bits it owns, the counts and the table pointers in step with the vectors it writes, and changing
the stride rewrites the existing guard tables at the new width.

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

The Authenticode digest omits the 4-byte checksum field, the 8-byte security directory entry and the
certificate table from the hashed stream; it does not substitute zeroes for them. Sections are
hashed in ascending file offset order, then every remaining byte (gaps, overlay, data after the
certificate table) is hashed. `ComputeAuthenticodeDigest` implements that walk for SHA-256 and
SHA-1; this was verified against a shipped Windows DLL whose embedded digest matches its bytes.

`ExtractAuthenticodeDigest` walks the DER of the signature down to the `SpcIndirectDataContent`
digest, and `VerifyAuthenticodeDigest` compares it with the digest of the current bytes.

`VerifyAuthenticode` goes further. It parses the PKCS#7 `SignedData`, its signer information and the
authenticated attributes, checks that the `contentType` attribute names `SpcIndirectDataContent` and
that `messageDigest` covers its content octets, then verifies the RSA PKCS#1 v1.5 signature over the
DER re-encoding of the attributes with the signer certificate public key. It parses the X.509
certificates, builds the chain by issuer and subject names (using the authority and subject key
identifiers when present), checks every signature and validity window, requires the issuer to be a
CA with certificate signing usage, and finishes at a self-signed root. A root that is not embedded
in the signature can be supplied as a DER trust anchor. WEFE has no trust store of its own, so
`RootTrusted` is only set for a root the caller supplied or listed by SHA-256 thumbprint;
`ChainVerified` reports the cryptographic chain independently of trust. Timestamp countersignatures
are detected and reported but not validated, and SHA-384/SHA-512 signatures are rejected as
unsupported rather than accepted.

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
`#Blob`, `#US` and `#GUID` heaps, including the compressed integer prefixes. It validates stream
bounds, duplicate and overlapping streams, the row count array and the module name index.

Every ECMA-335 table with a schema (0x00-0x2C and the portable PDB tables 0x30-0x37) is decoded into
rows of values. Column widths follow the specification: heap indexes use the heap size bits, table
indexes widen to four bytes above 65535 rows, and coded indexes widen by their tag bit count. Coded
values are exposed as the raw value plus `DecodeClrCodedIndex`/`EncodeClrCodedIndex` helpers.

The same model writes the tables back. `AddString`, `AddBlob` and `AddGuid` append to the heaps
(strings are deduplicated), `SetCell` and `AddRow` edit rows, and `SetModuleName` rewrites the
Module table name. `SerializeMetadata` rebuilds the metadata root and stream directory from the
current tables and heaps, recomputing every width, and the writer publishes the blob in the
metadata section and patches the CLR header's metadata RVA and size. A table without a schema, or
one whose row bytes could not be read completely, makes serialization fail instead of writing a
half-understood table. Rewriting metadata invalidates a strong name signature; WEFE reports that the
signature no longer covers the image rather than pretending otherwise.

## COFF symbols

When the COFF header has a non-zero `PointerToSymbolTable`, the symbol table is an array of 18-byte
records followed by a string table. A name is either eight inline bytes or four bytes that are zero
for the first four characters followed by an offset into the string table. Symbols with storage
class 3 carry auxiliary records: section definitions, function definitions, file names and weak
externals. WEFE parses all of them, resolves long names through the string table and exposes the
records read-only. The writer preserves the tables and remaps `PointerToSymbolTable` if the overlay
moves; it does not create new symbols, because doing so correctly requires a linker's view of the
whole image.

## Rich header

The Rich header sits between the DOS stub and the PE signature inside the `DanS` block. WEFE locates
it, verifies the XOR key, decodes the compiler build entries and keeps the raw block for rebuilding.

## Overlay

Everything after the last section that is not part of the certificate table is overlay. WEFE keeps
it as bytes, splits it around the certificate table when one exists, and appends it again on write
unless the caller turns overlay preservation off, in which case it is reported in
`WriteResult::Discarded`.
