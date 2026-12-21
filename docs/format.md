# keepsake repository format

**Format version 1** · document revision 1 (2026-12-21)

This document specifies how keepsake lays out a repository in a storage backend. It is written so
that someone can implement an independent reader (or a compatible writer) from it alone, without
reading keepsake's source. Where the reference implementation makes a choice that a reader does not
need to reproduce, the text says so.

The key words **must**, **must not**, **should** and **may** are used as in RFC 2119.

## 1. Overview

A repository is a set of immutable objects in a dumb store that can only list, read (optionally a
byte range), create and delete whole objects. Everything except two kinds of object is encrypted
with a random **master key**; that key is itself stored encrypted under one or more passphrases.

```text
config               repository parameters                       encrypted, not content-addressed
keys/<id>            master key wrapped with Argon2id(passphrase)  plaintext CBOR, id = BLAKE3 of bytes
data/<xx>/<id>       packs of encrypted blobs                     id = BLAKE3 of bytes
index/<id>           which blob is in which pack                  encrypted, id = BLAKE3 of bytes
snapshots/<id>       one backup: host, paths, time, root tree     encrypted, id = BLAKE3 of bytes
locks/<id>           who is using the repository                  encrypted, id = BLAKE3 of bytes
deletions/<id>       packs and indexes a prune has scheduled      encrypted, id = BLAKE3 of bytes
```

File contents are split into content-defined **chunks** (FastCDC). Each chunk becomes a **data
blob**; each directory becomes a **tree blob** that lists its entries. Blobs are compressed,
encrypted and grouped into **packs** of about 16 MiB. **Index** files say where each blob lives. A
**snapshot** names the root tree of one backup.

Nothing is ever overwritten: writing means creating new objects and referencing them afterwards.

## 2. Primitives

| Purpose | Algorithm |
| --- | --- |
| Object and blob ids | BLAKE3, 32-byte output (keyed mode for blob ids) |
| Encryption | XChaCha20-Poly1305 (24-byte nonce, 16-byte tag) |
| Passphrase key derivation | Argon2id, version 0x13 |
| Compression | Zstandard (frame format, RFC 8878) |
| Content-defined chunking | FastCDC 2020 with a seeded gear table, normalization level 1 |
| Serialization | CBOR (RFC 8949), encoding rules in section 3 |

All multi-byte integers outside CBOR are **little-endian**.

### 2.1 Ids

An id is 32 bytes. Written out (in object names and in text), it is 64 **lowercase** hexadecimal
characters. Uppercase digits are not a valid object name: an id has exactly one written form.

There are two kinds of id:

- **Stored-object id** = `BLAKE3(stored bytes)`, unkeyed, over the object exactly as it sits in the
  store (after encryption). Anyone can check that an object was not truncated or replaced, without
  the key. Used for packs, indexes, snapshots, locks, deletions and key files.
- **Blob id** = `BLAKE3_keyed(id_key, plaintext)` over the uncompressed, unencrypted blob. Keyed so
  that the store cannot test whether a known piece of content is in the repository.

### 2.2 Master key

64 random bytes from the operating system's CSPRNG:

```text
master key = encryption_key (32 bytes) || id_key (32 bytes)
```

- `encryption_key` encrypts every encrypted object and blob.
- `id_key` is the BLAKE3 key for blob ids and the source of the chunker seed.

### 2.3 Sealing

Every encrypted object and blob uses the same construction:

```text
sealed = nonce || XChaCha20-Poly1305(encryption_key, nonce, plaintext, aad = domain)
       = nonce (24 bytes, random) || ciphertext || tag (16 bytes)
```

A sealed value is therefore always 40 bytes longer than its plaintext. The **domain** is an ASCII
string bound as associated data, so that an object encrypted for one purpose is rejected in any
other. A sealed value shorter than 40 bytes, or whose tag does not verify, **must** be rejected.

| Domain (associated data) | Used for |
| --- | --- |
| `keepsake/key` | the master key inside a key file (under the Argon2id-derived key, not the master key) |
| `keepsake/config` | `config` |
| `keepsake/blob/data/` followed by the 32 raw id bytes | a data blob |
| `keepsake/blob/tree/` followed by the 32 raw id bytes | a tree blob |
| `keepsake/pack-header` | a pack header |
| `keepsake/index` | an index file |
| `keepsake/snapshot` | a snapshot |
| `keepsake/lock` | a lock |
| `keepsake/deletion` | a pending deletion |

Putting the blob id in the domain means one encrypted blob cannot be presented as another, even
inside the same pack. (The reference implementation also uses `keepsake/files-cache` for its local
cache, which never goes to the store; see section 11.)

## 3. CBOR encoding

Every structured object is CBOR as produced by `ciborium` with `serde`, which gives these rules:

- **Structs are maps with text-string keys, in the field order given in this document.** Keys are
  not sorted by their encoding (this is not RFC 8949 §4.2.1 "core deterministic" ordering).
- Integers use the shortest possible encoding (major types 0 and 1). No floats, no tags.
- All lengths are definite.
- Ids, names, symlink targets, salts and paths are **byte strings** (major type 2), never arrays of
  integers and never text. Hostnames, tags and versions of the program are text strings.
- Enumerations with data are a map with one key, the variant name, whose value is the variant's
  map (for example `{"dir": {"subtree": h'…'}}`). Enumerations without data are a text string.
- The top-level value **must** be the whole input: trailing bytes after it are an error.

A **reader** **must** accept the map keys of a struct in any order and **may** ignore keys it does
not know (the reference reader does). A **writer** **must** emit exactly the fields listed here, in
this order: tree blob ids depend on the exact bytes, so a writer that orders keys differently still
produces a valid repository but loses deduplication against trees written by keepsake.

The schemas below use CDDL (RFC 8610). `id` is `bstr .size 32`.

```cddl
id = bstr .size 32
; seconds since the Unix epoch (may be negative) and nanoseconds 0..999999999
timestamp = { "sec": int, "nsec": uint }
```

## 4. Object names

| Object | Path |
| --- | --- |
| config | `config` |
| key file | `keys/<id>` |
| pack | `data/<xx>/<id>`, where `<xx>` is the first byte of the id in hex (the first two characters) |
| index | `index/<id>` |
| snapshot | `snapshots/<id>` |
| lock | `locks/<id>` |
| pending deletion | `deletions/<id>` |

Paths always use `/`; a backend maps them to whatever its store uses (a folder on disk, an S3 key
under an optional prefix, a path on an SFTP server). Names beginning with `.` are reserved for the
backend (temporary uploads, hidden files a system leaves behind) and are not objects. Any other
name in these folders that does not match the table is an error rather than something to guess at;
in particular, a pack whose `<xx>` does not match its id is invalid.

### 4.1 What a store must guarantee

- **Create, never overwrite.** Writing an object that already exists fails and leaves the existing
  object untouched (S3: `If-None-Match: *`; local folder and SFTP: write to a temporary name,
  then link or rename it into place without replacing).
- **Whole or nothing.** A reader never sees a partially written object under its final name.
- Range reads (`offset`, `length`) for packs; everything else may be read whole.

## 5. Key files: `keys/<id>`

A key file is **not encrypted** (it has to be readable before the master key is known). Its id is
the BLAKE3 hash of its bytes, which a reader **must** check before use.

```cddl
key-file = {
  "version": 1,
  "created_unix": uint,               ; seconds since the epoch; informational
  "kdf": {
    "memory_kib": uint,               ; default 65536 (64 MiB)
    "iterations": uint,               ; default 3
    "parallelism": uint,              ; default 1
  },
  "salt": bstr .size 32,
  "sealed_master": bstr .size 104,    ; 24 nonce + 64 master key + 16 tag
}
```

To unlock:

1. `wrapping_key = Argon2id(password = passphrase bytes, salt, m = memory_kib, t = iterations,
   p = parallelism, output length = 32)`, Argon2 version 0x13, no secret, no associated data.
2. Open `sealed_master` with `wrapping_key` and domain `keepsake/key` (section 2.3). The plaintext
   **must** be exactly 64 bytes: the master key.

A wrong passphrase and a tampered key file are indistinguishable (the tag fails either way).
Readers **should** refuse KDF parameters above a sane limit before running Argon2id, so that a
tampered key file cannot ask for terabytes of memory; keepsake refuses `memory_kib > 4194304`
(4 GiB), `iterations > 64` and `parallelism > 16`.

A repository may have any number of key files; each wraps the **same** master key under a
different passphrase. To open a repository, try each key file until one unlocks **and** the
resulting key opens `config` (a key file left by an interrupted `init` may wrap a different key).

## 6. `config`

`config` is the only object **not** named by its hash, so it is protected by authenticated
encryption alone (domain `keepsake/config`).

```cddl
config = {
  "version": uint,                    ; the format version: 1 for this document
  "id": id,                           ; random, never changes; identifies the repository
  "chunker": {
    "min_size": uint,                 ; default 262144 (256 KiB)
    "avg_size": uint,                 ; default 1048576 (1 MiB)
    "max_size": uint,                 ; default 8388608 (8 MiB)
  },
}
```

A reader **must** refuse to open a repository whose `config.version` it does not know: no object
of a repository of an unknown version can be interpreted safely. `init` writes `config` **last**;
its presence is what makes a repository exist.

The chunker sizes must satisfy FastCDC 2020's limits (min 64 B..1 MiB, avg 256 B..4 MiB, max
1 KiB..16 MiB), `min ≤ avg ≤ max`, and all three even. Out-of-range values are an error, not
something to clamp.

## 7. Chunking

Files are split with **FastCDC 2020** (`fastcdc` crate, module `v2020`), normalization level 1,
using `config.chunker` sizes and a **gear table seeded by the key**:

```text
seed = u64 from the first 8 bytes, little-endian, of BLAKE3_derive_key(
         context = "keepsake 2026-12-16 chunker gear seed",
         key_material = id_key)
```

The seed is applied as the `fastcdc` crate (version 5) does in
`v2020::FastCDC::with_level_and_seed`: every entry of the standard gear table is XORed with
`seed`, and every entry of the left-shifted gear table with `seed << 1` (a zero seed leaves the
tables unchanged). Without it, the sizes of a known file's
chunks would reveal whether that file is in the repository; with a 64-bit seed this is a
mitigation, not a guarantee.

A reader does **not** need to reproduce the chunker: chunk boundaries only matter for
deduplication. A compatible writer that cuts differently produces a valid repository that simply
deduplicates worse against existing data. An empty file has no chunks.

## 8. Blobs

### 8.1 Encoding

```text
id        = BLAKE3_keyed(id_key, plaintext)
payload   = 0x01 || zstd_frame(plaintext)    if that is shorter than the plaintext
          | 0x00 || plaintext                 otherwise
stored    = seal(encryption_key, domain = "keepsake/blob/<type>/" || id, payload)
```

`<type>` is `data` (a file chunk) or `tree` (a directory, section 9). keepsake compresses at zstd
level 3; the level is not part of the format.

### 8.2 Decoding

1. Open the sealed bytes with the domain for the **expected** type and id.
2. Read the flag byte: `0x00` raw, `0x01` zstd. Any other flag, or an empty payload, is an error.
3. Decompress if needed. (The payload is authenticated, so it cannot be a decompression bomb
   crafted by the store.)
4. Recompute `BLAKE3_keyed(id_key, plaintext)`; it **must** equal the expected id.

A blob of each type is addressed by the pair (type, id): the same plaintext can exist both as a
data blob and as a tree blob, in different packs.

## 9. Trees

A tree blob's plaintext is the CBOR encoding of one directory:

```cddl
tree = { "nodes": [* node] }

node = {
  "name": bstr,                       ; raw bytes, no Unicode normalization
  "kind": kind,
  "mode": uint,                       ; st_mode & 0o7777: permissions, setuid, setgid, sticky
  "uid": uint,
  "gid": uint,
  "mtime": timestamp,
}

kind = { "file": { "size": uint, "content": [* id] } }    ; data blob ids, in order
     / { "dir": { "subtree": id } }                       ; tree blob id
     / { "symlink": { "target": bstr } }                  ; raw bytes, never resolved
```

Rules a reader **must** enforce:

- Names are not empty, not `.` or `..`, and contain neither `/` nor a NUL byte.
- Nodes are sorted **strictly** ascending by `name`, compared as unsigned bytes. Duplicate names
  and unsorted trees are errors.
- A file's content is the concatenation of its data blobs in order; its length **must** equal
  `size`.

Because the encoding is deterministic, two identical directories produce the same tree blob and are
stored once. Sockets, FIFOs and devices are not backed up. Extended attributes, ACLs, sparse
regions and hard links are not recorded in version 1 (a hard-linked file is stored as separate
regular files that share their blobs).

### 9.1 The root tree

A snapshot's root tree is the filesystem root `/`. Backing up `/home/alice/docs` and `/etc` gives a
root tree with entries `home` and `etc`, where `home` contains only `alice`, which contains only
`docs`. Intermediate directories carry their own metadata but only the entries on the way to a
backed-up path. To restore, a reader walks from the root tree.

## 10. Packs: `data/<xx>/<id>`

```text
+------------------------+------------------------+-----+---------------------+----------------+
| sealed blob 0          | sealed blob 1          | ... | sealed header       | header length  |
+------------------------+------------------------+-----+---------------------+----------------+
 offset 0                                                                       4 bytes, u32 LE
```

- A pack holds blobs of **one type** only (data packs and tree packs), so the structure of a
  snapshot can be read without downloading file contents.
- The **sealed header** is `seal(encryption_key, "keepsake/pack-header", cbor([* pack-entry]))`:

  ```cddl
  pack-entry = {
    "blob_type": "data" / "tree",
    "id": id,                         ; blob id
    "offset": uint,                   ; u32: byte offset of the sealed blob from the start of the pack
    "length": uint,                   ; u32: length of the sealed blob
  }
  ```

  Note that the header's top level is an **array**, not a map.
- The last 4 bytes are the length of the sealed header as an unsigned 32-bit little-endian
  integer. It **must** be at least 40 and fit in the pack.
- The entries **must** tile the data section exactly: the first starts at 0, each starts where the
  previous ends, and the last ends where the sealed header begins. Gaps and overlaps are errors.
- The pack id is the BLAKE3 hash of all of its bytes. Offsets and lengths are 32-bit, so a pack is
  smaller than 4 GiB; keepsake closes a pack once its data section reaches 16 MiB.

Version 1 does not pad packs.

To read a single blob, look up its location in the index and read only that byte range. To list a
pack without its index, read the last 4 bytes, then the header range. Reading a whole pack, a
reader **should** check its hash before anything else.

## 11. Indexes: `index/<id>`

```cddl
index = {
  "packs": [* {
    "id": id,                         ; pack id
    "blobs": [* pack-entry],          ; same entries as the pack's header
  }],
}
```

Sealed with domain `keepsake/index`. A reader loads every index and builds a map
`(blob type, blob id) → (pack, offset, length)`. The same blob may legitimately appear in more
than one pack (two backups running at once can both upload it); any of the locations is valid. A
location in a pack listed by a pending deletion (section 13) is usable for reading but **must not**
be used by a writer to skip uploading a blob.

Indexes are an accelerator: every one of them can be rebuilt from the pack headers
(`keepsake repair index`).

**Local state is not part of the format.** keepsake keeps a per-machine cache (copies of index
files and an encrypted list of file stamps, domain `keepsake/files-cache`) outside the store. It is
never authoritative and a reader can ignore it entirely.

## 12. Snapshots: `snapshots/<id>`

```cddl
snapshot = {
  "version": 1,
  "time": timestamp,                  ; when the backup started, by the backing-up host's clock
  "hostname": tstr,
  "paths": [* bstr],                  ; absolute source paths, as the system gave them
  "tags": [* tstr],
  "tree": id,                         ; root tree blob id (section 9.1)
  "program_version": tstr,            ; version of keepsake that wrote it; informational
}
```

Sealed with domain `keepsake/snapshot`. A snapshot's id is its stored-object id; it has no other
name.

## 13. Locks and pending deletions

Neither is needed to **read** a repository. A writer that wants to coexist with keepsake must follow
both protocols.

### 13.1 Locks: `locks/<id>`

```cddl
lock = {
  "version": 1,
  "exclusive": bool,                  ; true for prune and repair; false for backup, restore, check
  "hostname": tstr,
  "pid": uint,
  "created": timestamp,
  "refreshed": timestamp,             ; last renewal, by the holder's clock
}
```

Sealed with domain `keepsake/lock`. Shared locks coexist; an exclusive lock coexists with no other.
A lock is never modified: renewing it means creating a new one (with the same `created` and a new
`refreshed`) and then deleting the old one. keepsake renews every 5 minutes, stops trusting its
own lock after 20 minutes without a successful renewal, and treats another lock as stale when its
`refreshed` is more than 30 minutes old, or when it names this host and a process that no longer
exists. In an S3 store these locks are advisory: they prevent mistakes, not attacks.

### 13.2 Pending deletions: `deletions/<id>`

```cddl
pending-deletion = {
  "version": 1,
  "marked": timestamp,                ; when the prune decided, by its clock
  "hostname": tstr,
  "packs": [* id],                    ; sorted, unique
  "indexes": [* id],                  ; sorted, unique: indexes that name those packs
}
```

Sealed with domain `keepsake/deletion`. Prune works in two passes so that a backup running at the
same time never loses a blob it relied on:

1. **Mark.** Find packs no snapshot needs (and orphans from interrupted backups), copy any live
   blobs out of under-used packs into new packs, write new indexes without the doomed packs, and
   record the doomed packs and superseded indexes in a `deletions/<id>`. Nothing is deleted.
2. **Sweep**, in a later prune, once `marked` is older than a margin (24 hours by default): recheck
   which blobs current snapshots use and keep any doomed pack that is needed again, together with
   an index that names it. Afterwards every live blob is still in a pack that stays and that an
   index which stays names. Then delete the listed **indexes first and then the packs**, and
   finally the deletion record.

## 14. Write order and crash safety

The format never needs a transaction because writers follow this order, so an interruption at any
point leaves extra objects, never a dangling reference:

1. Upload a pack completely.
2. Only then write an index that names it (keepsake writes one every 8 packs and at the end).
3. Only after every blob a snapshot needs is indexed, write the snapshot.

An interrupted backup leaves orphan packs (no index names them) that prune collects. An
interrupted prune sweep leaves orphan packs, never an index that names a missing pack.

## 15. Verification and errors

A conforming reader **must** treat each of these as an error, naming the object, and **must not**
return partially restored data in silence:

- a stored object whose BLAKE3 hash is not its id;
- a sealed value that fails authentication;
- a blob whose plaintext does not hash to its id, or an unknown compression flag;
- a pack whose header does not tile its data section, or an index entry that points outside the
  pack;
- a tree that is unsorted, has duplicate or invalid names, or a file whose blobs do not add up to
  its size;
- CBOR that does not decode to the schema, or that has trailing bytes.

## 16. Versioning

- `config.version` is the format version. A reader **must** refuse any version it does not know.
  Pack headers, indexes and trees carry no version of their own: they are governed by it.
- Key files, snapshots, locks and pending deletions carry their own `version` (all `1` here). A
  reader **must** reject such an object with an unknown version as an error for that object and
  **should** carry on with the rest where it can: keepsake skips an unreadable key file if
  another one opens the repository, and lists the other snapshots.
- Any change to the bytes a writer produces (a new field, a different encoding, a new domain)
  changes a version number. Existing repositories are never rewritten in place to a new version.

## 17. Test vectors

With the master key `07` repeated 64 times (so `id_key` = `07` × 32):

```text
chunker seed                    8027908535215000110
blob id of ""                   29dc8692843c22e4bdc8f56a93c364a3c50a82df3887397a90c02c7da1636876
blob id of "hello"              54ab3b148d829172a8e4abf8aa6bfe2f1254d33f90cb498a3f15f934d9393526
stored-object id of "hello"     ea8f163db38682925e4491c5e58d4bb3506ef8c14eb78a86e908c5624a67200f
```

A tree with one file `a` (size 5, content one blob whose id is `ab` × 32, mode 0o644, uid and gid
1000, mtime `sec = -1, nsec = 7`) encodes as:

```text
a1 656e6f646573                                   {"nodes":
  81                                                [
    a6 646e616d65 4161                                {"name": h'61',
       646b696e64 a1 6466696c65                        "kind": {"file":
          a2 6473697a65 05                               {"size": 5,
             67636f6e74656e74 81 5820 ab…ab               "content": [h'ab…ab']}},
       646d6f6465 1901a4                               "mode": 420,
       63756964 1903e8                                 "uid": 1000,
       63676964 1903e8                                 "gid": 1000,
       656d74696d65 a2 63736563 20 646e736563 07       "mtime": {"sec": -1, "nsec": 7}}]}
```

In one piece:

```text
a1656e6f64657381a6646e616d654161646b696e64a16466696c65a26473697a650567636f6e74656e74815820ababab
ababababababababababababababababababababababababababababab646d6f64651901a4637569641903e863676964
1903e8656d74696d65a26373656320646e73656307
```

Its tree blob id is `1d49dee3f97cfab32ca284ab5c46a7b8d68a3c91608309769935a312edb19a3a`.
