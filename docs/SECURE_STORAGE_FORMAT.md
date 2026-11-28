# Secure SQLite storage (`.ctse`)

`.ctse` is a CherryTree document type that keeps the usual SQLite database
(the same one a `.ctb` file contains) inside an **authenticated, encrypted
container**. It was added next to the existing storage types, none of which was
changed: `.ctb`, `.ctd`, `.ctx` (7-zip), `.ctz` (7-zip) and the multi-file folder work as before.

In *File → Save As* the new choice is called
**"Single SQLite File, Strongly Encrypted and Password Protected, Never Extracted to Disk (.ctse)"**.

## Why it is different from `.ctx`

| | `.ctx` (7-zip) | `.ctse` (secure) |
|---|---|---|
| while the document is open | extracted to a temporary folder, **unencrypted on disk** | decrypted **only in RAM**, nothing is written except the encrypted file |
| application / system crash | unencrypted copy stays in the temp folder | nothing to clean up |
| integrity | archive CRC only | every 64 KiB block is authenticated, any change or damage is detected |
| key derivation | SHA-256 loop of 7-zip | scrypt, 128 MiB, memory hard |
| saving | file is replaced by the packager | complete new file is written, flushed, **re-read and verified**, then atomically renamed over the old file |
| opening in other tools | 7-zip can open it | no, only CherryTree or `scripts/ctse_tool.py` |

## How it works

```
 password ──scrypt(N=2^17, r=8, p=1, 32 byte salt)──▶ master key (32 bytes, kept in RAM only)
                                                         │
          ┌──────────────────────────────────────────────┤
          ▼                                              ▼
  key check  = HMAC-SHA256(HMAC-SHA256(master,"CTSE1 key-check"), header[0..80))[:16]
  file key   = HMAC-SHA256(master, "CTSE1 file-key" ‖ nonce_prefix)          (new on every save)

 block i     = XChaCha20-Poly1305(file key, nonce = nonce_prefix ‖ u64le(i), aad = whole 96 byte header)
```

* SQLite itself runs on a private in-memory VFS (`ct_sqlite_crypt.cc`). All
  SQL features work (transactions, temporary tables, `VACUUM`, ...) but no
  file, journal, `-wal` or temporary copy is ever created next to the document
  or in the temp folder.
* Every save uses a fresh random `nonce_prefix`, therefore a fresh file key and nonces; the
  slow scrypt step runs only when the document is opened or created.
* The header is part of the authenticated data of every block, so changing a
  parameter, reordering, dropping or appending blocks is detected.
* The `key_check` lets CherryTree tell "wrong password" from "damaged file" without decrypting.

### Protection against corruption

1. The old file is never modified. A new file `<name>.ctse.part` is written next to it,
   `fsync`ed, read back completely (every block is decrypted, authenticated and compared with
   the data in memory) and only then renamed over the old file (atomic on POSIX; `MoveFileEx` with
   replace on Windows). If anything fails the old file is untouched and the error is shown.
2. The usual CherryTree backup system keeps working: before each save the current encrypted file is
   copied, and the copy is verified (all blocks authenticated) before it enters the backup rotation (`.name.ctse~`).
3. Damage is localised and certain: a flipped bit makes the block fail authentication, the file is
   refused instead of loading silently modified notes.
4. Symbolic links are followed, the permission bits of an existing document are kept.

### Limits and honest notes

* There is **no password recovery**. Keep a backup of the password.
* The whole database is held in RAM while the document is open (like CherryTree does with the text
  of the nodes you visit anyway) and rewritten to the disk on each save, so for very large documents
  (hundreds of MB, e.g. many embedded files) a save takes a moment. The decrypted data can end up
  in swap if the operating system swaps CherryTree out; use an encrypted swap/disk if that matters.
* The password is used exactly as typed (UTF-8 bytes, no normalisation).
* Someone with the file *and* write access can replace the whole file with an older valid version
  (that is true for every file based format).
* An attacker who can run code as you can read the RAM of the running program.

## Byte level format (version 1, little endian)

```
offset size  field
  0     8    magic            89 43 54 53 45 0D 0A 1A        ("\x89CTSE\r\n\x1a")
  8     2    version          1
 10     1    kdf              1 = scrypt
 11     1    cipher           1 = XChaCha20-Poly1305
 12     1    log2(N)          17           (accepted: 10..24, and N*r*128 <= 1 GiB)
 13     1    r                8            (1..32)
 14     1    p                1            (1..16)
 15     1    log2(chunk)      16 = 64 KiB  (12..24)
 16    32    salt             random, constant for the life of the password
 48    16    nonce_prefix     random, new on every save
 64     8    plain_size       size of the SQLite database image in bytes
 72     8    flags            0
 80    16    key_check        see above
 96  ...     blocks           for i in 0 .. ceil(plain_size/chunk)-1:
                                 ciphertext[len_i] ‖ tag[16]     len_i = min(chunk, plain_size - i*chunk)
```

File size must be exactly `96 + plain_size + 16 * ceil(plain_size / chunk)`. The decrypted blocks
concatenated are a normal SQLite 3 database file.

`scripts/ctse_tool.py` is an independent implementation (Python + `cryptography`) of this
format. It can `info`, `verify`, `decrypt` (to a plain `.ctb`, e.g. to leave the format) and `encrypt`
(a plain `.ctb` to `.ctse`) and is the reference for anyone who wants to read the files without CherryTree.

## Code map

| file | what |
|---|---|
| `src/ct/ct_crypto.{h,cc}` | scrypt, XChaCha20-Poly1305, HMAC/PBKDF2 (SHA-256 from GLib), CSPRNG, wipe |
| `src/ct/ct_sqlite_crypt.{h,cc}` | container format, key handling, verified atomic save, private in-memory SQLite VFS |
| `src/ct/ct_storage_sqlite.*` | `_open_db` opens the in-memory database, `persist()` writes it encrypted |
| `src/ct/ct_storage_control.*` | open (password prompt), Save As, save, backup verification, import |
| `src/ct/ct_dialogs.cc` | the new radio button in the storage type dialog |
| `src/ct/ct_const.h`, `ct_filesystem.cc`, `ct_misc_utils.cc`, `ct_types.h` | the `.ctse` extension and `CtDocEncrypt::Secure` |
| `tests/tests_sqlite_crypt.cpp` | known-answer vectors, tamper/corruption tests, SQL behaviour on the VFS |
