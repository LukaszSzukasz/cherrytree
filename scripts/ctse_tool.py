#!/usr/bin/env python3
# -*- coding: utf-8 -*-
#
# ctse_tool.py - reference implementation / recovery tool for CherryTree secure
# SQLite documents (.ctse). See docs/SECURE_STORAGE_FORMAT.md.
#
#   ctse_tool.py info    doc.ctse
#   ctse_tool.py decrypt doc.ctse doc.ctb      (plain, UNENCRYPTED SQLite copy!)
#   ctse_tool.py encrypt doc.ctb  doc.ctse
#   ctse_tool.py verify  doc.ctse              (check every block, writes nothing)
#
# The password is asked on the terminal, or taken from the environment variable
# CTSE_PASSWORD, or from the first line of the file given with --password-file.
#
# Needs Python 3.6+ and the "cryptography" package (pip install cryptography).
#
# This program is free software; you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation; either version 3 of the License, or
# (at your option) any later version.

import argparse
import getpass
import hashlib
import hmac
import os
import struct
import sys

try:
    from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
    from cryptography.exceptions import InvalidTag
except ImportError:  # pragma: no cover
    sys.exit("This tool needs the 'cryptography' package:  pip install cryptography")

MAGIC = b"\x89CTSE\r\n\x1a"
HEADER_SIZE = 96
FORMAT_VERSION = 1
KDF_SCRYPT = 1
CIPHER_XCHACHA20POLY1305 = 1
DEFAULT_LOG2_N, DEFAULT_R, DEFAULT_P, DEFAULT_CHUNK_LOG2 = 17, 8, 1, 16
MAX_KDF_MEMORY = 1 << 30
TAG = 16


class CtseError(Exception):
    pass


def _rotl(v, n):
    return ((v << n) & 0xFFFFFFFF) | (v >> (32 - n))


def hchacha20(key, nonce16):
    x = [0x61707865, 0x3320646E, 0x79622D32, 0x6B206574]
    x += list(struct.unpack("<8I", key)) + list(struct.unpack("<4I", nonce16))

    def qr(a, b, c, d):
        x[a] = (x[a] + x[b]) & 0xFFFFFFFF; x[d] = _rotl(x[d] ^ x[a], 16)
        x[c] = (x[c] + x[d]) & 0xFFFFFFFF; x[b] = _rotl(x[b] ^ x[c], 12)
        x[a] = (x[a] + x[b]) & 0xFFFFFFFF; x[d] = _rotl(x[d] ^ x[a], 8)
        x[c] = (x[c] + x[d]) & 0xFFFFFFFF; x[b] = _rotl(x[b] ^ x[c], 7)

    for _ in range(10):
        qr(0, 4, 8, 12); qr(1, 5, 9, 13); qr(2, 6, 10, 14); qr(3, 7, 11, 15)
        qr(0, 5, 10, 15); qr(1, 6, 11, 12); qr(2, 7, 8, 13); qr(3, 4, 9, 14)
    return struct.pack("<8I", *(x[0:4] + x[12:16]))


def xchacha_encrypt(key, nonce24, aad, plaintext):
    subkey = hchacha20(key, nonce24[:16])
    return ChaCha20Poly1305(subkey).encrypt(b"\0\0\0\0" + nonce24[16:], plaintext, aad)


def xchacha_decrypt(key, nonce24, aad, ciphertext_and_tag):
    subkey = hchacha20(key, nonce24[:16])
    return ChaCha20Poly1305(subkey).decrypt(b"\0\0\0\0" + nonce24[16:], ciphertext_and_tag, aad)


def hmac_sha256(key, *parts):
    h = hmac.new(key, digestmod=hashlib.sha256)
    for p in parts:
        h.update(p)
    return h.digest()


def derive_master(password, salt, log2n, r, p):
    return hashlib.scrypt(password, salt=salt, n=1 << log2n, r=r, p=p, dklen=32, maxmem=MAX_KDF_MEMORY + (1 << 26))


def key_check(master, header80):
    return hmac_sha256(hmac_sha256(master, b"CTSE1 key-check"), header80)[:16]


def file_key(master, nonce_prefix):
    return hmac_sha256(master, b"CTSE1 file-key", nonce_prefix)


def parse_header(data):
    if len(data) < 8 or data[:8] != MAGIC:
        raise CtseError("not a secure CherryTree document")
    if len(data) < HEADER_SIZE:
        raise CtseError("truncated header")
    version, kdf, cipher, log2n, r, p, chunk_log2 = struct.unpack_from("<HBBBBBB", data, 8)
    salt = data[16:48]
    nonce_prefix = data[48:64]
    plain_size, flags = struct.unpack_from("<QQ", data, 64)
    check = data[80:96]
    if version != FORMAT_VERSION or kdf != KDF_SCRYPT or cipher != CIPHER_XCHACHA20POLY1305 or flags != 0:
        raise CtseError("unsupported version / algorithm")
    if not (10 <= log2n <= 24 and 1 <= r <= 32 and 1 <= p <= 16 and 12 <= chunk_log2 <= 24):
        raise CtseError("invalid parameters")
    if 128 * r * (1 << log2n) > MAX_KDF_MEMORY:
        raise CtseError("key derivation would need too much memory")
    return dict(version=version, log2n=log2n, r=r, p=p, chunk_log2=chunk_log2, salt=salt,
                nonce_prefix=nonce_prefix, plain_size=plain_size, flags=flags, key_check=check)


def chunk_count(plain_size, chunk_log2):
    return (plain_size + (1 << chunk_log2) - 1) >> chunk_log2


def decrypt_bytes(data, password):
    """Returns the plain SQLite image. Raises CtseError."""
    h = parse_header(data)
    expected = HEADER_SIZE + h["plain_size"] + TAG * chunk_count(h["plain_size"], h["chunk_log2"])
    if len(data) != expected:
        raise CtseError("file size does not match the header (truncated or damaged)")
    master = derive_master(password, h["salt"], h["log2n"], h["r"], h["p"])
    if not hmac.compare_digest(key_check(master, data[:80]), h["key_check"]):
        raise CtseError("wrong password")
    fkey = file_key(master, h["nonce_prefix"])
    chunk = 1 << h["chunk_log2"]
    out = bytearray()
    pos = HEADER_SIZE
    for i in range(chunk_count(h["plain_size"], h["chunk_log2"])):
        n = min(chunk, h["plain_size"] - i * chunk)
        nonce = h["nonce_prefix"] + struct.pack("<Q", i)
        try:
            out += xchacha_decrypt(fkey, nonce, data[:HEADER_SIZE], data[pos:pos + n + TAG])
        except InvalidTag:
            raise CtseError("authentication failed in block %d: the file is damaged or modified" % i)
        pos += n + TAG
    return bytes(out)


def encrypt_bytes(plain, password, log2n=DEFAULT_LOG2_N, r=DEFAULT_R, p=DEFAULT_P, chunk_log2=DEFAULT_CHUNK_LOG2):
    salt = os.urandom(32)
    nonce_prefix = os.urandom(16)
    master = derive_master(password, salt, log2n, r, p)
    head = bytearray(MAGIC)
    head += struct.pack("<HBBBBBB", FORMAT_VERSION, KDF_SCRYPT, CIPHER_XCHACHA20POLY1305, log2n, r, p, chunk_log2)
    head += salt + nonce_prefix + struct.pack("<QQ", len(plain), 0)
    head += key_check(master, bytes(head))
    assert len(head) == HEADER_SIZE
    fkey = file_key(master, nonce_prefix)
    chunk = 1 << chunk_log2
    out = bytearray(head)
    for i in range(chunk_count(len(plain), chunk_log2)):
        out += xchacha_encrypt(fkey, nonce_prefix + struct.pack("<Q", i), bytes(head), plain[i * chunk:(i + 1) * chunk])
    return bytes(out)


def get_password(args, confirm=False):
    if args.password_file:
        with open(args.password_file, "rb") as f:
            return f.readline().rstrip(b"\r\n")
    env = os.environ.get("CTSE_PASSWORD")
    if env is not None:
        return env.encode("utf-8")
    pw = getpass.getpass("Password: ")
    if confirm and getpass.getpass("Repeat password: ") != pw:
        sys.exit("The passwords do not match")
    return pw.encode("utf-8")


def atomic_write(path, data):
    tmp = path + ".part"
    with open(tmp, "wb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


def main(argv=None):
    ap = argparse.ArgumentParser(description="CherryTree secure SQLite document (.ctse) tool")
    ap.add_argument("--password-file", help="read the password from the first line of this file")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("info").add_argument("file")
    sp = sub.add_parser("decrypt"); sp.add_argument("file"); sp.add_argument("out")
    sp = sub.add_parser("encrypt"); sp.add_argument("file"); sp.add_argument("out")
    sub.add_parser("verify").add_argument("file")
    args = ap.parse_args(argv)
    try:
        if args.cmd == "info":
            with open(args.file, "rb") as f:
                h = parse_header(f.read(HEADER_SIZE))
            print("format version : %d" % h["version"])
            print("kdf            : scrypt N=2^%d r=%d p=%d (%d MiB)" % (h["log2n"], h["r"], h["p"], 128 * h["r"] * (1 << h["log2n"]) >> 20))
            print("cipher         : XChaCha20-Poly1305, %d KiB blocks" % ((1 << h["chunk_log2"]) >> 10))
            print("database size  : %d bytes" % h["plain_size"])
            print("salt           : %s" % h["salt"].hex())
        elif args.cmd in ("decrypt", "verify"):
            with open(args.file, "rb") as f:
                data = f.read()
            plain = decrypt_bytes(data, get_password(args))
            if args.cmd == "decrypt":
                if os.path.exists(args.out):
                    sys.exit("refusing to overwrite " + args.out)
                with open(args.out, "xb") as f:
                    f.write(plain)
                print("written %s (%d bytes) - it is NOT encrypted!" % (args.out, len(plain)))
            else:
                print("OK: %d blocks authenticated" % chunk_count(len(plain), parse_header(data)["chunk_log2"]))
        elif args.cmd == "encrypt":
            with open(args.file, "rb") as f:
                plain = f.read()
            if not plain.startswith(b"SQLite format 3\x00"):
                sys.exit("the input is not an SQLite database (use a .ctb file)")
            atomic_write(args.out, encrypt_bytes(plain, get_password(args, confirm=True)))
            print("written", args.out)
    except CtseError as e:
        sys.exit("error: %s" % e)


if __name__ == "__main__":
    main()
