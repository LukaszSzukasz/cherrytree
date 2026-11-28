/*
 * ct_crypto.h
 *
 * Small, dependency-free (apart from GLib's SHA-256/HMAC) cryptographic
 * building blocks used by the "secure SQLite" document storage (.ctse):
 *
 *  - scrypt (RFC 7914)                       password -> key, memory hard
 *  - XChaCha20-Poly1305 AEAD                 (RFC 8439 + draft-irtf-cfrg-xchacha)
 *  - HMAC-SHA256 / PBKDF2-HMAC-SHA256
 *  - OS CSPRNG, constant time compare, secure wipe
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 */

#pragma once

#include <cstddef>
#include <cstdint>
#include <initializer_list>
#include <utility>

namespace ct_crypto {

constexpr size_t KEY_SIZE   = 32;   // XChaCha20 / HMAC-SHA256 key
constexpr size_t TAG_SIZE   = 16;   // Poly1305 tag
constexpr size_t XNONCE_SIZE = 24;  // XChaCha20 nonce
constexpr size_t HMAC_SIZE  = 32;   // HMAC-SHA256 output

struct Part { const void* data; size_t len; };

/** Zero memory in a way the compiler is not allowed to optimise away. */
void secure_wipe(void* p, size_t n);

/** Constant time comparison, true if equal. */
bool constant_time_equal(const void* a, const void* b, size_t n);

/** Cryptographically secure random bytes from the operating system. */
bool random_bytes(void* out, size_t n);

/** HMAC-SHA256 over the concatenation of the given parts. */
void hmac_sha256(const void* key, size_t key_len, std::initializer_list<Part> parts, uint8_t out[HMAC_SIZE]);

/** PBKDF2-HMAC-SHA256. */
void pbkdf2_hmac_sha256(const uint8_t* password, size_t password_len,
                        const uint8_t* salt, size_t salt_len,
                        uint32_t iterations,
                        uint8_t* out, size_t out_len);

/** Memory needed by scrypt (bytes) or 0 on invalid/overflowing parameters. */
uint64_t scrypt_memory_needed(uint64_t N, uint32_t r, uint32_t p);

/**
 * scrypt, RFC 7914.
 * N must be a power of two > 1. Returns false on invalid parameters or when
 * the memory cannot be allocated.
 */
bool scrypt(const uint8_t* password, size_t password_len,
            const uint8_t* salt, size_t salt_len,
            uint64_t N, uint32_t r, uint32_t p,
            uint8_t* out, size_t out_len);

/** HChaCha20, the subkey derivation step of XChaCha20. */
void hchacha20(const uint8_t key[KEY_SIZE], const uint8_t nonce16[16], uint8_t out[KEY_SIZE]);

/** ChaCha20-Poly1305 as in RFC 8439 (96 bit nonce). out may equal in. */
void chacha20poly1305_ietf_encrypt(const uint8_t key[KEY_SIZE], const uint8_t nonce12[12],
                                   const uint8_t* aad, size_t aad_len,
                                   const uint8_t* in, size_t in_len,
                                   uint8_t* out, uint8_t tag[TAG_SIZE]);
bool chacha20poly1305_ietf_decrypt(const uint8_t key[KEY_SIZE], const uint8_t nonce12[12],
                                   const uint8_t* aad, size_t aad_len,
                                   const uint8_t* in, size_t in_len,
                                   const uint8_t tag[TAG_SIZE], uint8_t* out);

/** XChaCha20-Poly1305 (192 bit nonce). out may equal in. */
void xchacha20poly1305_encrypt(const uint8_t key[KEY_SIZE], const uint8_t nonce24[XNONCE_SIZE],
                               const uint8_t* aad, size_t aad_len,
                               const uint8_t* in, size_t in_len,
                               uint8_t* out, uint8_t tag[TAG_SIZE]);

/** Verifies the tag first; out is written only when the tag is valid. out may equal in. */
bool xchacha20poly1305_decrypt(const uint8_t key[KEY_SIZE], const uint8_t nonce24[XNONCE_SIZE],
                               const uint8_t* aad, size_t aad_len,
                               const uint8_t* in, size_t in_len,
                               const uint8_t tag[TAG_SIZE], uint8_t* out);

} // namespace ct_crypto
