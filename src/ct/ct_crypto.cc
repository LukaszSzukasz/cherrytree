/*
 * ct_crypto.cc
 *
 * See ct_crypto.h. Every primitive in this file is verified against
 * independent implementations / published test vectors by
 * tests/tests_sqlite_crypt.cpp.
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

#if defined(_WIN32)
// rand_s() is only declared when this is defined before the first <stdlib.h>
#ifndef _CRT_RAND_S
#define _CRT_RAND_S
#endif
#endif

#include "ct_crypto.h"
#include <glib.h>
#include <cstdlib>
#include <cstring>
#include <new>
#include <vector>
#if defined(_WIN32)
// declared by <stdlib.h> only when _CRT_RAND_S was defined before its first inclusion; the C runtime always exports it
extern "C" int rand_s(unsigned int* randomValue);
#else
#include <cerrno>
#include <fcntl.h>
#include <unistd.h>
#ifndef O_CLOEXEC
#define O_CLOEXEC 0
#endif
#endif

namespace ct_crypto {

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

static inline uint32_t load32le(const uint8_t* p)
{
    return  (uint32_t)p[0]        |
           ((uint32_t)p[1] << 8)  |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static inline void store32le(uint8_t* p, uint32_t v)
{
    p[0] = (uint8_t)(v);
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

static inline void store64le(uint8_t* p, uint64_t v)
{
    store32le(p, (uint32_t)v);
    store32le(p + 4, (uint32_t)(v >> 32));
}

void secure_wipe(void* p, size_t n)
{
    if (not p) return;
    volatile uint8_t* v = static_cast<volatile uint8_t*>(p);
    while (n--) {
        *v++ = 0;
    }
#if defined(__GNUC__) || defined(__clang__)
    __asm__ __volatile__("" : : "r"(p) : "memory");
#endif
}

bool constant_time_equal(const void* a, const void* b, size_t n)
{
    const uint8_t* pa = static_cast<const uint8_t*>(a);
    const uint8_t* pb = static_cast<const uint8_t*>(b);
    uint8_t diff = 0;
    for (size_t i = 0; i < n; ++i) {
        diff |= (uint8_t)(pa[i] ^ pb[i]);
    }
    return 0 == diff;
}

bool random_bytes(void* out, size_t n)
{
    uint8_t* p = static_cast<uint8_t*>(out);
#if defined(_WIN32)
    while (n > 0) {
        unsigned int v{0};
        if (0 != rand_s(&v)) {
            return false;
        }
        const size_t c = n < sizeof(v) ? n : sizeof(v);
        std::memcpy(p, &v, c);
        p += c;
        n -= c;
    }
    return true;
#else
    int fd;
    do {
        fd = ::open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    } while (fd < 0 and EINTR == errno);
    if (fd < 0) {
        return false;
    }
    bool ok{true};
    while (n > 0) {
        const ssize_t got = ::read(fd, p, n);
        if (got < 0) {
            if (EINTR == errno) continue;
            ok = false;
            break;
        }
        if (0 == got) {
            ok = false;
            break;
        }
        p += (size_t)got;
        n -= (size_t)got;
    }
    ::close(fd);
    return ok;
#endif
}

// ---------------------------------------------------------------------------
// HMAC-SHA256 / PBKDF2 (SHA-256 itself comes from GLib)
// ---------------------------------------------------------------------------

void hmac_sha256(const void* key, size_t key_len, std::initializer_list<Part> parts, uint8_t out[HMAC_SIZE])
{
    static const guchar emptyKey{0};
    GHmac* pHmac = g_hmac_new(G_CHECKSUM_SHA256,
                              key_len ? static_cast<const guchar*>(key) : &emptyKey,
                              (gssize)key_len);
    for (const Part& part : parts) {
        if (part.len) {
            g_hmac_update(pHmac, static_cast<const guchar*>(part.data), (gssize)part.len);
        }
    }
    gsize digest_len{HMAC_SIZE};
    g_hmac_get_digest(pHmac, out, &digest_len);
    g_hmac_unref(pHmac);
}

void pbkdf2_hmac_sha256(const uint8_t* password, size_t password_len,
                        const uint8_t* salt, size_t salt_len,
                        uint32_t iterations,
                        uint8_t* out, size_t out_len)
{
    uint8_t U[HMAC_SIZE];
    uint8_t T[HMAC_SIZE];
    uint32_t block{1};
    size_t done{0};
    while (done < out_len) {
        const uint8_t be[4] = {(uint8_t)(block >> 24), (uint8_t)(block >> 16), (uint8_t)(block >> 8), (uint8_t)block};
        hmac_sha256(password, password_len, {{salt, salt_len}, {be, 4}}, U);
        std::memcpy(T, U, HMAC_SIZE);
        for (uint32_t i = 1; i < iterations; ++i) {
            hmac_sha256(password, password_len, {{U, HMAC_SIZE}}, U);
            for (size_t j = 0; j < HMAC_SIZE; ++j) {
                T[j] ^= U[j];
            }
        }
        const size_t chunk = (out_len - done) < HMAC_SIZE ? (out_len - done) : HMAC_SIZE;
        std::memcpy(out + done, T, chunk);
        done += chunk;
        ++block;
    }
    secure_wipe(U, sizeof(U));
    secure_wipe(T, sizeof(T));
}

// ---------------------------------------------------------------------------
// scrypt (RFC 7914)
// ---------------------------------------------------------------------------

static inline uint32_t rotl32(uint32_t v, int n)
{
    return (v << n) | (v >> (32 - n));
}

static void salsa20_8(uint32_t B[16])
{
    uint32_t x[16];
    std::memcpy(x, B, sizeof(x));
    for (int i = 0; i < 8; i += 2) {
        // columns
        x[ 4] ^= rotl32(x[ 0] + x[12],  7);  x[ 8] ^= rotl32(x[ 4] + x[ 0],  9);
        x[12] ^= rotl32(x[ 8] + x[ 4], 13);  x[ 0] ^= rotl32(x[12] + x[ 8], 18);
        x[ 9] ^= rotl32(x[ 5] + x[ 1],  7);  x[13] ^= rotl32(x[ 9] + x[ 5],  9);
        x[ 1] ^= rotl32(x[13] + x[ 9], 13);  x[ 5] ^= rotl32(x[ 1] + x[13], 18);
        x[14] ^= rotl32(x[10] + x[ 6],  7);  x[ 2] ^= rotl32(x[14] + x[10],  9);
        x[ 6] ^= rotl32(x[ 2] + x[14], 13);  x[10] ^= rotl32(x[ 6] + x[ 2], 18);
        x[ 3] ^= rotl32(x[15] + x[11],  7);  x[ 7] ^= rotl32(x[ 3] + x[15],  9);
        x[11] ^= rotl32(x[ 7] + x[ 3], 13);  x[15] ^= rotl32(x[11] + x[ 7], 18);
        // rows
        x[ 1] ^= rotl32(x[ 0] + x[ 3],  7);  x[ 2] ^= rotl32(x[ 1] + x[ 0],  9);
        x[ 3] ^= rotl32(x[ 2] + x[ 1], 13);  x[ 0] ^= rotl32(x[ 3] + x[ 2], 18);
        x[ 6] ^= rotl32(x[ 5] + x[ 4],  7);  x[ 7] ^= rotl32(x[ 6] + x[ 5],  9);
        x[ 4] ^= rotl32(x[ 7] + x[ 6], 13);  x[ 5] ^= rotl32(x[ 4] + x[ 7], 18);
        x[11] ^= rotl32(x[10] + x[ 9],  7);  x[ 8] ^= rotl32(x[11] + x[10],  9);
        x[ 9] ^= rotl32(x[ 8] + x[11], 13);  x[10] ^= rotl32(x[ 9] + x[ 8], 18);
        x[12] ^= rotl32(x[15] + x[14],  7);  x[13] ^= rotl32(x[12] + x[15],  9);
        x[14] ^= rotl32(x[13] + x[12], 13);  x[15] ^= rotl32(x[14] + x[13], 18);
    }
    for (int i = 0; i < 16; ++i) {
        B[i] += x[i];
    }
}

// B: 32*r words in/out, Y: 32*r words scratch
static void scrypt_blockmix(uint32_t* B, uint32_t* Y, const uint32_t r)
{
    uint32_t X[16];
    std::memcpy(X, &B[(size_t)(2 * r - 1) * 16], sizeof(X));
    for (uint32_t i = 0; i < 2 * r; ++i) {
        for (int k = 0; k < 16; ++k) {
            X[k] ^= B[(size_t)i * 16 + k];
        }
        salsa20_8(X);
        std::memcpy(&Y[(size_t)i * 16], X, sizeof(X));
    }
    for (uint32_t i = 0; i < r; ++i) {
        std::memcpy(&B[(size_t)i * 16],       &Y[(size_t)(2 * i) * 16],     64);
        std::memcpy(&B[(size_t)(i + r) * 16], &Y[(size_t)(2 * i + 1) * 16], 64);
    }
}

static void scrypt_romix(uint32_t* B, uint32_t* Y, uint32_t* V, const uint32_t r, const uint64_t N)
{
    const size_t words = (size_t)32 * r;
    for (uint64_t i = 0; i < N; ++i) {
        std::memcpy(&V[(size_t)i * words], B, words * sizeof(uint32_t));
        scrypt_blockmix(B, Y, r);
    }
    for (uint64_t i = 0; i < N; ++i) {
        const uint32_t* last = &B[(size_t)(2 * r - 1) * 16];
        const uint64_t j = ((uint64_t)last[0] | ((uint64_t)last[1] << 32)) & (N - 1);
        const uint32_t* Vj = &V[(size_t)j * words];
        for (size_t k = 0; k < words; ++k) {
            B[k] ^= Vj[k];
        }
        scrypt_blockmix(B, Y, r);
    }
}

uint64_t scrypt_memory_needed(uint64_t N, uint32_t r, uint32_t p)
{
    if (N < 2 or (N & (N - 1)) != 0 or 0 == r or 0 == p) {
        return 0;
    }
    if ((uint64_t)r * (uint64_t)p >= (1ull << 30)) {
        return 0;
    }
    const uint64_t block = 128ull * r;
    if (N > (UINT64_MAX / 2) / block) {
        return 0;
    }
    const uint64_t total = N * block + 2 * block + (uint64_t)p * block;
    if (total / block < N or total > (uint64_t)SIZE_MAX / 2) {
        return 0;
    }
    return total;
}

bool scrypt(const uint8_t* password, size_t password_len,
            const uint8_t* salt, size_t salt_len,
            uint64_t N, uint32_t r, uint32_t p,
            uint8_t* out, size_t out_len)
{
    if (0 == scrypt_memory_needed(N, r, p)) {
        return false;
    }
    const size_t block_bytes = (size_t)128 * r;
    const size_t words = (size_t)32 * r;

    std::vector<uint8_t> B;
    uint32_t* V{nullptr};
    uint32_t* XY{nullptr};
    try {
        B.resize((size_t)p * block_bytes);
    }
    catch (const std::bad_alloc&) {
        return false;
    }
    V = static_cast<uint32_t*>(std::malloc((size_t)N * block_bytes));
    XY = static_cast<uint32_t*>(std::malloc(2 * block_bytes));
    if (not V or not XY) {
        std::free(V);
        std::free(XY);
        return false;
    }

    pbkdf2_hmac_sha256(password, password_len, salt, salt_len, 1, B.data(), B.size());

    uint32_t* Bw = XY;           // words
    uint32_t* Y  = XY + words;   // words
    for (uint32_t i = 0; i < p; ++i) {
        uint8_t* Bi = B.data() + (size_t)i * block_bytes;
        for (size_t k = 0; k < words; ++k) {
            Bw[k] = load32le(Bi + 4 * k);
        }
        scrypt_romix(Bw, Y, V, r, N);
        for (size_t k = 0; k < words; ++k) {
            store32le(Bi + 4 * k, Bw[k]);
        }
    }

    pbkdf2_hmac_sha256(password, password_len, B.data(), B.size(), 1, out, out_len);

    secure_wipe(V, (size_t)N * block_bytes);
    secure_wipe(XY, 2 * block_bytes);
    secure_wipe(B.data(), B.size());
    std::free(V);
    std::free(XY);
    return true;
}

// ---------------------------------------------------------------------------
// ChaCha20 / HChaCha20
// ---------------------------------------------------------------------------

#define CT_QR(a, b, c, d)                       \
    a += b; d ^= a; d = rotl32(d, 16);          \
    c += d; b ^= c; b = rotl32(b, 12);          \
    a += b; d ^= a; d = rotl32(d,  8);          \
    c += d; b ^= c; b = rotl32(b,  7);

static const uint32_t CHACHA_SIGMA[4] = {0x61707865u, 0x3320646eu, 0x79622d32u, 0x6b206574u};

static void chacha_rounds(uint32_t x[16])
{
    for (int i = 0; i < 10; ++i) {
        CT_QR(x[0], x[4], x[ 8], x[12])
        CT_QR(x[1], x[5], x[ 9], x[13])
        CT_QR(x[2], x[6], x[10], x[14])
        CT_QR(x[3], x[7], x[11], x[15])
        CT_QR(x[0], x[5], x[10], x[15])
        CT_QR(x[1], x[6], x[11], x[12])
        CT_QR(x[2], x[7], x[ 8], x[13])
        CT_QR(x[3], x[4], x[ 9], x[14])
    }
}

void hchacha20(const uint8_t key[KEY_SIZE], const uint8_t nonce16[16], uint8_t out[KEY_SIZE])
{
    uint32_t x[16];
    for (int i = 0; i < 4; ++i) x[i] = CHACHA_SIGMA[i];
    for (int i = 0; i < 8; ++i) x[4 + i] = load32le(key + 4 * i);
    for (int i = 0; i < 4; ++i) x[12 + i] = load32le(nonce16 + 4 * i);
    chacha_rounds(x);
    for (int i = 0; i < 4; ++i) store32le(out + 4 * i, x[i]);
    for (int i = 0; i < 4; ++i) store32le(out + 16 + 4 * i, x[12 + i]);
    secure_wipe(x, sizeof(x));
}

static void chacha20_block(const uint32_t key[8], uint32_t counter, const uint32_t nonce[3], uint8_t out[64])
{
    uint32_t s[16];
    uint32_t x[16];
    for (int i = 0; i < 4; ++i) s[i] = CHACHA_SIGMA[i];
    for (int i = 0; i < 8; ++i) s[4 + i] = key[i];
    s[12] = counter;
    s[13] = nonce[0];
    s[14] = nonce[1];
    s[15] = nonce[2];
    std::memcpy(x, s, sizeof(x));
    chacha_rounds(x);
    for (int i = 0; i < 16; ++i) {
        store32le(out + 4 * i, x[i] + s[i]);
    }
    secure_wipe(s, sizeof(s));
    secure_wipe(x, sizeof(x));
}

static void chacha20_xor(const uint8_t key[KEY_SIZE], const uint8_t nonce12[12], uint32_t counter,
                         const uint8_t* in, uint8_t* out, size_t len)
{
    uint32_t k[8];
    uint32_t n[3];
    for (int i = 0; i < 8; ++i) k[i] = load32le(key + 4 * i);
    for (int i = 0; i < 3; ++i) n[i] = load32le(nonce12 + 4 * i);
    uint8_t block[64];
    while (len > 0) {
        chacha20_block(k, counter++, n, block);
        const size_t c = len < 64 ? len : 64;
        for (size_t i = 0; i < c; ++i) {
            out[i] = (uint8_t)(in[i] ^ block[i]);
        }
        in += c;
        out += c;
        len -= c;
    }
    secure_wipe(block, sizeof(block));
    secure_wipe(k, sizeof(k));
}

// ---------------------------------------------------------------------------
// Poly1305 (26 bit limbs, 32 bit implementation)
// ---------------------------------------------------------------------------

struct Poly1305
{
    uint32_t r[5];
    uint32_t h[5];
    uint32_t pad[4];
    size_t   leftover;
    uint8_t  buffer[16];
    uint8_t  final_flag;
};

static void poly1305_init(Poly1305& st, const uint8_t key[32])
{
    st.r[0] = (load32le(key +  0)     ) & 0x3ffffff;
    st.r[1] = (load32le(key +  3) >> 2) & 0x3ffff03;
    st.r[2] = (load32le(key +  6) >> 4) & 0x3ffc0ff;
    st.r[3] = (load32le(key +  9) >> 6) & 0x3f03fff;
    st.r[4] = (load32le(key + 12) >> 8) & 0x00fffff;
    for (int i = 0; i < 5; ++i) st.h[i] = 0;
    for (int i = 0; i < 4; ++i) st.pad[i] = load32le(key + 16 + 4 * i);
    st.leftover = 0;
    st.final_flag = 0;
}

static void poly1305_blocks(Poly1305& st, const uint8_t* m, size_t bytes)
{
    const uint32_t hibit = st.final_flag ? 0 : (1u << 24);
    const uint32_t r0 = st.r[0], r1 = st.r[1], r2 = st.r[2], r3 = st.r[3], r4 = st.r[4];
    const uint32_t s1 = r1 * 5, s2 = r2 * 5, s3 = r3 * 5, s4 = r4 * 5;
    uint32_t h0 = st.h[0], h1 = st.h[1], h2 = st.h[2], h3 = st.h[3], h4 = st.h[4];

    while (bytes >= 16) {
        h0 += (load32le(m +  0)     ) & 0x3ffffff;
        h1 += (load32le(m +  3) >> 2) & 0x3ffffff;
        h2 += (load32le(m +  6) >> 4) & 0x3ffffff;
        h3 += (load32le(m +  9) >> 6) & 0x3ffffff;
        h4 += (load32le(m + 12) >> 8) | hibit;

        const uint64_t d0 = (uint64_t)h0*r0 + (uint64_t)h1*s4 + (uint64_t)h2*s3 + (uint64_t)h3*s2 + (uint64_t)h4*s1;
        uint64_t       d1 = (uint64_t)h0*r1 + (uint64_t)h1*r0 + (uint64_t)h2*s4 + (uint64_t)h3*s3 + (uint64_t)h4*s2;
        uint64_t       d2 = (uint64_t)h0*r2 + (uint64_t)h1*r1 + (uint64_t)h2*r0 + (uint64_t)h3*s4 + (uint64_t)h4*s3;
        uint64_t       d3 = (uint64_t)h0*r3 + (uint64_t)h1*r2 + (uint64_t)h2*r1 + (uint64_t)h3*r0 + (uint64_t)h4*s4;
        uint64_t       d4 = (uint64_t)h0*r4 + (uint64_t)h1*r3 + (uint64_t)h2*r2 + (uint64_t)h3*r1 + (uint64_t)h4*r0;

        uint32_t c;
        c = (uint32_t)(d0 >> 26); h0 = (uint32_t)d0 & 0x3ffffff;
        d1 += c; c = (uint32_t)(d1 >> 26); h1 = (uint32_t)d1 & 0x3ffffff;
        d2 += c; c = (uint32_t)(d2 >> 26); h2 = (uint32_t)d2 & 0x3ffffff;
        d3 += c; c = (uint32_t)(d3 >> 26); h3 = (uint32_t)d3 & 0x3ffffff;
        d4 += c; c = (uint32_t)(d4 >> 26); h4 = (uint32_t)d4 & 0x3ffffff;
        h0 += c * 5; c = h0 >> 26; h0 &= 0x3ffffff;
        h1 += c;

        m += 16;
        bytes -= 16;
    }
    st.h[0] = h0; st.h[1] = h1; st.h[2] = h2; st.h[3] = h3; st.h[4] = h4;
}

static void poly1305_update(Poly1305& st, const uint8_t* m, size_t bytes)
{
    if (st.leftover) {
        size_t want = 16 - st.leftover;
        if (want > bytes) want = bytes;
        std::memcpy(st.buffer + st.leftover, m, want);
        bytes -= want;
        m += want;
        st.leftover += want;
        if (st.leftover < 16) return;
        poly1305_blocks(st, st.buffer, 16);
        st.leftover = 0;
    }
    if (bytes >= 16) {
        const size_t want = bytes & ~(size_t)15;
        poly1305_blocks(st, m, want);
        m += want;
        bytes -= want;
    }
    if (bytes) {
        std::memcpy(st.buffer + st.leftover, m, bytes);
        st.leftover += bytes;
    }
}

static void poly1305_finish(Poly1305& st, uint8_t mac[16])
{
    if (st.leftover) {
        size_t i = st.leftover;
        st.buffer[i++] = 1;
        for (; i < 16; ++i) st.buffer[i] = 0;
        st.final_flag = 1;
        poly1305_blocks(st, st.buffer, 16);
    }

    uint32_t h0 = st.h[0], h1 = st.h[1], h2 = st.h[2], h3 = st.h[3], h4 = st.h[4];
    uint32_t c;
    c = h1 >> 26; h1 &= 0x3ffffff;
    h2 += c; c = h2 >> 26; h2 &= 0x3ffffff;
    h3 += c; c = h3 >> 26; h3 &= 0x3ffffff;
    h4 += c; c = h4 >> 26; h4 &= 0x3ffffff;
    h0 += c * 5; c = h0 >> 26; h0 &= 0x3ffffff;
    h1 += c;

    // compute h + -p
    uint32_t g0 = h0 + 5; c = g0 >> 26; g0 &= 0x3ffffff;
    uint32_t g1 = h1 + c; c = g1 >> 26; g1 &= 0x3ffffff;
    uint32_t g2 = h2 + c; c = g2 >> 26; g2 &= 0x3ffffff;
    uint32_t g3 = h3 + c; c = g3 >> 26; g3 &= 0x3ffffff;
    uint32_t g4 = h4 + c - (1u << 26);

    // select h if h < p, or h + -p if h >= p
    uint32_t mask = (g4 >> 31) - 1;
    g0 &= mask; g1 &= mask; g2 &= mask; g3 &= mask; g4 &= mask;
    mask = ~mask;
    h0 = (h0 & mask) | g0;
    h1 = (h1 & mask) | g1;
    h2 = (h2 & mask) | g2;
    h3 = (h3 & mask) | g3;
    h4 = (h4 & mask) | g4;

    // h = h % 2^128
    h0 = ((h0      ) | (h1 << 26)) & 0xffffffff;
    h1 = ((h1 >>  6) | (h2 << 20)) & 0xffffffff;
    h2 = ((h2 >> 12) | (h3 << 14)) & 0xffffffff;
    h3 = ((h3 >> 18) | (h4 <<  8)) & 0xffffffff;

    // mac = (h + pad) % 2^128
    uint64_t f;
    f = (uint64_t)h0 + st.pad[0];              h0 = (uint32_t)f;
    f = (uint64_t)h1 + st.pad[1] + (f >> 32);  h1 = (uint32_t)f;
    f = (uint64_t)h2 + st.pad[2] + (f >> 32);  h2 = (uint32_t)f;
    f = (uint64_t)h3 + st.pad[3] + (f >> 32);  h3 = (uint32_t)f;

    store32le(mac +  0, h0);
    store32le(mac +  4, h1);
    store32le(mac +  8, h2);
    store32le(mac + 12, h3);

    secure_wipe(&st, sizeof(st));
}

// ---------------------------------------------------------------------------
// AEAD (RFC 8439 construction)
// ---------------------------------------------------------------------------

static void aead_compute_tag(const uint8_t otk[32],
                             const uint8_t* aad, size_t aad_len,
                             const uint8_t* ct, size_t ct_len,
                             uint8_t tag[TAG_SIZE])
{
    static const uint8_t zeros[16] = {0};
    Poly1305 st;
    poly1305_init(st, otk);
    poly1305_update(st, aad, aad_len);
    if (aad_len % 16) poly1305_update(st, zeros, 16 - (aad_len % 16));
    poly1305_update(st, ct, ct_len);
    if (ct_len % 16) poly1305_update(st, zeros, 16 - (ct_len % 16));
    uint8_t lens[16];
    store64le(lens, (uint64_t)aad_len);
    store64le(lens + 8, (uint64_t)ct_len);
    poly1305_update(st, lens, 16);
    poly1305_finish(st, tag);
}

static void aead_one_time_key(const uint8_t key[KEY_SIZE], const uint8_t nonce12[12], uint8_t otk[32])
{
    uint32_t k[8];
    uint32_t n[3];
    for (int i = 0; i < 8; ++i) k[i] = load32le(key + 4 * i);
    for (int i = 0; i < 3; ++i) n[i] = load32le(nonce12 + 4 * i);
    uint8_t block[64];
    chacha20_block(k, 0, n, block);
    std::memcpy(otk, block, 32);
    secure_wipe(block, sizeof(block));
    secure_wipe(k, sizeof(k));
}

void chacha20poly1305_ietf_encrypt(const uint8_t key[KEY_SIZE], const uint8_t nonce12[12],
                                   const uint8_t* aad, size_t aad_len,
                                   const uint8_t* in, size_t in_len,
                                   uint8_t* out, uint8_t tag[TAG_SIZE])
{
    uint8_t otk[32];
    aead_one_time_key(key, nonce12, otk);
    chacha20_xor(key, nonce12, 1, in, out, in_len);
    aead_compute_tag(otk, aad, aad_len, out, in_len, tag);
    secure_wipe(otk, sizeof(otk));
}

bool chacha20poly1305_ietf_decrypt(const uint8_t key[KEY_SIZE], const uint8_t nonce12[12],
                                   const uint8_t* aad, size_t aad_len,
                                   const uint8_t* in, size_t in_len,
                                   const uint8_t tag[TAG_SIZE], uint8_t* out)
{
    uint8_t otk[32];
    uint8_t expected[TAG_SIZE];
    aead_one_time_key(key, nonce12, otk);
    aead_compute_tag(otk, aad, aad_len, in, in_len, expected);
    secure_wipe(otk, sizeof(otk));
    const bool ok = constant_time_equal(expected, tag, TAG_SIZE);
    if (ok) {
        chacha20_xor(key, nonce12, 1, in, out, in_len);
    }
    return ok;
}

static void xchacha_setup(const uint8_t key[KEY_SIZE], const uint8_t nonce24[XNONCE_SIZE],
                          uint8_t subkey[KEY_SIZE], uint8_t nonce12[12])
{
    hchacha20(key, nonce24, subkey);
    std::memset(nonce12, 0, 4);
    std::memcpy(nonce12 + 4, nonce24 + 16, 8);
}

void xchacha20poly1305_encrypt(const uint8_t key[KEY_SIZE], const uint8_t nonce24[XNONCE_SIZE],
                               const uint8_t* aad, size_t aad_len,
                               const uint8_t* in, size_t in_len,
                               uint8_t* out, uint8_t tag[TAG_SIZE])
{
    uint8_t subkey[KEY_SIZE];
    uint8_t nonce12[12];
    xchacha_setup(key, nonce24, subkey, nonce12);
    chacha20poly1305_ietf_encrypt(subkey, nonce12, aad, aad_len, in, in_len, out, tag);
    secure_wipe(subkey, sizeof(subkey));
}

bool xchacha20poly1305_decrypt(const uint8_t key[KEY_SIZE], const uint8_t nonce24[XNONCE_SIZE],
                               const uint8_t* aad, size_t aad_len,
                               const uint8_t* in, size_t in_len,
                               const uint8_t tag[TAG_SIZE], uint8_t* out)
{
    uint8_t subkey[KEY_SIZE];
    uint8_t nonce12[12];
    xchacha_setup(key, nonce24, subkey, nonce12);
    const bool ok = chacha20poly1305_ietf_decrypt(subkey, nonce12, aad, aad_len, in, in_len, tag, out);
    secure_wipe(subkey, sizeof(subkey));
    return ok;
}

} // namespace ct_crypto
