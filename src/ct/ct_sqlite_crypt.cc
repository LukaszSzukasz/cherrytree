/*
 * ct_sqlite_crypt.cc
 *
 * See ct_sqlite_crypt.h for the overview and docs/SECURE_STORAGE_FORMAT.md for
 * the exact file format.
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

#include "ct_sqlite_crypt.h"
#include "ct_crypto.h"

#include <sqlite3.h>
#include <glib.h>
#include <glib/gstdio.h>

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <limits>
#include <map>
#include <mutex>
#include <new>
#include <vector>

#if defined(_WIN32)
#include <io.h>
#else
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

using Status = CtSqliteCrypt::Status;

namespace {

// ===========================================================================
// container format
// ===========================================================================

constexpr uint8_t  MAGIC[8]{0x89, 'C', 'T', 'S', 'E', 0x0D, 0x0A, 0x1A};
constexpr size_t   HEADER_SIZE{96};
constexpr size_t   HEADER_AUTH_SIZE{80};        // header bytes covered by the key check
constexpr uint16_t FORMAT_VERSION{1};
constexpr uint8_t  KDF_SCRYPT{1};
constexpr uint8_t  CIPHER_XCHACHA20POLY1305{1};
constexpr uint8_t  DEFAULT_LOG2_N{17};          // 128 MiB, ~0.4 s
constexpr uint8_t  DEFAULT_R{8};
constexpr uint8_t  DEFAULT_P{1};
constexpr uint8_t  DEFAULT_CHUNK_LOG2{16};      // 64 KiB
constexpr uint8_t  MIN_CHUNK_LOG2{12};
constexpr uint8_t  MAX_CHUNK_LOG2{24};
constexpr uint8_t  MIN_LOG2_N{10};
constexpr uint8_t  MAX_LOG2_N{24};
constexpr uint64_t MAX_KDF_MEMORY{1ull << 30};  // never let a file make us allocate more
constexpr uint64_t MAX_PLAIN_SIZE{8ull << 30};
constexpr size_t   SALT_SIZE{32};
constexpr size_t   NONCE_PREFIX_SIZE{16};
constexpr size_t   KEY_CHECK_SIZE{16};

constexpr char LABEL_KEY_CHECK[] = "CTSE1 key-check";
constexpr char LABEL_FILE_KEY[]  = "CTSE1 file-key";

void put16(uint8_t* p, uint16_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); }
void put64(uint8_t* p, uint64_t v) { for (int i = 0; i < 8; ++i) p[i] = (uint8_t)(v >> (8 * i)); }
uint16_t get16(const uint8_t* p) { return (uint16_t)(p[0] | (p[1] << 8)); }
uint64_t get64(const uint8_t* p) { uint64_t v{0}; for (int i = 0; i < 8; ++i) v |= (uint64_t)p[i] << (8 * i); return v; }

struct Header
{
    uint16_t version{FORMAT_VERSION};
    uint8_t  kdf{KDF_SCRYPT};
    uint8_t  cipher{CIPHER_XCHACHA20POLY1305};
    uint8_t  log2n{DEFAULT_LOG2_N};
    uint8_t  r{DEFAULT_R};
    uint8_t  p{DEFAULT_P};
    uint8_t  chunk_log2{DEFAULT_CHUNK_LOG2};
    uint8_t  salt[SALT_SIZE]{};
    uint8_t  nonce_prefix[NONCE_PREFIX_SIZE]{};
    uint64_t plain_size{0};
    uint64_t flags{0};
    uint8_t  key_check[KEY_CHECK_SIZE]{};
};

void header_serialize(const Header& h, uint8_t out[HEADER_SIZE])
{
    std::memset(out, 0, HEADER_SIZE);
    std::memcpy(out, MAGIC, sizeof(MAGIC));
    put16(out + 8, h.version);
    out[10] = h.kdf;
    out[11] = h.cipher;
    out[12] = h.log2n;
    out[13] = h.r;
    out[14] = h.p;
    out[15] = h.chunk_log2;
    std::memcpy(out + 16, h.salt, SALT_SIZE);
    std::memcpy(out + 48, h.nonce_prefix, NONCE_PREFIX_SIZE);
    put64(out + 64, h.plain_size);
    put64(out + 72, h.flags);
    std::memcpy(out + 80, h.key_check, KEY_CHECK_SIZE);
}

Status header_parse(const uint8_t in[HEADER_SIZE], Header& h, std::string& error)
{
    if (std::memcmp(in, MAGIC, sizeof(MAGIC)) != 0) {
        error = "This is not a secure CherryTree document";
        return Status::NotSecureFile;
    }
    h.version = get16(in + 8);
    h.kdf = in[10];
    h.cipher = in[11];
    h.log2n = in[12];
    h.r = in[13];
    h.p = in[14];
    h.chunk_log2 = in[15];
    std::memcpy(h.salt, in + 16, SALT_SIZE);
    std::memcpy(h.nonce_prefix, in + 48, NONCE_PREFIX_SIZE);
    h.plain_size = get64(in + 64);
    h.flags = get64(in + 72);
    std::memcpy(h.key_check, in + 80, KEY_CHECK_SIZE);

    if (h.version != FORMAT_VERSION or h.kdf != KDF_SCRYPT or h.cipher != CIPHER_XCHACHA20POLY1305 or h.flags != 0) {
        error = "This secure document was written by a newer or unknown version of the format";
        return Status::UnsupportedVersion;
    }
    if (h.log2n < MIN_LOG2_N or h.log2n > MAX_LOG2_N or h.r < 1 or h.r > 32 or h.p < 1 or h.p > 16) {
        error = "The key derivation parameters of the document are invalid";
        return Status::Corrupted;
    }
    const uint64_t kdf_mem = ct_crypto::scrypt_memory_needed(1ull << h.log2n, h.r, h.p);
    if (0 == kdf_mem or kdf_mem > MAX_KDF_MEMORY) {
        error = "The document asks for more memory than allowed for key derivation";
        return Status::UnsupportedVersion;
    }
    if (h.chunk_log2 < MIN_CHUNK_LOG2 or h.chunk_log2 > MAX_CHUNK_LOG2) {
        error = "The chunk size of the document is invalid";
        return Status::Corrupted;
    }
    if (h.plain_size > MAX_PLAIN_SIZE or h.plain_size > (uint64_t)std::numeric_limits<size_t>::max() / 2) {
        error = "The document is too large";
        return Status::UnsupportedVersion;
    }
    return Status::Ok;
}

uint64_t chunk_count(uint64_t plain_size, uint8_t chunk_log2)
{
    const uint64_t chunk = 1ull << chunk_log2;
    return (plain_size + chunk - 1) / chunk;
}

uint64_t expected_file_size(uint64_t plain_size, uint8_t chunk_log2)
{
    return HEADER_SIZE + plain_size + ct_crypto::TAG_SIZE * chunk_count(plain_size, chunk_log2);
}

// ---------------------------------------------------------------------------
// keys
// ---------------------------------------------------------------------------

struct KeyMaterial
{
    uint8_t master[ct_crypto::KEY_SIZE]{};
    uint8_t salt[SALT_SIZE]{};
    uint8_t log2n{0};
    uint8_t r{0};
    uint8_t p{0};
    bool    valid{false};

    KeyMaterial() = default;
    KeyMaterial(const KeyMaterial&) = default;
    KeyMaterial& operator=(const KeyMaterial&) = default;
    ~KeyMaterial() { wipe(); }

    void wipe()
    {
        ct_crypto::secure_wipe(master, sizeof(master));
        valid = false;
    }
    bool matches_kdf(const Header& h) const
    {
        return valid and log2n == h.log2n and r == h.r and p == h.p and 0 == std::memcmp(salt, h.salt, SALT_SIZE);
    }
};

bool derive_master(const std::string& password, const uint8_t salt[SALT_SIZE],
                   const uint8_t log2n, const uint8_t r, const uint8_t p, KeyMaterial& km)
{
    km.valid = false;
    if (not ct_crypto::scrypt(reinterpret_cast<const uint8_t*>(password.data()), password.size(),
                              salt, SALT_SIZE, 1ull << log2n, r, p, km.master, sizeof(km.master)))
    {
        return false;
    }
    std::memcpy(km.salt, salt, SALT_SIZE);
    km.log2n = log2n;
    km.r = r;
    km.p = p;
    km.valid = true;
    return true;
}

void compute_key_check(const uint8_t master[ct_crypto::KEY_SIZE], const uint8_t header_auth[HEADER_AUTH_SIZE], uint8_t out[KEY_CHECK_SIZE])
{
    uint8_t check_key[ct_crypto::HMAC_SIZE];
    ct_crypto::hmac_sha256(master, ct_crypto::KEY_SIZE, {{LABEL_KEY_CHECK, sizeof(LABEL_KEY_CHECK) - 1}}, check_key);
    uint8_t mac[ct_crypto::HMAC_SIZE];
    ct_crypto::hmac_sha256(check_key, sizeof(check_key), {{header_auth, HEADER_AUTH_SIZE}}, mac);
    std::memcpy(out, mac, KEY_CHECK_SIZE);
    ct_crypto::secure_wipe(check_key, sizeof(check_key));
    ct_crypto::secure_wipe(mac, sizeof(mac));
}

void compute_file_key(const uint8_t master[ct_crypto::KEY_SIZE], const uint8_t nonce_prefix[NONCE_PREFIX_SIZE], uint8_t out[ct_crypto::KEY_SIZE])
{
    ct_crypto::hmac_sha256(master, ct_crypto::KEY_SIZE,
                           {{LABEL_FILE_KEY, sizeof(LABEL_FILE_KEY) - 1}, {nonce_prefix, NONCE_PREFIX_SIZE}}, out);
}

void make_chunk_nonce(const uint8_t prefix[NONCE_PREFIX_SIZE], uint64_t index, uint8_t nonce[ct_crypto::XNONCE_SIZE])
{
    std::memcpy(nonce, prefix, NONCE_PREFIX_SIZE);
    put64(nonce + NONCE_PREFIX_SIZE, index);
}

// ---------------------------------------------------------------------------
// small helpers
// ---------------------------------------------------------------------------

struct FileCloser
{
    explicit FileCloser(FILE* f) : file{f} {}
    ~FileCloser() { if (file) std::fclose(file); }
    FILE* release() { FILE* f = file; file = nullptr; return f; }
    FILE* file;
};

std::string errno_text(const std::string& what)
{
    return what + ": " + std::strerror(errno);
}

bool get_file_size(const std::string& path, uint64_t& size)
{
    GStatBuf sb;
    if (0 != g_stat(path.c_str(), &sb)) {
        return false;
    }
    size = (uint64_t)sb.st_size;
    return true;
}

// ---------------------------------------------------------------------------
// reading / verifying
// ---------------------------------------------------------------------------

struct ReadOptions
{
    const std::string*    password{nullptr};      // derive the key from this
    const KeyMaterial*    cached{nullptr};        // or reuse this, if salt and parameters match
    std::vector<uint8_t>* plain_out{nullptr};     // receives the plaintext
    const uint8_t*        compare_with{nullptr};  // plaintext has to be identical to this
    KeyMaterial*          key_out{nullptr};       // receives the key that was used
};

Status read_container(const std::string& path, ReadOptions& opt, std::string& error)
{
    FILE* f = g_fopen(path.c_str(), "rb");
    if (not f) {
        error = errno_text("Cannot open the file");
        return Status::IoError;
    }
    FileCloser closer{f};

    uint8_t hb[HEADER_SIZE];
    const size_t got = std::fread(hb, 1, HEADER_SIZE, f);
    if (got < sizeof(MAGIC) or 0 != std::memcmp(hb, MAGIC, sizeof(MAGIC))) {
        error = "This is not a secure CherryTree document";
        return Status::NotSecureFile;
    }
    if (got != HEADER_SIZE) {
        error = "The file is truncated (incomplete header)";
        return Status::Corrupted;
    }
    Header h;
    Status status = header_parse(hb, h, error);
    if (status != Status::Ok) {
        return status;
    }
    uint64_t file_size{0};
    if (not get_file_size(path, file_size)) {
        error = errno_text("Cannot read the file size");
        return Status::IoError;
    }
    if (file_size != expected_file_size(h.plain_size, h.chunk_log2)) {
        error = "The file size does not match its header (the file is truncated or damaged)";
        return Status::Corrupted;
    }

    // key
    KeyMaterial local;
    const KeyMaterial* km{nullptr};
    if (opt.cached and opt.cached->matches_kdf(h)) {
        km = opt.cached;
    }
    else if (opt.password) {
        if (opt.password->empty()) {
            error = "The password cannot be empty";
            return Status::InvalidArgument;
        }
        if (not derive_master(*opt.password, h.salt, h.log2n, h.r, h.p, local)) {
            error = "Not enough memory for the key derivation";
            return Status::OutOfMemory;
        }
        km = &local;
    }
    else {
        error = "The password is required";
        return Status::WrongPassword;
    }
    uint8_t expected_check[KEY_CHECK_SIZE];
    compute_key_check(km->master, hb, expected_check);
    if (not ct_crypto::constant_time_equal(expected_check, h.key_check, KEY_CHECK_SIZE)) {
        error = "Wrong password";
        return Status::WrongPassword;
    }
    uint8_t file_key[ct_crypto::KEY_SIZE];
    compute_file_key(km->master, h.nonce_prefix, file_key);

    // chunks
    const size_t chunk_size = (size_t)1 << h.chunk_log2;
    const uint64_t n_chunks = chunk_count(h.plain_size, h.chunk_log2);
    std::vector<uint8_t> inbuf;
    std::vector<uint8_t> scratch;
    try {
        inbuf.resize(chunk_size + ct_crypto::TAG_SIZE);
        if (opt.plain_out) {
            opt.plain_out->clear();
            const uint64_t slack = h.plain_size / 8 + (1u << 20);
            opt.plain_out->reserve((size_t)(h.plain_size + slack));
            opt.plain_out->resize((size_t)h.plain_size);
        }
        else {
            scratch.resize(chunk_size);
        }
    }
    catch (const std::bad_alloc&) {
        ct_crypto::secure_wipe(file_key, sizeof(file_key));
        error = "Not enough memory to open the document";
        return Status::OutOfMemory;
    }

    status = Status::Ok;
    for (uint64_t i = 0; i < n_chunks; ++i) {
        const size_t len = (size_t)std::min<uint64_t>(chunk_size, h.plain_size - i * chunk_size);
        if (std::fread(inbuf.data(), 1, len + ct_crypto::TAG_SIZE, f) != len + ct_crypto::TAG_SIZE) {
            error = "Read error";
            status = Status::IoError;
            break;
        }
        uint8_t nonce[ct_crypto::XNONCE_SIZE];
        make_chunk_nonce(h.nonce_prefix, i, nonce);
        uint8_t* dst = opt.plain_out ? opt.plain_out->data() + (size_t)(i * chunk_size) : scratch.data();
        if (not ct_crypto::xchacha20poly1305_decrypt(file_key, nonce, hb, HEADER_SIZE, inbuf.data(), len, inbuf.data() + len, dst)) {
            error = "Authentication failed in block " + std::to_string((unsigned long long)i) + ": the file is damaged or has been modified";
            status = Status::Corrupted;
            break;
        }
        if (opt.compare_with and 0 != std::memcmp(dst, opt.compare_with + (size_t)(i * chunk_size), len)) {
            error = "Verification failed in block " + std::to_string((unsigned long long)i);
            status = Status::Corrupted;
            break;
        }
    }
    ct_crypto::secure_wipe(file_key, sizeof(file_key));
    if (not opt.plain_out) {
        ct_crypto::secure_wipe(scratch.data(), scratch.size());
    }
    if (status != Status::Ok) {
        if (opt.plain_out) {
            ct_crypto::secure_wipe(opt.plain_out->data(), opt.plain_out->size());
            opt.plain_out->clear();
        }
        return status;
    }
    if (opt.key_out) {
        *opt.key_out = *km;
    }
    return Status::Ok;
}

// ---------------------------------------------------------------------------
// writing
// ---------------------------------------------------------------------------

bool flush_to_disk(FILE* f)
{
    if (0 != std::fflush(f)) {
        return false;
    }
#if defined(_WIN32)
    return 0 == _commit(_fileno(f));
#else
    const int fd = ::fileno(f);
#if defined(__APPLE__) && defined(F_FULLFSYNC)
    // on macOS fsync() does not force the data out of the drive cache
    if (-1 != ::fcntl(fd, F_FULLFSYNC)) {
        return true;
    }
#endif
    return 0 == ::fsync(fd);
#endif
}

bool write_container_file(const std::string& path, const KeyMaterial& km,
                          const uint8_t* plain, uint64_t plain_size, std::string& error)
{
    Header h;
    h.log2n = km.log2n;
    h.r = km.r;
    h.p = km.p;
    std::memcpy(h.salt, km.salt, SALT_SIZE);
    h.plain_size = plain_size;
    if (not ct_crypto::random_bytes(h.nonce_prefix, sizeof(h.nonce_prefix))) {
        error = "No secure random number generator available";
        return false;
    }
    uint8_t hb[HEADER_SIZE];
    header_serialize(h, hb);
    compute_key_check(km.master, hb, h.key_check);
    header_serialize(h, hb);

    uint8_t file_key[ct_crypto::KEY_SIZE];
    compute_file_key(km.master, h.nonce_prefix, file_key);

    FILE* f = g_fopen(path.c_str(), "wb");
    if (not f) {
        ct_crypto::secure_wipe(file_key, sizeof(file_key));
        error = errno_text("Cannot create the file");
        return false;
    }
    FileCloser closer{f};

    bool ok = std::fwrite(hb, 1, HEADER_SIZE, f) == HEADER_SIZE;
    const size_t chunk_size = (size_t)1 << h.chunk_log2;
    const uint64_t n_chunks = chunk_count(plain_size, h.chunk_log2);
    std::vector<uint8_t> outbuf;
    try {
        outbuf.resize(chunk_size + ct_crypto::TAG_SIZE);
    }
    catch (const std::bad_alloc&) {
        ct_crypto::secure_wipe(file_key, sizeof(file_key));
        error = "Not enough memory";
        return false;
    }
    for (uint64_t i = 0; ok and i < n_chunks; ++i) {
        const size_t len = (size_t)std::min<uint64_t>(chunk_size, plain_size - i * chunk_size);
        uint8_t nonce[ct_crypto::XNONCE_SIZE];
        make_chunk_nonce(h.nonce_prefix, i, nonce);
        ct_crypto::xchacha20poly1305_encrypt(file_key, nonce, hb, HEADER_SIZE,
                                             plain + (size_t)(i * chunk_size), len,
                                             outbuf.data(), outbuf.data() + len);
        ok = std::fwrite(outbuf.data(), 1, len + ct_crypto::TAG_SIZE, f) == len + ct_crypto::TAG_SIZE;
    }
    ct_crypto::secure_wipe(file_key, sizeof(file_key));
    if (ok) {
        ok = flush_to_disk(f);
    }
    if (not ok) {
        error = errno_text("Cannot write the file");
        return false;
    }
    if (0 != std::fclose(closer.release())) {
        error = errno_text("Cannot close the file");
        return false;
    }
    return true;
}

void sync_parent_directory(const std::string& path)
{
#if !defined(_WIN32)
    gchar* dir = g_path_get_dirname(path.c_str());
    if (dir) {
        const int fd = ::open(dir, O_RDONLY);
        if (fd >= 0) {
            (void)::fsync(fd);
            ::close(fd);
        }
        g_free(dir);
    }
#else
    (void)path;
#endif
}

// ===========================================================================
// private in-memory VFS: SQLite works on RAM only, nothing touches the disk
// ===========================================================================

constexpr uint64_t MAX_RAM_FILE_SIZE{std::numeric_limits<size_t>::max() / 2 < (16ull << 30) ? std::numeric_limits<size_t>::max() / 2 : (16ull << 30)};

struct RamFile
{
    std::mutex           mutex;
    std::vector<uint8_t> bytes;
    int                  n_shared{0};      // handles holding at least a SHARED lock
    const void*          writer{nullptr};  // handle holding RESERVED/PENDING/EXCLUSIVE
    int                  writer_level{0};
};

struct VfsCtx
{
    sqlite3_vfs                                  vfs;
    std::string                                  vfs_name;
    std::string                                  db_name;
    sqlite3_vfs*                                 root{nullptr};
    std::mutex                                   mutex;
    std::map<std::string, std::shared_ptr<RamFile>> files;
    std::atomic<int>                             open_handles{0};
    bool                                         registered{false};
};

struct RamHandle
{
    sqlite3_file             base;        // must be the first member
    VfsCtx*                  ctx;
    std::shared_ptr<RamFile> data;
    std::string              name;
    int                      lock_level;
    bool                     delete_on_close;
};

RamHandle* H(sqlite3_file* f) { return reinterpret_cast<RamHandle*>(f); }

int ram_close(sqlite3_file* file)
{
    RamHandle* h = H(file);
    try {
        if (h->lock_level > 0) {
            std::lock_guard<std::mutex> lock{h->data->mutex};
            if (h->data->writer == h) {
                h->data->writer = nullptr;
                h->data->writer_level = 0;
            }
            --h->data->n_shared;
            h->lock_level = 0;
        }
        if (h->delete_on_close and not h->name.empty()) {
            std::lock_guard<std::mutex> lock{h->ctx->mutex};
            auto it = h->ctx->files.find(h->name);
            if (it != h->ctx->files.end() and it->second == h->data) {
                ct_crypto::secure_wipe(it->second->bytes.data(), it->second->bytes.size());
                h->ctx->files.erase(it);
            }
        }
        else if (h->name.empty()) {
            // anonymous temp file: nobody else can see it, wipe before release
            ct_crypto::secure_wipe(h->data->bytes.data(), h->data->bytes.size());
        }
    }
    catch (...) {
    }
    VfsCtx* ctx = h->ctx;
    h->~RamHandle();
    --ctx->open_handles;
    return SQLITE_OK;
}

int ram_read(sqlite3_file* file, void* buf, int amt, sqlite3_int64 ofst)
{
    RamHandle* h = H(file);
    if (amt < 0 or ofst < 0) {
        return SQLITE_IOERR_READ;
    }
    std::lock_guard<std::mutex> lock{h->data->mutex};
    const std::vector<uint8_t>& b = h->data->bytes;
    if ((uint64_t)ofst >= b.size()) {
        std::memset(buf, 0, (size_t)amt);
        return amt ? SQLITE_IOERR_SHORT_READ : SQLITE_OK;
    }
    const size_t avail = b.size() - (size_t)ofst;
    const size_t n = std::min((size_t)amt, avail);
    std::memcpy(buf, b.data() + (size_t)ofst, n);
    if (n < (size_t)amt) {
        std::memset(static_cast<uint8_t*>(buf) + n, 0, (size_t)amt - n);
        return SQLITE_IOERR_SHORT_READ;
    }
    return SQLITE_OK;
}

int ram_write(sqlite3_file* file, const void* buf, int amt, sqlite3_int64 ofst)
{
    RamHandle* h = H(file);
    if (amt < 0 or ofst < 0) {
        return SQLITE_IOERR_WRITE;
    }
    const uint64_t end = (uint64_t)ofst + (uint64_t)amt;
    if (end > MAX_RAM_FILE_SIZE) {
        return SQLITE_FULL;
    }
    try {
        std::lock_guard<std::mutex> lock{h->data->mutex};
        std::vector<uint8_t>& b = h->data->bytes;
        if (end > b.size()) {
            b.resize((size_t)end);
        }
        std::memcpy(b.data() + (size_t)ofst, buf, (size_t)amt);
    }
    catch (const std::bad_alloc&) {
        return SQLITE_FULL;
    }
    catch (...) {
        return SQLITE_IOERR_WRITE;
    }
    return SQLITE_OK;
}

int ram_truncate(sqlite3_file* file, sqlite3_int64 size)
{
    RamHandle* h = H(file);
    if (size < 0 or (uint64_t)size > MAX_RAM_FILE_SIZE) {
        return SQLITE_IOERR_TRUNCATE;
    }
    try {
        std::lock_guard<std::mutex> lock{h->data->mutex};
        std::vector<uint8_t>& b = h->data->bytes;
        if ((uint64_t)size < b.size()) {
            ct_crypto::secure_wipe(b.data() + (size_t)size, b.size() - (size_t)size);
        }
        b.resize((size_t)size);
    }
    catch (...) {
        return SQLITE_IOERR_TRUNCATE;
    }
    return SQLITE_OK;
}

int ram_sync(sqlite3_file*, int)
{
    return SQLITE_OK;
}

int ram_file_size(sqlite3_file* file, sqlite3_int64* size)
{
    RamHandle* h = H(file);
    std::lock_guard<std::mutex> lock{h->data->mutex};
    *size = (sqlite3_int64)h->data->bytes.size();
    return SQLITE_OK;
}

int ram_lock(sqlite3_file* file, int level)
{
    RamHandle* h = H(file);
    if (level <= h->lock_level) {
        return SQLITE_OK;
    }
    std::lock_guard<std::mutex> lock{h->data->mutex};
    RamFile& d = *h->data;
    switch (level) {
        case SQLITE_LOCK_SHARED:
            if (d.writer and d.writer != h and d.writer_level >= SQLITE_LOCK_PENDING) {
                return SQLITE_BUSY;
            }
            ++d.n_shared;
            break;
        case SQLITE_LOCK_RESERVED:
        case SQLITE_LOCK_PENDING:
            if (d.writer and d.writer != h) {
                return SQLITE_BUSY;
            }
            if (0 == h->lock_level) {
                ++d.n_shared;
            }
            d.writer = h;
            d.writer_level = level;
            break;
        case SQLITE_LOCK_EXCLUSIVE:
            if (d.writer and d.writer != h) {
                return SQLITE_BUSY;
            }
            if (0 == h->lock_level) {
                ++d.n_shared;
            }
            d.writer = h;
            if (d.n_shared > 1) {
                d.writer_level = SQLITE_LOCK_PENDING;
                h->lock_level = SQLITE_LOCK_PENDING;
                return SQLITE_BUSY;
            }
            d.writer_level = SQLITE_LOCK_EXCLUSIVE;
            break;
        default:
            return SQLITE_MISUSE;
    }
    h->lock_level = level;
    return SQLITE_OK;
}

int ram_unlock(sqlite3_file* file, int level)
{
    RamHandle* h = H(file);
    if (level >= h->lock_level) {
        return SQLITE_OK;
    }
    std::lock_guard<std::mutex> lock{h->data->mutex};
    RamFile& d = *h->data;
    if (d.writer == h and level < SQLITE_LOCK_RESERVED) {
        d.writer = nullptr;
        d.writer_level = 0;
    }
    if (SQLITE_LOCK_NONE == level and h->lock_level > 0) {
        --d.n_shared;
    }
    h->lock_level = level;
    return SQLITE_OK;
}

int ram_check_reserved_lock(sqlite3_file* file, int* res)
{
    RamHandle* h = H(file);
    std::lock_guard<std::mutex> lock{h->data->mutex};
    *res = (nullptr != h->data->writer) ? 1 : 0;
    return SQLITE_OK;
}

int ram_file_control(sqlite3_file*, int op, void*)
{
    if (SQLITE_FCNTL_SIZE_HINT == op) {
        return SQLITE_OK;
    }
    return SQLITE_NOTFOUND;
}

int ram_sector_size(sqlite3_file*)
{
    return 4096;
}

int ram_device_characteristics(sqlite3_file*)
{
    return 0;
}

const sqlite3_io_methods RAM_IO_METHODS = {
    1,                          // iVersion (no shared memory => no WAL, no mmap)
    ram_close,
    ram_read,
    ram_write,
    ram_truncate,
    ram_sync,
    ram_file_size,
    ram_lock,
    ram_unlock,
    ram_check_reserved_lock,
    ram_file_control,
    ram_sector_size,
    ram_device_characteristics,
    nullptr, nullptr, nullptr, nullptr,   // xShm*
    nullptr, nullptr                      // xFetch, xUnfetch
};

VfsCtx* ctx_of(sqlite3_vfs* vfs) { return static_cast<VfsCtx*>(vfs->pAppData); }

int ram_open(sqlite3_vfs* vfs, const char* zName, sqlite3_file* file, int flags, int* pOutFlags)
{
    VfsCtx* ctx = ctx_of(vfs);
    RamHandle* h = reinterpret_cast<RamHandle*>(file);
    file->pMethods = nullptr;
    try {
        std::shared_ptr<RamFile> data;
        std::string name;
        if (zName) {
            name = zName;
            std::lock_guard<std::mutex> lock{ctx->mutex};
            auto it = ctx->files.find(name);
            if (it == ctx->files.end()) {
                if (not (flags & SQLITE_OPEN_CREATE)) {
                    return SQLITE_CANTOPEN;
                }
                data = std::make_shared<RamFile>();
                ctx->files[name] = data;
            }
            else {
                data = it->second;
            }
        }
        else {
            data = std::make_shared<RamFile>();
        }
        new (h) RamHandle{};
        h->base.pMethods = nullptr;
        h->ctx = ctx;
        h->data = std::move(data);
        h->name = std::move(name);
        h->lock_level = 0;
        h->delete_on_close = (flags & SQLITE_OPEN_DELETEONCLOSE) != 0;
    }
    catch (...) {
        return SQLITE_CANTOPEN;
    }
    ++ctx->open_handles;
    if (pOutFlags) {
        *pOutFlags = flags;
    }
    file->pMethods = &RAM_IO_METHODS;
    return SQLITE_OK;
}

int ram_delete(sqlite3_vfs* vfs, const char* zName, int)
{
    VfsCtx* ctx = ctx_of(vfs);
    try {
        std::lock_guard<std::mutex> lock{ctx->mutex};
        auto it = ctx->files.find(zName);
        if (it == ctx->files.end()) {
            return SQLITE_IOERR_DELETE_NOENT;
        }
        ct_crypto::secure_wipe(it->second->bytes.data(), it->second->bytes.size());
        ctx->files.erase(it);
    }
    catch (...) {
        return SQLITE_IOERR_DELETE;
    }
    return SQLITE_OK;
}

int ram_access(sqlite3_vfs* vfs, const char* zName, int, int* pResOut)
{
    VfsCtx* ctx = ctx_of(vfs);
    std::lock_guard<std::mutex> lock{ctx->mutex};
    *pResOut = (ctx->files.find(zName) != ctx->files.end()) ? 1 : 0;
    return SQLITE_OK;
}

int ram_full_pathname(sqlite3_vfs* vfs, const char* zName, int nOut, char* zOut)
{
    const size_t len = std::strlen(zName);
    if (nOut <= 0 or len + 1 > (size_t)nOut or len + 1 > (size_t)vfs->mxPathname) {
        return SQLITE_CANTOPEN;
    }
    std::memcpy(zOut, zName, len + 1);
    return SQLITE_OK;
}

// everything that is not file related is forwarded to the default VFS
void* ram_dl_open(sqlite3_vfs* v, const char* f)                 { sqlite3_vfs* r = ctx_of(v)->root; return r->xDlOpen ? r->xDlOpen(r, f) : nullptr; }
void  ram_dl_error(sqlite3_vfs* v, int n, char* m)               { sqlite3_vfs* r = ctx_of(v)->root; if (r->xDlError) r->xDlError(r, n, m); }
using VoidFn = void (*)(void);
VoidFn ram_dl_sym(sqlite3_vfs* v, void* h, const char* s)        { sqlite3_vfs* r = ctx_of(v)->root; return r->xDlSym ? r->xDlSym(r, h, s) : nullptr; }
void  ram_dl_close(sqlite3_vfs* v, void* h)                      { sqlite3_vfs* r = ctx_of(v)->root; if (r->xDlClose) r->xDlClose(r, h); }
int   ram_randomness(sqlite3_vfs* v, int n, char* o)             { sqlite3_vfs* r = ctx_of(v)->root; return r->xRandomness(r, n, o); }
int   ram_sleep(sqlite3_vfs* v, int us)                          { sqlite3_vfs* r = ctx_of(v)->root; return r->xSleep(r, us); }
int   ram_current_time(sqlite3_vfs* v, double* t)                { sqlite3_vfs* r = ctx_of(v)->root; return r->xCurrentTime(r, t); }
int   ram_get_last_error(sqlite3_vfs*, int, char*)               { return 0; }
int   ram_current_time_int64(sqlite3_vfs* v, sqlite3_int64* t)
{
    sqlite3_vfs* r = ctx_of(v)->root;
    if (r->iVersion >= 2 and r->xCurrentTimeInt64) {
        return r->xCurrentTimeInt64(r, t);
    }
    double d{0};
    const int rc = r->xCurrentTime(r, &d);
    *t = (sqlite3_int64)(d * 86400000.0);
    return rc;
}

std::atomic<unsigned> g_vfs_counter{0};

std::unique_ptr<VfsCtx> vfs_create()
{
    sqlite3_vfs* root = sqlite3_vfs_find(nullptr);
    if (not root) {
        return nullptr;
    }
    std::unique_ptr<VfsCtx> ctx{new VfsCtx{}};
    const unsigned n = ++g_vfs_counter;
    ctx->vfs_name = "ctse-ram-" + std::to_string(n);
    ctx->db_name = "ctse-ram-" + std::to_string(n) + ".db";
    ctx->root = root;

    std::memset(&ctx->vfs, 0, sizeof(ctx->vfs));
    ctx->vfs.iVersion = 2;
    ctx->vfs.szOsFile = (int)sizeof(RamHandle);
    ctx->vfs.mxPathname = 512;
    ctx->vfs.zName = ctx->vfs_name.c_str();
    ctx->vfs.pAppData = ctx.get();
    ctx->vfs.xOpen = ram_open;
    ctx->vfs.xDelete = ram_delete;
    ctx->vfs.xAccess = ram_access;
    ctx->vfs.xFullPathname = ram_full_pathname;
    ctx->vfs.xDlOpen = ram_dl_open;
    ctx->vfs.xDlError = ram_dl_error;
    ctx->vfs.xDlSym = ram_dl_sym;
    ctx->vfs.xDlClose = ram_dl_close;
    ctx->vfs.xRandomness = ram_randomness;
    ctx->vfs.xSleep = ram_sleep;
    ctx->vfs.xCurrentTime = ram_current_time;
    ctx->vfs.xGetLastError = ram_get_last_error;
    ctx->vfs.xCurrentTimeInt64 = ram_current_time_int64;

    if (SQLITE_OK != sqlite3_vfs_register(&ctx->vfs, 0)) {
        return nullptr;
    }
    ctx->registered = true;
    return ctx;
}

std::shared_ptr<RamFile> vfs_main_file(VfsCtx& ctx)
{
    std::lock_guard<std::mutex> lock{ctx.mutex};
    auto it = ctx.files.find(ctx.db_name);
    if (it == ctx.files.end()) {
        it = ctx.files.emplace(ctx.db_name, std::make_shared<RamFile>()).first;
    }
    return it->second;
}

} // anonymous namespace

// ===========================================================================
// CtSqliteCrypt
// ===========================================================================

struct CtSqliteCrypt::Impl
{
    KeyMaterial             key;
    std::unique_ptr<VfsCtx> vfs;

    ~Impl()
    {
        if (not vfs) {
            return;
        }
        if (vfs->open_handles.load() > 0) {
            // a connection is still open: leaking is safer than a dangling VFS
            (void)vfs.release();
            return;
        }
        {
            std::lock_guard<std::mutex> lock{vfs->mutex};
            for (auto& item : vfs->files) {
                ct_crypto::secure_wipe(item.second->bytes.data(), item.second->bytes.size());
            }
            vfs->files.clear();
        }
        if (vfs->registered) {
            sqlite3_vfs_unregister(&vfs->vfs);
        }
    }
};

CtSqliteCrypt::CtSqliteCrypt() : _p{new Impl{}}
{
}

CtSqliteCrypt::~CtSqliteCrypt() = default;

const char* CtSqliteCrypt::status_to_text(Status status)
{
    switch (status) {
        case Status::Ok:                 return "OK";
        case Status::WrongPassword:      return "Wrong password";
        case Status::NotSecureFile:      return "Not a secure CherryTree document";
        case Status::UnsupportedVersion: return "Unsupported document version";
        case Status::Corrupted:          return "The document is damaged";
        case Status::IoError:            return "Input/output error";
        case Status::OutOfMemory:        return "Out of memory";
        case Status::InvalidArgument:    return "Invalid argument";
    }
    return "Unknown error";
}

bool CtSqliteCrypt::has_secure_header(const std::string& file_path)
{
    FILE* f = g_fopen(file_path.c_str(), "rb");
    if (not f) {
        return false;
    }
    FileCloser closer{f};
    uint8_t hb[sizeof(MAGIC)];
    return std::fread(hb, 1, sizeof(hb), f) == sizeof(hb) and 0 == std::memcmp(hb, MAGIC, sizeof(MAGIC));
}

std::shared_ptr<CtSqliteCrypt> CtSqliteCrypt::open_file(const std::string& file_path,
                                                        const std::string& password,
                                                        Status& status,
                                                        std::string& error)
{
    std::shared_ptr<CtSqliteCrypt> session{new CtSqliteCrypt{}};
    session->_p->vfs = vfs_create();
    if (not session->_p->vfs) {
        status = Status::IoError;
        error = "Cannot register the in-memory database layer";
        return nullptr;
    }
    std::vector<uint8_t> plain;
    ReadOptions opt;
    opt.password = &password;
    opt.plain_out = &plain;
    opt.key_out = &session->_p->key;
    status = read_container(file_path, opt, error);
    if (status != Status::Ok) {
        return nullptr;
    }
    std::shared_ptr<RamFile> main = vfs_main_file(*session->_p->vfs);
    {
        std::lock_guard<std::mutex> lock{main->mutex};
        main->bytes = std::move(plain);
    }
    return session;
}

std::shared_ptr<CtSqliteCrypt> CtSqliteCrypt::create_new(const std::string& password, Status& status, std::string& error)
{
    if (password.empty()) {
        status = Status::InvalidArgument;
        error = "The password cannot be empty";
        return nullptr;
    }
    std::shared_ptr<CtSqliteCrypt> session{new CtSqliteCrypt{}};
    session->_p->vfs = vfs_create();
    if (not session->_p->vfs) {
        status = Status::IoError;
        error = "Cannot register the in-memory database layer";
        return nullptr;
    }
    uint8_t salt[SALT_SIZE];
    if (not ct_crypto::random_bytes(salt, sizeof(salt))) {
        status = Status::IoError;
        error = "No secure random number generator available";
        return nullptr;
    }
    if (not derive_master(password, salt, DEFAULT_LOG2_N, DEFAULT_R, DEFAULT_P, session->_p->key)) {
        status = Status::OutOfMemory;
        error = "Not enough memory for the key derivation";
        return nullptr;
    }
    vfs_main_file(*session->_p->vfs);
    status = Status::Ok;
    return session;
}

const char* CtSqliteCrypt::get_vfs_name() const
{
    return _p->vfs->vfs_name.c_str();
}

const char* CtSqliteCrypt::get_db_name() const
{
    return _p->vfs->db_name.c_str();
}

uint64_t CtSqliteCrypt::get_ram_size() const
{
    std::shared_ptr<RamFile> main = vfs_main_file(*_p->vfs);
    std::lock_guard<std::mutex> lock{main->mutex};
    return main->bytes.size();
}

bool CtSqliteCrypt::save_file(const std::string& file_path, std::string& error)
{
    if (not _p->key.valid) {
        error = "No encryption key";
        return false;
    }
    std::shared_ptr<RamFile> main = vfs_main_file(*_p->vfs);
    std::lock_guard<std::mutex> lock{main->mutex};
    const std::vector<uint8_t>& image = main->bytes;

    // the image has to look like a complete SQLite database
    static const char SQLITE_MAGIC[16] = {'S','Q','L','i','t','e',' ','f','o','r','m','a','t',' ','3','\0'};
    if (image.size() < 512 or 0 != std::memcmp(image.data(), SQLITE_MAGIC, sizeof(SQLITE_MAGIC))) {
        error = "The in-memory database is empty or invalid, nothing was written";
        return false;
    }
    uint32_t page_size = (uint32_t)((image[16] << 8) | image[17]);
    if (1 == page_size) page_size = 65536;
    if (page_size < 512 or (page_size & (page_size - 1)) != 0 or image.size() % page_size != 0) {
        error = "The in-memory database is in an inconsistent state, nothing was written";
        return false;
    }
    if (image.size() > MAX_PLAIN_SIZE) {
        error = "The document is too large for the secure format";
        return false;
    }

    // write next to the destination, follow symbolic links
    std::string target{file_path};
#if !defined(_WIN32)
    if (char* real = ::realpath(file_path.c_str(), nullptr)) {
        target = real;
        std::free(real);
    }
#endif
    const std::string tmp_path = target + ".part";
    g_remove(tmp_path.c_str());

    if (not write_container_file(tmp_path, _p->key, image.data(), image.size(), error)) {
        g_remove(tmp_path.c_str());
        return false;
    }

    // never replace a good file with something that cannot be read back
    {
        ReadOptions opt;
        opt.cached = &_p->key;
        opt.compare_with = image.data();
        const Status vstatus = read_container(tmp_path, opt, error);
        if (vstatus != Status::Ok) {
            error = "Verification of the written file failed: " + error;
            g_remove(tmp_path.c_str());
            return false;
        }
    }

#if !defined(_WIN32)
    {
        struct stat st;
        if (0 == ::stat(target.c_str(), &st)) {
            (void)::chmod(tmp_path.c_str(), st.st_mode & 07777);
        }
    }
#endif
    int rename_result = g_rename(tmp_path.c_str(), target.c_str());
#if defined(_WIN32)
    // virus scanners and cloud sync clients may keep the new file open for a moment
    for (int attempt = 0; 0 != rename_result and attempt < 30; ++attempt) {
        g_usleep(100 * 1000);
        rename_result = g_rename(tmp_path.c_str(), target.c_str());
    }
#endif
    if (0 != rename_result) {
        error = errno_text("Cannot replace the document with the new version");
        g_remove(tmp_path.c_str());
        return false;
    }
    sync_parent_directory(target);
    return true;
}

bool CtSqliteCrypt::verify_file(const std::string& file_path, std::string& error, const std::string& password) const
{
    ReadOptions opt;
    opt.cached = &_p->key;
    if (not password.empty()) {
        opt.password = &password;
    }
    return Status::Ok == read_container(file_path, opt, error);
}
