/*
 * tests_sqlite_crypt.cpp
 *
 * Tests of the secure SQLite storage (.ctse): primitives against published
 * test vectors, container format, tamper / corruption detection, atomic saves
 * and SQL behaviour on the private in-memory VFS.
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

#include "gtest/gtest.h"
#include "ct_crypto.h"
#include "ct_sqlite_crypt.h"

#include <sqlite3.h>
#include <glib.h>
#include <glib/gstdio.h>

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

namespace {

using Status = CtSqliteCrypt::Status;

// ---------------------------------------------------------------- helpers

std::vector<uint8_t> unhex(const std::string& s)
{
    std::vector<uint8_t> v;
    for (size_t i = 0; i + 1 < s.size(); i += 2) {
        v.push_back((uint8_t)std::strtoul(s.substr(i, 2).c_str(), nullptr, 16));
    }
    return v;
}

std::string tohex(const uint8_t* p, size_t n)
{
    static const char* digits = "0123456789abcdef";
    std::string r;
    for (size_t i = 0; i < n; ++i) {
        r += digits[p[i] >> 4];
        r += digits[p[i] & 15];
    }
    return r;
}

std::string status_text(Status s)
{
    return CtSqliteCrypt::status_to_text(s);
}

struct TmpDir
{
    TmpDir()
    {
        gchar* p = g_dir_make_tmp("ctse_test_XXXXXX", nullptr);
        if (p) {
            path = p;
            g_free(p);
        }
    }
    ~TmpDir() { remove_tree(path); }
    std::string file(const std::string& name) const { return path + G_DIR_SEPARATOR_S + name; }
    size_t count_entries() const
    {
        size_t n{0};
        GDir* d = g_dir_open(path.c_str(), 0, nullptr);
        if (d) {
            while (g_dir_read_name(d)) ++n;
            g_dir_close(d);
        }
        return n;
    }
    static void remove_tree(const std::string& dir)
    {
        if (dir.empty()) return;
        GDir* d = g_dir_open(dir.c_str(), 0, nullptr);
        if (d) {
            const gchar* name;
            while ((name = g_dir_read_name(d))) {
                const std::string child = dir + G_DIR_SEPARATOR_S + name;
                if (g_file_test(child.c_str(), G_FILE_TEST_IS_DIR)) {
                    remove_tree(child);
                }
                else {
                    g_remove(child.c_str());
                }
            }
            g_dir_close(d);
        }
        g_rmdir(dir.c_str());
    }
    std::string path;
};

std::vector<uint8_t> read_file(const std::string& path)
{
    std::vector<uint8_t> data;
    FILE* f = g_fopen(path.c_str(), "rb");
    if (not f) return data;
    uint8_t buf[65536];
    size_t n;
    while ((n = std::fread(buf, 1, sizeof(buf), f)) > 0) {
        data.insert(data.end(), buf, buf + n);
    }
    std::fclose(f);
    return data;
}

bool write_file(const std::string& path, const std::vector<uint8_t>& data)
{
    FILE* f = g_fopen(path.c_str(), "wb");
    if (not f) return false;
    const bool ok = data.empty() or std::fwrite(data.data(), 1, data.size(), f) == data.size();
    std::fclose(f);
    return ok;
}

bool contains(const std::vector<uint8_t>& hay, const std::string& needle)
{
    return std::search(hay.begin(), hay.end(), needle.begin(), needle.end()) != hay.end();
}

sqlite3* open_db(CtSqliteCrypt& session)
{
    sqlite3* db{nullptr};
    const int rc = sqlite3_open_v2(session.get_db_name(), &db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, session.get_vfs_name());
    if (rc != SQLITE_OK) {
        if (db) sqlite3_close(db);
        return nullptr;
    }
    return db;
}

bool exec(sqlite3* db, const std::string& sql)
{
    char* err{nullptr};
    const int rc = sqlite3_exec(db, sql.c_str(), nullptr, nullptr, &err);
    if (rc != SQLITE_OK) {
        std::printf("    SQL failed [%s]: %s\n", sql.c_str(), err ? err : sqlite3_errmsg(db));
        sqlite3_free(err);
        return false;
    }
    return true;
}

std::string scalar(sqlite3* db, const std::string& sql)
{
    sqlite3_stmt* stmt{nullptr};
    std::string result{"<error>"};
    if (SQLITE_OK == sqlite3_prepare_v2(db, sql.c_str(), -1, &stmt, nullptr)) {
        const int rc = sqlite3_step(stmt);
        if (SQLITE_ROW == rc) {
            const unsigned char* t = sqlite3_column_text(stmt, 0);
            result = t ? reinterpret_cast<const char*>(t) : "";
        }
        else if (SQLITE_DONE == rc) {
            result = "<no rows>";
        }
    }
    if (stmt) sqlite3_finalize(stmt);
    return result;
}

// deterministic pseudo random bytes (test data, not crypto)
std::vector<uint8_t> pseudo_random(size_t n, uint32_t seed)
{
    std::vector<uint8_t> v(n);
    uint32_t x = seed * 2654435761u + 12345u;
    for (size_t i = 0; i < n; ++i) {
        x = x * 1664525u + 1013904223u;
        v[i] = (uint8_t)(x >> 24);
    }
    return v;
}

const std::string PASSWORD{"correct horse battery staple \xE2\x9C\x93"};

// a small saved document used by several tests
struct SavedDoc
{
    TmpDir dir;
    std::string path;
    std::shared_ptr<CtSqliteCrypt> session;
    explicit SavedDoc(const std::string& marker = "TOP-SECRET-MARKER-1234")
    {
        Status st;
        std::string err;
        session = CtSqliteCrypt::create_new(PASSWORD, st, err);
        if (not session) return;
        sqlite3* db = open_db(*session);
        if (not db) { session.reset(); return; }
        exec(db, "CREATE TABLE node(id INTEGER PRIMARY KEY, name TEXT, txt TEXT)");
        exec(db, "INSERT INTO node(name, txt) VALUES('first', '" + marker + "')");
        for (int i = 0; i < 300; ++i) {
            exec(db, "INSERT INTO node(name, txt) VALUES('n" + std::to_string(i) + "', hex(randomblob(900)))");
        }
        sqlite3_close(db);
        path = dir.file("doc.ctse");
        if (not session->save_file(path, err)) {
            std::printf("    save failed: %s\n", err.c_str());
            session.reset();
        }
    }
};

} // anonymous namespace

// ---------------------------------------------------------------- primitives

TEST(SqliteCryptGroup, primitives_known_answers)
{
    // HMAC-SHA256, RFC 4231 test case 1
    {
        const std::vector<uint8_t> key(20, 0x0b);
        const std::string data{"Hi There"};
        uint8_t mac[32];
        ct_crypto::hmac_sha256(key.data(), key.size(), {{data.data(), data.size()}}, mac);
        EXPECT_STREQ(tohex(mac, 32).c_str(), "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7");
    }
    // PBKDF2-HMAC-SHA256
    {
        uint8_t out[32];
        ct_crypto::pbkdf2_hmac_sha256((const uint8_t*)"password", 8, (const uint8_t*)"salt", 4, 1, out, 32);
        EXPECT_STREQ(tohex(out, 32).c_str(), "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b");
        ct_crypto::pbkdf2_hmac_sha256((const uint8_t*)"password", 8, (const uint8_t*)"salt", 4, 4096, out, 32);
        EXPECT_STREQ(tohex(out, 32).c_str(), "c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a");
    }
    // scrypt, RFC 7914 section 12
    {
        uint8_t out[64];
        ASSERT_TRUE(ct_crypto::scrypt(nullptr, 0, nullptr, 0, 16, 1, 1, out, 64));
        EXPECT_STREQ(tohex(out, 64).c_str(),
                     "77d6576238657b203b19ca42c18a0497f16b4844e3074ae8dfdffa3fede21442"
                     "fcd0069ded0948f8326a753a0fc81f17e8d3e0fb2e0d3628cf35e20c38d18906");
        ASSERT_TRUE(ct_crypto::scrypt((const uint8_t*)"password", 8, (const uint8_t*)"NaCl", 4, 1024, 8, 16, out, 64));
        EXPECT_STREQ(tohex(out, 64).c_str(),
                     "fdbabe1c9d3472007856e7190d01e9fe7c6ad7cbc8237830e77376634b373162"
                     "2eaf30d92e22a3886ff109279d9830dac727afb94a83ee6d8360cbdfa2cc0640");
        ASSERT_TRUE(ct_crypto::scrypt((const uint8_t*)"pleaseletmein", 13, (const uint8_t*)"SodiumChloride", 14, 16384, 8, 1, out, 64));
        EXPECT_STREQ(tohex(out, 64).c_str(),
                     "7023bdcb3afd7348461c06cd81fd38ebfda8fbba904f8e3ea9b543f6545da1f2"
                     "d5432955613f0fcf62d49705242a9af9e61e85dc0d651e40dfcf017b45575887");
        // invalid parameters are refused
        EXPECT_FALSE(ct_crypto::scrypt(nullptr, 0, nullptr, 0, 3, 1, 1, out, 32));
        EXPECT_FALSE(ct_crypto::scrypt(nullptr, 0, nullptr, 0, 16, 0, 1, out, 32));
        EXPECT_FALSE(ct_crypto::scrypt(nullptr, 0, nullptr, 0, 16, 1, 0, out, 32));
    }
}

TEST(SqliteCryptGroup, aead_known_answers_and_tamper)
{
    // ChaCha20-Poly1305, RFC 8439 section 2.8.2
    const std::string pt_s{"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it."};
    std::vector<uint8_t> pt(pt_s.begin(), pt_s.end());
    std::vector<uint8_t> key(32);
    for (size_t i = 0; i < 32; ++i) key[i] = (uint8_t)(0x80 + i);
    {
        const std::vector<uint8_t> nonce = unhex("070000004041424344454647");
        const std::vector<uint8_t> aad = unhex("50515253c0c1c2c3c4c5c6c7");
        std::vector<uint8_t> ct(pt.size());
        uint8_t tag[16];
        ct_crypto::chacha20poly1305_ietf_encrypt(key.data(), nonce.data(), aad.data(), aad.size(), pt.data(), pt.size(), ct.data(), tag);
        EXPECT_STREQ(tohex(tag, 16).c_str(), "1ae10b594f09e26a7e902ecbd0600691");
        EXPECT_STREQ(tohex(ct.data(), 16).c_str(), "d31a8d34648e60db7b86afbc53ef7ec2");
        std::vector<uint8_t> back(ct.size());
        ASSERT_TRUE(ct_crypto::chacha20poly1305_ietf_decrypt(key.data(), nonce.data(), aad.data(), aad.size(), ct.data(), ct.size(), tag, back.data()));
        EXPECT_TRUE(back == pt);
    }
    // HChaCha20, draft-irtf-cfrg-xchacha 2.2.1
    {
        std::vector<uint8_t> k(32);
        for (size_t i = 0; i < 32; ++i) k[i] = (uint8_t)i;
        const std::vector<uint8_t> n = unhex("000000090000004a0000000031415927");
        uint8_t sub[32];
        ct_crypto::hchacha20(k.data(), n.data(), sub);
        EXPECT_STREQ(tohex(sub, 32).c_str(), "82413b4227b27bfed30e42508a877d73a0f9e4d58a74a853c12ec41326d3ecdc");
    }
    // XChaCha20-Poly1305, draft-irtf-cfrg-xchacha appendix A.3.1
    {
        std::vector<uint8_t> nonce(24);
        for (size_t i = 0; i < 24; ++i) nonce[i] = (uint8_t)(0x40 + i);
        const std::vector<uint8_t> aad = unhex("50515253c0c1c2c3c4c5c6c7");
        std::vector<uint8_t> ct(pt.size());
        uint8_t tag[16];
        ct_crypto::xchacha20poly1305_encrypt(key.data(), nonce.data(), aad.data(), aad.size(), pt.data(), pt.size(), ct.data(), tag);
        EXPECT_STREQ(tohex(ct.data(), 16).c_str(), "bd6d179d3e83d43b9576579493c0e939");
        EXPECT_STREQ(tohex(tag, 16).c_str(), "c0875924c1c7987947deafd8780acf49");

        std::vector<uint8_t> back(ct.size());
        ASSERT_TRUE(ct_crypto::xchacha20poly1305_decrypt(key.data(), nonce.data(), aad.data(), aad.size(), ct.data(), ct.size(), tag, back.data()));
        EXPECT_TRUE(back == pt);
        // in place
        std::vector<uint8_t> inplace = ct;
        ASSERT_TRUE(ct_crypto::xchacha20poly1305_decrypt(key.data(), nonce.data(), aad.data(), aad.size(), inplace.data(), inplace.size(), tag, inplace.data()));
        EXPECT_TRUE(inplace == pt);

        // every kind of tampering is detected and no plaintext is released
        std::vector<uint8_t> bad = ct;
        bad[10] ^= 1;
        std::vector<uint8_t> out(ct.size(), 0xAA);
        EXPECT_FALSE(ct_crypto::xchacha20poly1305_decrypt(key.data(), nonce.data(), aad.data(), aad.size(), bad.data(), bad.size(), tag, out.data()));
        EXPECT_EQ((int)out[0], 0xAA);
        uint8_t bad_tag[16];
        std::memcpy(bad_tag, tag, 16);
        bad_tag[15] ^= 0x80;
        EXPECT_FALSE(ct_crypto::xchacha20poly1305_decrypt(key.data(), nonce.data(), aad.data(), aad.size(), ct.data(), ct.size(), bad_tag, out.data()));
        EXPECT_FALSE(ct_crypto::xchacha20poly1305_decrypt(key.data(), nonce.data(), aad.data(), aad.size() - 1, ct.data(), ct.size(), tag, out.data()));
        std::vector<uint8_t> bad_nonce = nonce;
        bad_nonce[23] ^= 1;
        EXPECT_FALSE(ct_crypto::xchacha20poly1305_decrypt(key.data(), bad_nonce.data(), aad.data(), aad.size(), ct.data(), ct.size(), tag, out.data()));
        std::vector<uint8_t> bad_key = key;
        bad_key[0] ^= 1;
        EXPECT_FALSE(ct_crypto::xchacha20poly1305_decrypt(bad_key.data(), nonce.data(), aad.data(), aad.size(), ct.data(), ct.size(), tag, out.data()));
    }
    // empty message / empty aad
    {
        std::vector<uint8_t> nonce(24, 7);
        uint8_t tag[16];
        ct_crypto::xchacha20poly1305_encrypt(key.data(), nonce.data(), nullptr, 0, nullptr, 0, nullptr, tag);
        EXPECT_TRUE(ct_crypto::xchacha20poly1305_decrypt(key.data(), nonce.data(), nullptr, 0, nullptr, 0, tag, nullptr));
    }
}

TEST(SqliteCryptGroup, random_and_wipe)
{
    uint8_t a[32]{}, b[32]{};
    ASSERT_TRUE(ct_crypto::random_bytes(a, sizeof(a)));
    ASSERT_TRUE(ct_crypto::random_bytes(b, sizeof(b)));
    EXPECT_TRUE(std::memcmp(a, b, sizeof(a)) != 0);
    uint8_t zeros[32]{};
    EXPECT_TRUE(std::memcmp(a, zeros, sizeof(a)) != 0);
    ct_crypto::secure_wipe(a, sizeof(a));
    EXPECT_TRUE(std::memcmp(a, zeros, sizeof(a)) == 0);
    EXPECT_TRUE(ct_crypto::constant_time_equal(a, zeros, sizeof(a)));
    EXPECT_FALSE(ct_crypto::constant_time_equal(b, zeros, sizeof(b)));
}

// ---------------------------------------------------------------- container

TEST(SqliteCryptGroup, round_trip_and_nothing_readable_on_disk)
{
    SavedDoc doc;
    ASSERT_TRUE(doc.session != nullptr);
    EXPECT_TRUE(CtSqliteCrypt::has_secure_header(doc.path));
    EXPECT_GT(doc.session->get_ram_size(), (uint64_t)100000);

    // no extra files (no temp copy, journal, .part ...) were left next to the document
    EXPECT_EQ(doc.dir.count_entries(), (size_t)1);

    const std::vector<uint8_t> bytes = read_file(doc.path);
    ASSERT_GT(bytes.size(), (size_t)100000);
    EXPECT_FALSE(contains(bytes, "TOP-SECRET-MARKER-1234"));
    EXPECT_FALSE(contains(bytes, "SQLite format 3"));
    EXPECT_FALSE(contains(bytes, "CREATE TABLE"));

    // 96 byte header + data + 16 byte tag per 64 KiB chunk
    const uint64_t ram = doc.session->get_ram_size();
    EXPECT_EQ((uint64_t)bytes.size(), 96 + ram + 16 * ((ram + 65535) / 65536));

    doc.session.reset();
    Status st;
    std::string err;
    auto reopened = CtSqliteCrypt::open_file(doc.path, PASSWORD, st, err);
    ASSERT_TRUE(reopened != nullptr);
    EXPECT_STREQ(status_text(st).c_str(), "OK");
    sqlite3* db = open_db(*reopened);
    ASSERT_TRUE(db != nullptr);
    EXPECT_STREQ(scalar(db, "SELECT count(*) FROM node").c_str(), "301");
    EXPECT_STREQ(scalar(db, "SELECT txt FROM node WHERE name='first'").c_str(), "TOP-SECRET-MARKER-1234");
    EXPECT_STREQ(scalar(db, "PRAGMA integrity_check").c_str(), "ok");
    sqlite3_close(db);
}

TEST(SqliteCryptGroup, wrong_password_and_bad_input)
{
    SavedDoc doc;
    ASSERT_TRUE(doc.session != nullptr);
    Status st;
    std::string err;

    EXPECT_TRUE(CtSqliteCrypt::open_file(doc.path, "wrong password", st, err) == nullptr);
    EXPECT_STREQ(status_text(st).c_str(), status_text(Status::WrongPassword).c_str());
    // the password is case sensitive and exact
    EXPECT_TRUE(CtSqliteCrypt::open_file(doc.path, PASSWORD + " ", st, err) == nullptr);
    EXPECT_STREQ(status_text(st).c_str(), status_text(Status::WrongPassword).c_str());
    EXPECT_TRUE(CtSqliteCrypt::open_file(doc.path, "", st, err) == nullptr);
    EXPECT_STREQ(status_text(st).c_str(), status_text(Status::InvalidArgument).c_str());

    EXPECT_TRUE(CtSqliteCrypt::create_new("", st, err) == nullptr);
    EXPECT_STREQ(status_text(st).c_str(), status_text(Status::InvalidArgument).c_str());

    // not secure documents
    const std::string junk = doc.dir.file("junk.ctse");
    ASSERT_TRUE(write_file(junk, pseudo_random(5000, 1)));
    EXPECT_TRUE(CtSqliteCrypt::open_file(junk, PASSWORD, st, err) == nullptr);
    EXPECT_STREQ(status_text(st).c_str(), status_text(Status::NotSecureFile).c_str());
    EXPECT_FALSE(CtSqliteCrypt::has_secure_header(junk));

    const std::string empty = doc.dir.file("empty.ctse");
    ASSERT_TRUE(write_file(empty, {}));
    EXPECT_TRUE(CtSqliteCrypt::open_file(empty, PASSWORD, st, err) == nullptr);
    EXPECT_STREQ(status_text(st).c_str(), status_text(Status::NotSecureFile).c_str());

    std::vector<uint8_t> plain_sqlite(4096, 0);
    std::memcpy(plain_sqlite.data(), "SQLite format 3", 16);
    const std::string plain = doc.dir.file("plain.ctb");
    ASSERT_TRUE(write_file(plain, plain_sqlite));
    EXPECT_TRUE(CtSqliteCrypt::open_file(plain, PASSWORD, st, err) == nullptr);
    EXPECT_STREQ(status_text(st).c_str(), status_text(Status::NotSecureFile).c_str());

    EXPECT_TRUE(CtSqliteCrypt::open_file(doc.dir.file("does_not_exist.ctse"), PASSWORD, st, err) == nullptr);
    EXPECT_STREQ(status_text(st).c_str(), status_text(Status::IoError).c_str());
}

TEST(SqliteCryptGroup, every_kind_of_damage_is_detected)
{
    SavedDoc doc;
    ASSERT_TRUE(doc.session != nullptr);
    const std::vector<uint8_t> good = read_file(doc.path);
    const std::string bad_path = doc.dir.file("bad.ctse");
    std::string err;
    ASSERT_TRUE(doc.session->verify_file(doc.path, err));

    // flip one bit at many places: header, first/middle/last chunk, tags
    std::vector<size_t> offsets{0, 7, 8, 10, 11, 12, 13, 14, 15, 16, 47, 48, 63, 64, 71, 72, 79, 80, 95, 96, 97, 5000, 65631, 65632, 100000, good.size() / 2, good.size() - 17, good.size() - 16, good.size() - 1};
    for (const size_t off : offsets) {
        ASSERT_TRUE(off < good.size());
        std::vector<uint8_t> bad = good;
        bad[off] ^= 0x01;
        ASSERT_TRUE(write_file(bad_path, bad));
        EXPECT_FALSE(doc.session->verify_file(bad_path, err));
    }
    // truncated at many places
    for (const size_t len : {(size_t)0, (size_t)5, (size_t)50, (size_t)95, (size_t)96, (size_t)97, good.size() / 2, good.size() - 16, good.size() - 1}) {
        std::vector<uint8_t> bad(good.begin(), good.begin() + len);
        ASSERT_TRUE(write_file(bad_path, bad));
        EXPECT_FALSE(doc.session->verify_file(bad_path, err));
    }
    // appended data
    {
        std::vector<uint8_t> bad = good;
        bad.push_back(0);
        ASSERT_TRUE(write_file(bad_path, bad));
        EXPECT_FALSE(doc.session->verify_file(bad_path, err));
    }
    // two blocks swapped (reordering)
    {
        std::vector<uint8_t> bad = good;
        const size_t blk = 65536 + 16;
        std::swap_ranges(bad.begin() + 96, bad.begin() + 96 + blk, bad.begin() + 96 + blk);
        ASSERT_TRUE(write_file(bad_path, bad));
        EXPECT_FALSE(doc.session->verify_file(bad_path, err));
    }
    // a full open (with key derivation) reports the right reason
    Status st;
    {
        std::vector<uint8_t> bad = good;
        bad[good.size() - 1] ^= 0x01;
        ASSERT_TRUE(write_file(bad_path, bad));
        EXPECT_TRUE(CtSqliteCrypt::open_file(bad_path, PASSWORD, st, err) == nullptr);
        EXPECT_STREQ(status_text(st).c_str(), status_text(Status::Corrupted).c_str());
    }
    {
        std::vector<uint8_t> bad = good;
        bad[100] ^= 0x01;
        ASSERT_TRUE(write_file(bad_path, bad));
        EXPECT_TRUE(CtSqliteCrypt::open_file(bad_path, PASSWORD, st, err) == nullptr);
        EXPECT_STREQ(status_text(st).c_str(), status_text(Status::Corrupted).c_str());
    }
    {
        std::vector<uint8_t> bad(good.begin(), good.end() - 3);
        ASSERT_TRUE(write_file(bad_path, bad));
        EXPECT_TRUE(CtSqliteCrypt::open_file(bad_path, PASSWORD, st, err) == nullptr);
        EXPECT_STREQ(status_text(st).c_str(), status_text(Status::Corrupted).c_str());
    }
    {   // a header modified to demand an absurd amount of memory is refused before any allocation
        std::vector<uint8_t> bad = good;
        bad[12] = 24;
        bad[13] = 32;
        ASSERT_TRUE(write_file(bad_path, bad));
        EXPECT_TRUE(CtSqliteCrypt::open_file(bad_path, PASSWORD, st, err) == nullptr);
        EXPECT_STREQ(status_text(st).c_str(), status_text(Status::UnsupportedVersion).c_str());
    }
    {   // unknown format version
        std::vector<uint8_t> bad = good;
        bad[8] = 2;
        ASSERT_TRUE(write_file(bad_path, bad));
        EXPECT_TRUE(CtSqliteCrypt::open_file(bad_path, PASSWORD, st, err) == nullptr);
        EXPECT_STREQ(status_text(st).c_str(), status_text(Status::UnsupportedVersion).c_str());
    }
}

TEST(SqliteCryptGroup, every_save_uses_fresh_randomness)
{
    SavedDoc doc;
    ASSERT_TRUE(doc.session != nullptr);
    const std::vector<uint8_t> first = read_file(doc.path);
    std::string err;
    ASSERT_TRUE(doc.session->save_file(doc.path, err));
    const std::vector<uint8_t> second = read_file(doc.path);
    ASSERT_EQ(first.size(), second.size());
    // same document, same password, same salt ...
    EXPECT_TRUE(std::equal(first.begin() + 16, first.begin() + 48, second.begin() + 16));
    // ... but a new nonce prefix and therefore a completely different ciphertext
    EXPECT_FALSE(std::equal(first.begin() + 48, first.begin() + 64, second.begin() + 48));
    size_t different{0};
    for (size_t i = 96; i < first.size(); ++i) {
        if (first[i] != second[i]) ++different;
    }
    EXPECT_GT((double)different / (double)(first.size() - 96), 0.98);
    EXPECT_EQ(doc.dir.count_entries(), (size_t)1);
    // both versions are valid
    EXPECT_TRUE(doc.session->verify_file(doc.path, err));
}

TEST(SqliteCryptGroup, failed_save_never_touches_the_existing_document)
{
    SavedDoc doc;
    ASSERT_TRUE(doc.session != nullptr);
    const std::vector<uint8_t> before = read_file(doc.path);

    // make the temporary file name unusable: a non empty directory is in the way
    const std::string part = doc.path + ".part";
    ASSERT_EQ(g_mkdir(part.c_str(), 0700), 0);
    ASSERT_TRUE(write_file(part + G_DIR_SEPARATOR_S + "blocker", {1, 2, 3}));

    std::string err;
    EXPECT_FALSE(doc.session->save_file(doc.path, err));
    EXPECT_FALSE(err.empty());
    EXPECT_TRUE(read_file(doc.path) == before);

    // and a destination in a directory that does not exist
    EXPECT_FALSE(doc.session->save_file(doc.dir.file("no_such_dir") + G_DIR_SEPARATOR_S + "x.ctse", err));
}

TEST(SqliteCryptGroup, empty_or_invalid_database_is_never_written)
{
    TmpDir dir;
    Status st;
    std::string err;
    auto session = CtSqliteCrypt::create_new(PASSWORD, st, err);
    ASSERT_TRUE(session != nullptr);
    // nothing was created in the in-memory database yet
    const std::string path = dir.file("empty.ctse");
    EXPECT_FALSE(session->save_file(path, err));
    EXPECT_EQ(dir.count_entries(), (size_t)0);
}

TEST(SqliteCryptGroup, verify_uses_cached_key_or_password)
{
    SavedDoc doc_a("marker A");
    ASSERT_TRUE(doc_a.session != nullptr);
    SavedDoc doc_b("marker B");   // different salt
    ASSERT_TRUE(doc_b.session != nullptr);
    std::string err;
    EXPECT_TRUE(doc_a.session->verify_file(doc_a.path, err));
    // another document: the cached key does not fit, a password is needed
    EXPECT_FALSE(doc_a.session->verify_file(doc_b.path, err));
    EXPECT_TRUE(doc_a.session->verify_file(doc_b.path, err, PASSWORD));
    EXPECT_FALSE(doc_a.session->verify_file(doc_b.path, err, "wrong"));
}

// ---------------------------------------------------------------- SQL on the private VFS

TEST(SqliteCryptGroup, sql_behaviour_on_the_private_vfs)
{
    TmpDir dir;
    Status st;
    std::string err;
    auto session = CtSqliteCrypt::create_new(PASSWORD, st, err);
    ASSERT_TRUE(session != nullptr);
    sqlite3* db = open_db(*session);
    ASSERT_TRUE(db != nullptr);

    ASSERT_TRUE(exec(db, "CREATE TABLE t(id INTEGER PRIMARY KEY, a TEXT, b BLOB)"));
    ASSERT_TRUE(exec(db, "CREATE INDEX t_a ON t(a)"));
    // transactions, rollback and savepoints
    ASSERT_TRUE(exec(db, "BEGIN"));
    ASSERT_TRUE(exec(db, "INSERT INTO t(a, b) VALUES('x', randomblob(2000))"));
    ASSERT_TRUE(exec(db, "ROLLBACK"));
    EXPECT_STREQ(scalar(db, "SELECT count(*) FROM t").c_str(), "0");
    ASSERT_TRUE(exec(db, "BEGIN"));
    ASSERT_TRUE(exec(db, "INSERT INTO t(a, b) VALUES('keep', randomblob(10))"));
    ASSERT_TRUE(exec(db, "SAVEPOINT s1"));
    ASSERT_TRUE(exec(db, "INSERT INTO t(a, b) VALUES('drop', randomblob(10))"));
    ASSERT_TRUE(exec(db, "ROLLBACK TO s1"));
    ASSERT_TRUE(exec(db, "COMMIT"));
    EXPECT_STREQ(scalar(db, "SELECT group_concat(a) FROM t").c_str(), "keep");
    EXPECT_TRUE(sqlite3_get_autocommit(db) != 0);

    // a big transaction with a tiny page cache: pages are spilled to the (RAM) file and the journal
    ASSERT_TRUE(exec(db, "PRAGMA cache_size=8"));
    ASSERT_TRUE(exec(db, "BEGIN"));
    for (int i = 0; i < 400; ++i) {
        ASSERT_TRUE(exec(db, "INSERT INTO t(a, b) SELECT hex(randomblob(20)), randomblob(3000) FROM (SELECT 1)"));
    }
    ASSERT_TRUE(exec(db, "COMMIT"));
    EXPECT_STREQ(scalar(db, "SELECT count(*) FROM t").c_str(), "401");
    // sorting a lot of data uses temporary files
    EXPECT_STREQ(scalar(db, "SELECT count(*) FROM (SELECT b FROM t ORDER BY b, a)").c_str(), "401");
    ASSERT_TRUE(exec(db, "DELETE FROM t WHERE id % 2 = 0"));
    ASSERT_TRUE(exec(db, "VACUUM"));
    EXPECT_STREQ(scalar(db, "PRAGMA integrity_check").c_str(), "ok");

    // the same with all temporary data forced into memory
    ASSERT_TRUE(exec(db, "PRAGMA temp_store=MEMORY"));
    ASSERT_TRUE(exec(db, "PRAGMA journal_mode=MEMORY"));
    ASSERT_TRUE(exec(db, "INSERT INTO t(a, b) SELECT a, b FROM t"));
    ASSERT_TRUE(exec(db, "VACUUM"));
    EXPECT_STREQ(scalar(db, "PRAGMA integrity_check").c_str(), "ok");
    const std::string count_before = scalar(db, "SELECT count(*) FROM t");

    // WAL needs shared memory and would write a -wal file: it is not available
    EXPECT_TRUE(scalar(db, "PRAGMA journal_mode=WAL") != "wal");
    sqlite3_close(db);

    // close and open again on the same session: nothing is lost
    db = open_db(*session);
    ASSERT_TRUE(db != nullptr);
    EXPECT_STREQ(scalar(db, "SELECT count(*) FROM t").c_str(), count_before.c_str());
    sqlite3_close(db);

    // persist, reload, compare
    const std::string path = dir.file("sql.ctse");
    ASSERT_TRUE(session->save_file(path, err));
    session.reset();
    auto again = CtSqliteCrypt::open_file(path, PASSWORD, st, err);
    ASSERT_TRUE(again != nullptr);
    db = open_db(*again);
    ASSERT_TRUE(db != nullptr);
    EXPECT_STREQ(scalar(db, "SELECT count(*) FROM t").c_str(), count_before.c_str());
    EXPECT_STREQ(scalar(db, "PRAGMA integrity_check").c_str(), "ok");
    sqlite3_close(db);
    EXPECT_EQ(dir.count_entries(), (size_t)1);
}

TEST(SqliteCryptGroup, independent_sessions_do_not_interfere)
{
    TmpDir dir;
    Status st;
    std::string err;
    auto s1 = CtSqliteCrypt::create_new("password one", st, err);
    auto s2 = CtSqliteCrypt::create_new("password two", st, err);
    ASSERT_TRUE(s1 != nullptr and s2 != nullptr);
    EXPECT_TRUE(std::string(s1->get_vfs_name()) != std::string(s2->get_vfs_name()));
    sqlite3* d1 = open_db(*s1);
    sqlite3* d2 = open_db(*s2);
    ASSERT_TRUE(d1 != nullptr and d2 != nullptr);
    ASSERT_TRUE(exec(d1, "CREATE TABLE a(x); INSERT INTO a VALUES('one')"));
    ASSERT_TRUE(exec(d2, "CREATE TABLE b(x); INSERT INTO b VALUES('two')"));
    sqlite3_close(d1);
    sqlite3_close(d2);
    ASSERT_TRUE(s1->save_file(dir.file("1.ctse"), err));
    ASSERT_TRUE(s2->save_file(dir.file("2.ctse"), err));
    s1.reset();
    s2.reset();
    EXPECT_TRUE(CtSqliteCrypt::open_file(dir.file("1.ctse"), "password two", st, err) == nullptr);
    auto r1 = CtSqliteCrypt::open_file(dir.file("1.ctse"), "password one", st, err);
    auto r2 = CtSqliteCrypt::open_file(dir.file("2.ctse"), "password two", st, err);
    ASSERT_TRUE(r1 != nullptr and r2 != nullptr);
    d1 = open_db(*r1);
    d2 = open_db(*r2);
    EXPECT_STREQ(scalar(d1, "SELECT x FROM a").c_str(), "one");
    EXPECT_STREQ(scalar(d2, "SELECT x FROM b").c_str(), "two");
    sqlite3_close(d1);
    sqlite3_close(d2);
}

TEST(SqliteCryptGroup, large_database_round_trip)
{
    TmpDir dir;
    Status st;
    std::string err;
    auto session = CtSqliteCrypt::create_new(PASSWORD, st, err);
    ASSERT_TRUE(session != nullptr);
    sqlite3* db = open_db(*session);
    ASSERT_TRUE(db != nullptr);
    ASSERT_TRUE(exec(db, "CREATE TABLE img(id INTEGER PRIMARY KEY, png BLOB)"));
    sqlite3_stmt* stmt{nullptr};
    ASSERT_EQ(sqlite3_prepare_v2(db, "INSERT INTO img(id, png) VALUES(?1, ?2)", -1, &stmt, nullptr), SQLITE_OK);
    const int n_blobs = 12;
    const size_t blob_size = 1500 * 1000;   // ~18 MB, not a multiple of the 64 KiB chunk size
    for (int i = 0; i < n_blobs; ++i) {
        const std::vector<uint8_t> blob = pseudo_random(blob_size, (uint32_t)i + 1);
        sqlite3_bind_int(stmt, 1, i);
        sqlite3_bind_blob(stmt, 2, blob.data(), (int)blob.size(), SQLITE_TRANSIENT);
        ASSERT_EQ(sqlite3_step(stmt), SQLITE_DONE);
        sqlite3_reset(stmt);
    }
    sqlite3_finalize(stmt);
    sqlite3_close(db);
    const std::string path = dir.file("big.ctse");
    ASSERT_TRUE(session->save_file(path, err));
    const uint64_t ram = session->get_ram_size();
    session.reset();

    auto again = CtSqliteCrypt::open_file(path, PASSWORD, st, err);
    ASSERT_TRUE(again != nullptr);
    EXPECT_EQ(again->get_ram_size(), ram);
    db = open_db(*again);
    ASSERT_TRUE(db != nullptr);
    EXPECT_STREQ(scalar(db, "SELECT count(*) FROM img").c_str(), std::to_string(n_blobs).c_str());
    EXPECT_STREQ(scalar(db, "SELECT sum(length(png)) FROM img").c_str(), std::to_string((size_t)n_blobs * blob_size).c_str());
    // compare a blob byte for byte
    ASSERT_EQ(sqlite3_prepare_v2(db, "SELECT png FROM img WHERE id=7", -1, &stmt, nullptr), SQLITE_OK);
    ASSERT_EQ(sqlite3_step(stmt), SQLITE_ROW);
    {
        const std::vector<uint8_t> expected = pseudo_random(blob_size, 8);
        ASSERT_EQ((size_t)sqlite3_column_bytes(stmt, 0), blob_size);
        EXPECT_TRUE(0 == std::memcmp(sqlite3_column_blob(stmt, 0), expected.data(), blob_size));
    }
    sqlite3_finalize(stmt);
    EXPECT_STREQ(scalar(db, "PRAGMA quick_check").c_str(), "ok");
    sqlite3_close(db);
}
