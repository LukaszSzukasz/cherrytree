/*
 * ct_sqlite_crypt.h
 *
 * "Secure SQLite" document storage (file extension .ctse)
 * ======================================================
 *
 * A .ctse file is an authenticated, encrypted container that holds one
 * ordinary SQLite database image (exactly what a .ctb file is):
 *
 *   - key derivation   : scrypt (N=2^17, r=8, p=1 by default, stored in the file)
 *   - cipher + MAC     : XChaCha20-Poly1305, 64 KiB chunks, every chunk authenticated
 *                        together with the header, a fresh nonce for every save
 *   - never plaintext on disk: the database is decrypted *only in RAM*. SQLite runs
 *                        on a private in-memory VFS, so no temporary copy, journal or
 *                        extracted file is ever written (unlike the 7-zip .ctx/.ctz).
 *   - corruption safety: saving writes a complete new file next to the old one,
 *                        flushes it to the disk, re-reads and verifies it and only then
 *                        atomically renames it over the old file. The old file is
 *                        never modified in place.
 *
 * The complete byte level format is described in docs/SECURE_STORAGE_FORMAT.md.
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
#include <memory>
#include <string>

class CtSqliteCrypt
{
public:
    enum class Status {
        Ok,
        WrongPassword,       // key check failed (wrong password, or the header is damaged)
        NotSecureFile,       // not a .ctse container
        UnsupportedVersion,  // written by a newer version / unknown algorithm or parameters
        Corrupted,           // authentication failed, truncated, trailing data
        IoError,
        OutOfMemory,
        InvalidArgument,
    };

    /// Default file extension of the container
    static constexpr const char* FILE_EXTENSION{".ctse"};

    ~CtSqliteCrypt();
    CtSqliteCrypt(const CtSqliteCrypt&) = delete;
    CtSqliteCrypt& operator=(const CtSqliteCrypt&) = delete;

    /// True if the file starts with the container magic (no password needed)
    static bool has_secure_header(const std::string& file_path);

    /// Reads, authenticates and decrypts an existing container into RAM.
    /// nullptr on failure, status/error tell why.
    static std::shared_ptr<CtSqliteCrypt> open_file(const std::string& file_path,
                                                    const std::string& password,
                                                    Status& status,
                                                    std::string& error);

    /// Creates a new, empty (no database yet) session protected by the password.
    static std::shared_ptr<CtSqliteCrypt> create_new(const std::string& password,
                                                     Status& status,
                                                     std::string& error);

    /// Name of the private VFS to give as last argument of sqlite3_open_v2
    const char* get_vfs_name() const;
    /// File name to give as first argument of sqlite3_open_v2
    const char* get_db_name() const;

    /// Encrypts the current RAM database into file_path (atomic replace, verified).
    /// The caller has to make sure that no SQL transaction is open.
    bool save_file(const std::string& file_path, std::string& error);

    /// Authenticates a container written with the same key (e.g. a backup copy)
    /// without keeping anything in memory. If the file uses another salt or
    /// parameters, password has to be provided.
    bool verify_file(const std::string& file_path, std::string& error, const std::string& password = std::string{}) const;

    /// Size of the database image currently held in RAM
    uint64_t get_ram_size() const;

    /// Human readable text for a status
    static const char* status_to_text(Status status);

private:
    CtSqliteCrypt();
    struct Impl;
    std::unique_ptr<Impl> _p;
};
