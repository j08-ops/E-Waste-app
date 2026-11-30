#include "auth.h"
#include "common.h"
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <pthread.h>
#include <stdio.h>
#include <string.h>

static void bytes_to_hex(const unsigned char *in, size_t len, char *out_hex) {
    static const char hex[] = "0123456789abcdef";
    for (size_t i = 0; i < len; i++) {
        out_hex[i * 2]     = hex[(in[i] >> 4) & 0x0F];
        out_hex[i * 2 + 1] = hex[in[i] & 0x0F];
    }
    out_hex[len * 2] = '\0';
}

static int hex_to_bytes(const char *hex, unsigned char *out, size_t expected_bytes) {
    if (!hex || strlen(hex) != expected_bytes * 2) return -1;
    for (size_t i = 0; i < expected_bytes; i++) {
        unsigned int val = 0;
        for (int j = 0; j < 2; j++) {
            char c = hex[i * 2 + (size_t)j];
            val <<= 4;
            if (c >= '0' && c <= '9') val |= (unsigned int)(c - '0');
            else if (c >= 'a' && c <= 'f') val |= (unsigned int)(c - 'a' + 10);
            else if (c >= 'A' && c <= 'F') val |= (unsigned int)(c - 'A' + 10);
            else return -1;
        }
        out[i] = (unsigned char)val;
    }
    return 0;
}

int auth_random_hex(char *out_hex, size_t raw_bytes) {
    unsigned char buf[64];
    if (raw_bytes == 0 || raw_bytes > sizeof(buf)) return -1;
    if (RAND_bytes(buf, (int)raw_bytes) != 1) return -1;
    bytes_to_hex(buf, raw_bytes, out_hex);
    OPENSSL_cleanse(buf, sizeof(buf));
    return 0;
}

int auth_sha256_hex(const char *input, char *out_hex) {
    if (!input) return -1;
    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int dlen = 0;
    if (EVP_Digest(input, strlen(input), digest, &dlen, EVP_sha256(), NULL) != 1 || dlen != 32) {
        return -1;
    }
    bytes_to_hex(digest, 32, out_hex);
    return 0;
}

int auth_hash_password(const char *password, char *out_salt_hex, char *out_hash_hex) {
    if (!password || strlen(password) < 8) return -1;

    unsigned char salt[SALT_BYTES];
    unsigned char hash[HASH_BYTES];
    if (RAND_bytes(salt, sizeof(salt)) != 1) return -1;

    if (PKCS5_PBKDF2_HMAC(password, (int)strlen(password),
                          salt, sizeof(salt),
                          PBKDF2_ITERS, EVP_sha256(),
                          sizeof(hash), hash) != 1) {
        OPENSSL_cleanse(salt, sizeof(salt));
        return -1;
    }

    bytes_to_hex(salt, sizeof(salt), out_salt_hex);
    bytes_to_hex(hash, sizeof(hash), out_hash_hex);
    OPENSSL_cleanse(salt, sizeof(salt));
    OPENSSL_cleanse(hash, sizeof(hash));
    return 0;
}

int auth_verify_password(const char *password, const char *salt_hex, const char *expected_hash_hex) {
    if (!password || !salt_hex || !expected_hash_hex) return 0;

    unsigned char salt[SALT_BYTES];
    unsigned char expected[HASH_BYTES];
    unsigned char derived[HASH_BYTES];

    if (hex_to_bytes(salt_hex, salt, sizeof(salt)) != 0) return 0;
    if (hex_to_bytes(expected_hash_hex, expected, sizeof(expected)) != 0) return 0;

    if (PKCS5_PBKDF2_HMAC(password, (int)strlen(password),
                          salt, sizeof(salt),
                          PBKDF2_ITERS, EVP_sha256(),
                          sizeof(derived), derived) != 1) {
        OPENSSL_cleanse(derived, sizeof(derived));
        return 0;
    }

    int match = (CRYPTO_memcmp(derived, expected, sizeof(derived)) == 0);
    OPENSSL_cleanse(derived, sizeof(derived));
    return match;
}

int auth_const_time_eq(const char *a, const char *b) {
    if (!a || !b) return 0;
    size_t la = strlen(a);
    size_t lb = strlen(b);
    if (la != lb || la == 0) return 0;
    return CRYPTO_memcmp(a, b, la) == 0;
}

int auth_lookup_session(db_ctx_t *db, const char *raw_token, auth_user_t *out_user) {
    if (!raw_token || strlen(raw_token) != TOKEN_BYTES * 2) return 0;

    char token_hash[TOKEN_HEX_LEN];
    if (auth_sha256_hex(raw_token, token_hash) != 0) return 0;

    int64_t now = now_epoch();
    int found = 0;

    pthread_mutex_lock(&db->lock);

    sqlite3_stmt *stmt = NULL;
    const char *sql =
        "SELECT u.id, u.name, u.email, u.phone, u.role, u.address, u.service_area, "
        "       u.verified, u.suspended, u.rating, s.csrf_token "
        "FROM sessions s "
        "JOIN users u ON u.id = s.user_id "
        "WHERE s.token_hash = ? AND s.expires_at > ? AND u.suspended = 0";

    if (sqlite3_prepare_v2(db->conn, sql, -1, &stmt, NULL) == SQLITE_OK) {
        sqlite3_bind_text(stmt, 1, token_hash, -1, SQLITE_STATIC);
        sqlite3_bind_int64(stmt, 2, now);

        if (sqlite3_step(stmt) == SQLITE_ROW) {
            memset(out_user, 0, sizeof(*out_user));
            out_user->user_id = sqlite3_column_int64(stmt, 0);
            safe_strncpy(out_user->name, (const char *)sqlite3_column_text(stmt, 1), sizeof(out_user->name));
            safe_strncpy(out_user->email, (const char *)sqlite3_column_text(stmt, 2), sizeof(out_user->email));
            safe_strncpy(out_user->phone, (const char *)sqlite3_column_text(stmt, 3), sizeof(out_user->phone));
            safe_strncpy(out_user->role, (const char *)sqlite3_column_text(stmt, 4), sizeof(out_user->role));
            safe_strncpy(out_user->address, (const char *)sqlite3_column_text(stmt, 5), sizeof(out_user->address));
            safe_strncpy(out_user->service_area, (const char *)sqlite3_column_text(stmt, 6), sizeof(out_user->service_area));
            out_user->verified = sqlite3_column_int(stmt, 7);
            out_user->suspended = sqlite3_column_int(stmt, 8);
            out_user->rating = sqlite3_column_double(stmt, 9);
            safe_strncpy(out_user->csrf_token, (const char *)sqlite3_column_text(stmt, 10), sizeof(out_user->csrf_token));
            found = 1;
        }
        sqlite3_finalize(stmt);
    }

    pthread_mutex_unlock(&db->lock);
    return found;
}

/* Fixed-window IP rate limiter */
#define RL_BUCKETS 2048

typedef struct {
    char    ip[64];
    int64_t window_start;
    int     auth_count;
    int     api_count;
} rl_entry_t;

static rl_entry_t rl_table[RL_BUCKETS];
static pthread_mutex_t rl_lock = PTHREAD_MUTEX_INITIALIZER;

void rate_limiter_init(void) {
    pthread_mutex_lock(&rl_lock);
    memset(rl_table, 0, sizeof(rl_table));
    pthread_mutex_unlock(&rl_lock);
}

int rate_limiter_allow(const char *ip, int is_auth_endpoint) {
    if (!ip || !*ip) ip = "unknown";
    int64_t now = now_epoch();

    pthread_mutex_lock(&rl_lock);

    rl_entry_t *slot = NULL;
    rl_entry_t *expired = NULL;
    rl_entry_t *oldest = &rl_table[0];

    for (size_t i = 0; i < RL_BUCKETS; i++) {
        if (strcmp(rl_table[i].ip, ip) == 0) {
            slot = &rl_table[i];
            break;
        }
        if (rl_table[i].ip[0] == '\0') {
            slot = &rl_table[i];
            break;
        }
        if (!expired && now - rl_table[i].window_start >= 60) {
            expired = &rl_table[i];
        }
        if (rl_table[i].window_start < oldest->window_start) {
            oldest = &rl_table[i];
        }
    }
    if (!slot) slot = expired ? expired : oldest;

    if (strcmp(slot->ip, ip) != 0 || now - slot->window_start >= 60) {
        safe_strncpy(slot->ip, ip, sizeof(slot->ip));
        slot->window_start = now;
        slot->auth_count = 0;
        slot->api_count = 0;
    }

    slot->api_count++;
    if (is_auth_endpoint) slot->auth_count++;

    int allowed = 1;
    if (is_auth_endpoint && slot->auth_count > 30) allowed = 0;
    if (slot->api_count > 240) allowed = 0;

    pthread_mutex_unlock(&rl_lock);
    return allowed;
}
