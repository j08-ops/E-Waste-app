#ifndef AUTH_H
#define AUTH_H

#include <stddef.h>
#include <stdint.h>
#include "db.h"

#define SALT_BYTES     16
#define SALT_HEX_LEN   33
#define HASH_BYTES     32
#define HASH_HEX_LEN   65
#define TOKEN_BYTES    32
#define TOKEN_HEX_LEN  65
#define PBKDF2_ITERS   100000

typedef struct {
    int64_t user_id;
    char    name[128];
    char    email[128];
    char    phone[32];
    char    role[16];
    char    address[256];
    char    service_area[128];
    int     verified;
    int     suspended;
    double  rating;
    char    csrf_token[TOKEN_HEX_LEN];
} auth_user_t;

int  auth_random_hex(char *out_hex, size_t raw_bytes);
int  auth_sha256_hex(const char *input, char *out_hex);
int  auth_hash_password(const char *password, char *out_salt_hex, char *out_hash_hex);
int  auth_verify_password(const char *password, const char *salt_hex, const char *expected_hash_hex);
int  auth_const_time_eq(const char *a, const char *b);

/* Session lookup: returns 1 if valid session found, 0 if invalid/expired */
int  auth_lookup_session(db_ctx_t *db, const char *raw_token, auth_user_t *out_user);

/* In-memory fixed-window IP rate limiter */
void rate_limiter_init(void);
int  rate_limiter_allow(const char *ip, int is_auth_endpoint);

#endif
