#ifndef COMMON_H
#define COMMON_H

#include <stddef.h>
#include <stdint.h>
#include <time.h>

#define MAX_REQ_HEADER_SIZE 16384
#define MAX_REQ_BODY_SIZE   65536
#define MAX_PATH_LEN        256
#define MAX_QUERY_LEN       512
#define MAX_HEADERS         64
#define MAX_CONCURRENT_CONNS 64

#define MAX_OPEN_PICKUPS_PER_USER      5
#define MAX_ACTIVE_JOBS_PER_COLLECTOR  5
#define MAX_QUOTE_REJECTIONS           5
#define WITHDRAWAL_COOLDOWN_SEC        1800
#define MAX_WITHDRAWAL_PAISE           5000000
#define SESSION_TTL_SEC                86400
#define VERIFY_CODE_TTL_SEC            900
#define VERIFY_MAX_ATTEMPTS            5
#define VERIFY_MAX_RESENDS             3
#define LOGIN_MAX_FAILED               5
#define LOGIN_LOCKOUT_SEC              900
#define AUDIT_LOG_MAX_ROWS             10000

/* Service area bounds (India bounding box) */
#define GEO_MIN_LAT 6.0
#define GEO_MAX_LAT 38.0
#define GEO_MIN_LON 68.0
#define GEO_MAX_LON 98.0

static inline int64_t now_epoch(void) {
    return (int64_t)time(NULL);
}

void safe_strncpy(char *dst, const char *src, size_t dst_size);
void normalize_email(const char *src, char *dst, size_t dst_size);
int  is_valid_email(const char *email);
int  is_valid_phone(const char *phone);
int  is_valid_role_self_register(const char *role);
int  is_valid_geo(double lat, double lon);

#endif
