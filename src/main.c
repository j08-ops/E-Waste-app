#include "auth.h"
#include "common.h"
#include "db.h"
#include "server.h"
#include <ctype.h>
#include <math.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void safe_strncpy(char *dst, const char *src, size_t dst_size) {
    if (!dst || dst_size == 0) return;
    if (!src) {
        dst[0] = '\0';
        return;
    }
    size_t i = 0;
    while (i + 1 < dst_size && src[i] != '\0') {
        dst[i] = src[i];
        i++;
    }
    dst[i] = '\0';
}

void normalize_email(const char *src, char *dst, size_t dst_size) {
    if (!dst || dst_size == 0) return;
    if (!src) {
        dst[0] = '\0';
        return;
    }
    size_t i = 0;
    while (i + 1 < dst_size && src[i] != '\0') {
        dst[i] = (char)tolower((unsigned char)src[i]);
        i++;
    }
    dst[i] = '\0';
}

int is_valid_email(const char *email) {
    if (!email) return 0;
    size_t len = strlen(email);
    if (len < 5 || len > 120) return 0;
    const char *at = strchr(email, '@');
    if (!at || at == email) return 0;
    if (strchr(at + 1, '@') != NULL) return 0;
    const char *dot = strchr(at + 1, '.');
    if (!dot || dot == at + 1 || dot[1] == '\0') return 0;
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)email[i];
        if (isspace(c) || c < 0x21 || c > 0x7e) return 0;
    }
    return 1;
}

int is_valid_phone(const char *phone) {
    if (!phone) return 0;
    size_t len = strlen(phone);
    if (len < 10 || len > 15) return 0;
    size_t digits = 0;
    for (size_t i = 0; i < len; i++) {
        if (isdigit((unsigned char)phone[i])) digits++;
        else if (phone[i] != '+' && phone[i] != '-' && phone[i] != ' ') return 0;
    }
    return digits >= 10;
}

int is_valid_role_self_register(const char *role) {
    if (!role) return 0;
    return (strcmp(role, "user") == 0 || strcmp(role, "collector") == 0);
}

int is_valid_geo(double lat, double lon) {
    if (!isfinite(lat) || !isfinite(lon)) return 0;
    return (lat >= GEO_MIN_LAT && lat <= GEO_MAX_LAT &&
            lon >= GEO_MIN_LON && lon <= GEO_MAX_LON);
}

static void on_signal(int sig) {
    (void)sig;
    server_stop();
}

int main(int argc, char **argv) {
    const char *db_path = getenv("EWASTE_DB");
    if (!db_path || !*db_path) db_path = "ewaste.db";

    const char *host = getenv("EWASTE_HOST");
    if (!host || !*host) host = "127.0.0.1";

    const char *port_str = getenv("EWASTE_PORT");
    int port = port_str ? atoi(port_str) : 8080;
    if (port <= 0 || port > 65535) port = 8080;

    const char *public_dir = getenv("EWASTE_PUBLIC_DIR");
    if (!public_dir || !*public_dir) public_dir = "public";

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--port") == 0 && i + 1 < argc) {
            port = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--host") == 0 && i + 1 < argc) {
            host = argv[++i];
        } else if (strcmp(argv[i], "--db") == 0 && i + 1 < argc) {
            db_path = argv[++i];
        } else if (strcmp(argv[i], "--public") == 0 && i + 1 < argc) {
            public_dir = argv[++i];
        }
    }

    signal(SIGPIPE, SIG_IGN);
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_signal;
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);

    rate_limiter_init();

    db_ctx_t db;
    if (db_open(&db, db_path) != 0) {
        fprintf(stderr, "Failed to open database at %s\n", db_path);
        return 1;
    }
    if (db_init_schema(&db) != 0) {
        fprintf(stderr, "Failed to initialize database schema\n");
        db_close(&db);
        return 1;
    }

    int rc = server_start(host, port, &db, public_dir);
    db_close(&db);
    return rc == 0 ? 0 : 1;
}
