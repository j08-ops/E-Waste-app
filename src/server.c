#include "server.h"
#include "handlers.h"
#include "json.h"
#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <unistd.h>

static volatile int g_running = 1;
static int g_listen_fd = -1;
static pthread_mutex_t g_conn_lock = PTHREAD_MUTEX_INITIALIZER;
static int g_active_conns = 0;

#define MAX_CONNS_PER_IP 8

typedef struct {
    char ip[64];
    int  count;
} ip_conn_t;

static ip_conn_t g_ip_conns[MAX_CONCURRENT_CONNS];

typedef struct {
    int         client_fd;
    char        client_ip[64];
    int         tracked_per_ip;
    db_ctx_t   *db;
    const char *public_dir;
} client_task_t;

void server_stop(void) {
    g_running = 0;
    if (g_listen_fd >= 0) {
        shutdown(g_listen_fd, SHUT_RDWR);
        close(g_listen_fd);
        g_listen_fd = -1;
    }
}

static int write_all(int fd, const char *buf, size_t len) {
    size_t sent = 0;
    while (sent < len) {
        ssize_t n = send(fd, buf + sent, len - sent, MSG_NOSIGNAL);
        if (n <= 0) {
            if (n < 0 && errno == EINTR) continue;
            return -1;
        }
        sent += (size_t)n;
    }
    return 0;
}

static void send_http_raw(int fd, int code, const char *status_text,
                          const char *content_type, const char *extra_headers,
                          const char *body, size_t body_len, int is_api) {
    char hdr[2048];
    int hlen = snprintf(
        hdr, sizeof(hdr),
        "HTTP/1.1 %d %s\r\n"
        "Content-Type: %s\r\n"
        "Content-Length: %zu\r\n"
        "Connection: close\r\n"
        "X-Content-Type-Options: nosniff\r\n"
        "X-Frame-Options: DENY\r\n"
        "Referrer-Policy: strict-origin-when-cross-origin\r\n"
        "Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'\r\n"
        "%s%s\r\n",
        code, status_text, content_type, body_len,
        is_api ? "Cache-Control: no-store\r\n" : "",
        extra_headers ? extra_headers : "");

    if (hlen > 0 && (size_t)hlen < sizeof(hdr)) {
        if (write_all(fd, hdr, (size_t)hlen) == 0 && body_len > 0 && body) {
            write_all(fd, body, body_len);
        }
    }
}

void send_json(int fd, int status_code, const char *status_text, const char *json_body) {
    if (!json_body) {
        send_http_raw(fd, 500, "Internal Server Error", "application/json; charset=utf-8",
                      NULL, "{\"error\":\"Internal error\"}", 26, 1);
        return;
    }
    size_t blen = strlen(json_body);
    send_http_raw(fd, status_code, status_text, "application/json; charset=utf-8",
                  NULL, json_body, blen, 1);
}

void send_json_with_cookie(int fd, int status_code, const char *status_text,
                           const char *cookie_hdr, const char *json_body) {
    char extra[512];
    snprintf(extra, sizeof(extra), "Set-Cookie: %s\r\n", cookie_hdr);
    size_t blen = json_body ? strlen(json_body) : 0;
    send_http_raw(fd, status_code, status_text, "application/json; charset=utf-8",
                  extra, json_body, blen, 1);
}

void send_error(int fd, int status_code, const char *status_text, const char *message) {
    strbuf_t sb;
    sb_init(&sb, 128);
    sb_append_str(&sb, "{\"error\":");
    sb_append_json_str(&sb, message ? message : "Error");
    sb_append_str(&sb, "}");
    send_json(fd, status_code, status_text, sb.data ? sb.data : "{\"error\":\"Error\"}");
    sb_free(&sb);
}

int parse_path_id(const char *path, const char *prefix, const char *suffix, int64_t *out_id) {
    size_t plen = strlen(prefix);
    size_t slen = strlen(suffix);
    size_t path_len = strlen(path);
    if (path_len <= plen + slen) return 0;
    if (strncmp(path, prefix, plen) != 0) return 0;
    if (strcmp(path + path_len - slen, suffix) != 0) return 0;

    size_t id_len = path_len - plen - slen;
    if (id_len == 0 || id_len > 18) return 0;
    char buf[24];
    memcpy(buf, path + plen, id_len);
    buf[id_len] = '\0';
    for (size_t i = 0; i < id_len; i++) {
        if (!isdigit((unsigned char)buf[i])) return 0;
    }
    *out_id = strtoll(buf, NULL, 10);
    return (*out_id > 0);
}

int get_query_param(const char *query, const char *key, char *out, size_t out_size) {
    if (!query || !*query || !key || !out || out_size == 0) return 0;
    size_t klen = strlen(key);
    const char *p = query;
    while (*p) {
        const char *amp = strchr(p, '&');
        size_t part_len = amp ? (size_t)(amp - p) : strlen(p);
        if (part_len > klen + 1 && strncmp(p, key, klen) == 0 && p[klen] == '=') {
            size_t vlen = part_len - klen - 1;
            if (vlen >= out_size) vlen = out_size - 1;
            memcpy(out, p + klen + 1, vlen);
            out[vlen] = '\0';
            return 1;
        }
        if (!amp) break;
        p = amp + 1;
    }
    return 0;
}

static const char *get_header(const http_req_t *req, const char *name) {
    for (size_t i = 0; i < req->header_count; i++) {
        if (strcasecmp(req->headers[i].name, name) == 0) {
            return req->headers[i].value;
        }
    }
    return NULL;
}

static const char *get_last_header(const http_req_t *req, const char *name) {
    const char *found = NULL;
    for (size_t i = 0; i < req->header_count; i++) {
        if (strcasecmp(req->headers[i].name, name) == 0) {
            found = req->headers[i].value;
        }
    }
    return found;
}

static int is_valid_header_name(const char *s) {
    if (!s || !*s) return 0;
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        unsigned char c = *p;
        if (isalnum(c)) continue;
        switch (c) {
            case '!': case '#': case '$': case '%': case '&':
            case '\'': case '*': case '+': case '-': case '.':
            case '^': case '_': case '`': case '|': case '~':
                continue;
            default:
                return 0;
        }
    }
    return 1;
}

static void extract_cookie(const char *cookie_hdr, const char *name, char *out, size_t out_size) {
    out[0] = '\0';
    if (!cookie_hdr) return;
    size_t nlen = strlen(name);
    const char *p = cookie_hdr;
    while (*p) {
        while (*p == ' ' || *p == ';') p++;
        if (strncmp(p, name, nlen) == 0 && p[nlen] == '=') {
            p += nlen + 1;
            size_t i = 0;
            while (p[i] && p[i] != ';' && !isspace((unsigned char)p[i]) && i + 1 < out_size) {
                out[i] = p[i];
                i++;
            }
            out[i] = '\0';
            return;
        }
        const char *semi = strchr(p, ';');
        if (!semi) break;
        p = semi + 1;
    }
}

static int parse_http_request(int fd, http_req_t *req) {
    char hdr_buf[MAX_REQ_HEADER_SIZE + 1];
    size_t total = 0;
    char *hdr_end = NULL;
    int64_t deadline = now_epoch() + 10;

    while (total < MAX_REQ_HEADER_SIZE) {
        if (now_epoch() > deadline) return -1;
        ssize_t n = recv(fd, hdr_buf + total, MAX_REQ_HEADER_SIZE - total, 0);
        if (n <= 0) {
            if (n < 0 && errno == EINTR) continue;
            return -1;
        }
        if (memchr(hdr_buf + total, '\0', (size_t)n) != NULL) return -4;
        total += (size_t)n;
        hdr_buf[total] = '\0';
        hdr_end = strstr(hdr_buf, "\r\n\r\n");
        if (hdr_end) break;
    }
    if (!hdr_end) return -1;

    size_t hdr_bytes = (size_t)(hdr_end - hdr_buf) + 4;
    size_t leftover = total - hdr_bytes;

    /* Parse request line */
    char *line_end = strstr(hdr_buf, "\r\n");
    if (!line_end) return -4;
    *line_end = '\0';

    char *sp1 = strchr(hdr_buf, ' ');
    if (!sp1) return -4;
    *sp1 = '\0';
    char *uri = sp1 + 1;
    char *sp2 = strchr(uri, ' ');
    if (!sp2) return -4;
    *sp2 = '\0';

    if (strlen(hdr_buf) >= sizeof(req->method)) return -4;
    safe_strncpy(req->method, hdr_buf, sizeof(req->method));

    /* Split path and query without silent truncation */
    char *qmark = strchr(uri, '?');
    if (qmark) {
        *qmark = '\0';
        if (strlen(qmark + 1) >= sizeof(req->query)) return -3;
        safe_strncpy(req->query, qmark + 1, sizeof(req->query));
    }
    if (strlen(uri) >= sizeof(req->path)) return -3;
    safe_strncpy(req->path, uri, sizeof(req->path));

    /* Parse headers */
    char *cur = line_end + 2;
    int cl_count = 0;
    int ct_count = 0;
    int cookie_count = 0;
    int csrf_count = 0;
    int xrip_count = 0;
    const char *cl = NULL;
    while (cur < hdr_end) {
        char *next = strstr(cur, "\r\n");
        if (!next || next == cur) break;
        if (req->header_count >= MAX_HEADERS) return -6;
        *next = '\0';
        char *colon = strchr(cur, ':');
        if (!colon) return -4;
        *colon = '\0';
        if (!is_valid_header_name(cur)) return -4;
        char *val = colon + 1;
        while (*val == ' ' || *val == '\t') val++;
        if (strlen(cur) >= sizeof(req->headers[0].name) ||
            strlen(val) >= sizeof(req->headers[0].value)) {
            return -6;
        }
        if (strcasecmp(cur, "Content-Length") == 0) {
            cl_count++;
            cl = req->headers[req->header_count].value;
        } else if (strcasecmp(cur, "Transfer-Encoding") == 0) {
            return -5;
        } else if (strcasecmp(cur, "Content-Type") == 0) {
            ct_count++;
        } else if (strcasecmp(cur, "Cookie") == 0) {
            cookie_count++;
        } else if (strcasecmp(cur, "X-CSRF-Token") == 0) {
            csrf_count++;
        } else if (strcasecmp(cur, "X-Real-IP") == 0) {
            xrip_count++;
        }
        safe_strncpy(req->headers[req->header_count].name, cur,
                     sizeof(req->headers[req->header_count].name));
        safe_strncpy(req->headers[req->header_count].value, val,
                     sizeof(req->headers[req->header_count].value));
        req->header_count++;
        cur = next + 2;
    }

    if (cl_count > 1 || ct_count > 1 || cookie_count > 1 || csrf_count > 1 || xrip_count > 1) {
        return -4;
    }

    /* Parse Content-Length */
    size_t content_len = 0;
    if (cl) {
        if (!*cl) return -4;
        for (const char *p = cl; *p; p++) {
            if (!isdigit((unsigned char)*p)) return -4;
        }
        unsigned long long parsed_cl = strtoull(cl, NULL, 10);
        if (parsed_cl > MAX_REQ_BODY_SIZE) return -2;
        content_len = (size_t)parsed_cl;
    }

    if (content_len > 0) {
        req->body = malloc(content_len + 1);
        if (!req->body) return -1;
        size_t copied = leftover < content_len ? leftover : content_len;
        if (copied > 0) memcpy(req->body, hdr_end + 4, copied);
        while (copied < content_len) {
            if (now_epoch() > deadline) return -1;
            ssize_t n = recv(fd, req->body + copied, content_len - copied, 0);
            if (n <= 0) {
                if (n < 0 && errno == EINTR) continue;
                return -1;
            }
            if (memchr(req->body + copied, '\0', (size_t)n) != NULL) return -4;
            copied += (size_t)n;
        }
        req->body[content_len] = '\0';
        req->body_len = content_len;
    }

    extract_cookie(get_header(req, "Cookie"), "ewaste_session",
                   req->session_token, sizeof(req->session_token));
    const char *csrf = get_header(req, "X-CSRF-Token");
    if (csrf) safe_strncpy(req->csrf_header, csrf, sizeof(req->csrf_header));

    return 0;
}

static const char *mime_for_path(const char *path) {
    const char *dot = strrchr(path, '.');
    if (!dot) return "application/octet-stream";
    if (strcmp(dot, ".html") == 0) return "text/html; charset=utf-8";
    if (strcmp(dot, ".css") == 0)  return "text/css; charset=utf-8";
    if (strcmp(dot, ".js") == 0)   return "application/javascript; charset=utf-8";
    if (strcmp(dot, ".json") == 0) return "application/json; charset=utf-8";
    if (strcmp(dot, ".svg") == 0)  return "image/svg+xml";
    if (strcmp(dot, ".png") == 0)  return "image/png";
    return "application/octet-stream";
}

static void serve_static(int fd, const char *public_dir, const char *req_path) {
    const char *rel = req_path;
    if (strcmp(rel, "/") == 0) rel = "/index.html";
    if (rel[0] == '/') rel++;

    if (!*rel || strstr(rel, "..") != NULL || strchr(rel, '\\') != NULL) {
        send_error(fd, 403, "Forbidden", "Invalid path");
        return;
    }
    for (const char *p = rel; *p; p++) {
        if (!isalnum((unsigned char)*p) && *p != '.' && *p != '_' && *p != '-' && *p != '/') {
            send_error(fd, 403, "Forbidden", "Invalid path");
            return;
        }
    }

    char full_path[1024];
    size_t dir_len = strlen(public_dir);
    size_t rel_len = strlen(rel);
    if (dir_len + 1 + rel_len >= sizeof(full_path)) {
        send_error(fd, 414, "URI Too Long", "Path too long");
        return;
    }
    memcpy(full_path, public_dir, dir_len);
    full_path[dir_len] = '/';
    memcpy(full_path + dir_len + 1, rel, rel_len + 1);

    char real_pub[4096];
    char real_file[4096];
    if (!realpath(public_dir, real_pub) || !realpath(full_path, real_file)) {
        send_error(fd, 404, "Not Found", "File not found");
        return;
    }
    size_t pub_len = strlen(real_pub);
    if (strncmp(real_file, real_pub, pub_len) != 0 ||
        (real_file[pub_len] != '/' && real_file[pub_len] != '\0')) {
        send_error(fd, 403, "Forbidden", "Invalid path");
        return;
    }

    struct stat st;
    if (lstat(full_path, &st) != 0 || !S_ISREG(st.st_mode)) {
        send_error(fd, 404, "Not Found", "File not found");
        return;
    }

    int f = open(real_file, O_RDONLY | O_NOFOLLOW);
    if (f < 0) {
        send_error(fd, 404, "Not Found", "File not found");
        return;
    }
    if (fstat(f, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size > 2 * 1024 * 1024) {
        close(f);
        send_error(fd, 404, "Not Found", "File not found");
        return;
    }

    size_t sz = (size_t)st.st_size;
    char *buf = malloc(sz + 1);
    if (!buf) {
        close(f);
        send_error(fd, 500, "Internal Server Error", "OOM");
        return;
    }
    size_t read_total = 0;
    while (read_total < sz) {
        ssize_t n = read(f, buf + read_total, sz - read_total);
        if (n < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (n == 0) break;
        read_total += (size_t)n;
    }
    close(f);

    send_http_raw(fd, 200, "OK", mime_for_path(full_path), NULL, buf, read_total, 0);
    free(buf);
}

static int is_mutating_method(const char *m) {
    return (strcmp(m, "POST") == 0 || strcmp(m, "PUT") == 0 ||
            strcmp(m, "PATCH") == 0 || strcmp(m, "DELETE") == 0);
}

static int has_json_content_type(const http_req_t *req) {
    const char *ct = get_header(req, "Content-Type");
    if (!ct) return 0;
    if (strncasecmp(ct, "application/json", 16) != 0) return 0;
    char next = ct[16];
    return (next == '\0' || next == ';' || isspace((unsigned char)next));
}

static void dispatch_api(int fd, db_ctx_t *db, http_req_t *req) {
    int is_auth = (strcmp(req->path, "/api/login") == 0 ||
                   strcmp(req->path, "/api/register") == 0 ||
                   strcmp(req->path, "/api/verify") == 0 ||
                   strcmp(req->path, "/api/verify/resend") == 0 ||
                   strcmp(req->path, "/api/password") == 0);
    if (!rate_limiter_allow(req->client_ip, is_auth)) {
        send_error(fd, 429, "Too Many Requests", "Rate limit exceeded. Wait a minute.");
        return;
    }

    if (is_mutating_method(req->method) && !has_json_content_type(req)) {
        send_error(fd, 415, "Unsupported Media Type", "Content-Type must be application/json");
        return;
    }

    if (req->session_token[0] != '\0') {
        req->has_session = auth_lookup_session(db, req->session_token, &req->user);
    }

    /* Public endpoints (no session required) */
    if (strcmp(req->method, "GET") == 0 && strcmp(req->path, "/api/health") == 0) {
        send_json(fd, 200, "OK", "{\"status\":\"ok\"}");
        return;
    }
    if (strcmp(req->method, "GET") == 0 && strcmp(req->path, "/api/rates") == 0) {
        handle_list_rates(fd, db, req);
        return;
    }
    if (strcmp(req->method, "POST") == 0 && strcmp(req->path, "/api/register") == 0) {
        handle_register(fd, db, req);
        return;
    }
    if (strcmp(req->method, "POST") == 0 && strcmp(req->path, "/api/login") == 0) {
        handle_login(fd, db, req);
        return;
    }

    /* All remaining /api routes require a valid session */
    if (!req->has_session) {
        send_error(fd, 401, "Unauthorized", "Authentication required");
        return;
    }

    /* CSRF validation on all authenticated mutating requests */
    if (is_mutating_method(req->method)) {
        if (!auth_const_time_eq(req->csrf_header, req->user.csrf_token)) {
            send_error(fd, 403, "Forbidden", "Invalid or missing CSRF token");
            return;
        }
    }

    /* Auth & Profile */
    if (strcmp(req->method, "POST") == 0 && strcmp(req->path, "/api/logout") == 0) {
        handle_logout(fd, db, req);
        return;
    }
    if (strcmp(req->method, "POST") == 0 && strcmp(req->path, "/api/password") == 0) {
        handle_change_password(fd, db, req);
        return;
    }
    if (strcmp(req->method, "POST") == 0 && strcmp(req->path, "/api/verify") == 0) {
        handle_verify(fd, db, req);
        return;
    }
    if (strcmp(req->method, "POST") == 0 && strcmp(req->path, "/api/verify/resend") == 0) {
        handle_verify_resend(fd, db, req);
        return;
    }
    if (strcmp(req->method, "GET") == 0 && strcmp(req->path, "/api/me") == 0) {
        handle_me(fd, db, req);
        return;
    }

    /* Pickups */
    if (strcmp(req->method, "POST") == 0 && strcmp(req->path, "/api/pickups") == 0) {
        handle_create_pickup(fd, db, req);
        return;
    }
    if (strcmp(req->method, "GET") == 0 && strcmp(req->path, "/api/pickups") == 0) {
        handle_list_pickups(fd, db, req);
        return;
    }

    int64_t id = 0;
    if (strcmp(req->method, "POST") == 0 && parse_path_id(req->path, "/api/pickups/", "/accept", &id)) {
        handle_accept_pickup(fd, db, req, id);
        return;
    }
    if (strcmp(req->method, "POST") == 0 && parse_path_id(req->path, "/api/pickups/", "/arrive", &id)) {
        handle_arrive_pickup(fd, db, req, id);
        return;
    }
    if (strcmp(req->method, "POST") == 0 && parse_path_id(req->path, "/api/pickups/", "/quote", &id)) {
        handle_quote_pickup(fd, db, req, id);
        return;
    }
    if (strcmp(req->method, "POST") == 0 && parse_path_id(req->path, "/api/pickups/", "/settle", &id)) {
        handle_settle_pickup(fd, db, req, id);
        return;
    }
    if (strcmp(req->method, "POST") == 0 && parse_path_id(req->path, "/api/pickups/", "/reject", &id)) {
        handle_reject_quote(fd, db, req, id);
        return;
    }
    if (strcmp(req->method, "POST") == 0 && parse_path_id(req->path, "/api/pickups/", "/complete", &id)) {
        handle_complete_pickup(fd, db, req, id);
        return;
    }
    if (strcmp(req->method, "POST") == 0 && parse_path_id(req->path, "/api/pickups/", "/cancel", &id)) {
        handle_cancel_pickup(fd, db, req, id);
        return;
    }
    if (strcmp(req->method, "POST") == 0 && parse_path_id(req->path, "/api/pickups/", "/rate", &id)) {
        handle_rate_pickup(fd, db, req, id);
        return;
    }

    /* Wallet */
    if (strcmp(req->method, "GET") == 0 && strcmp(req->path, "/api/wallet") == 0) {
        handle_get_wallet(fd, db, req);
        return;
    }
    if (strcmp(req->method, "POST") == 0 && strcmp(req->path, "/api/wallet/topup") == 0) {
        handle_wallet_topup(fd, db, req);
        return;
    }
    if (strcmp(req->method, "POST") == 0 && strcmp(req->path, "/api/wallet/withdraw") == 0) {
        handle_wallet_withdraw(fd, db, req);
        return;
    }

    /* Admin */
    if (strncmp(req->path, "/api/admin", 10) == 0) {
        if (strcmp(req->user.role, "admin") != 0) {
            send_error(fd, 403, "Forbidden", "Admin access required");
            return;
        }
        if (strcmp(req->method, "GET") == 0 && strcmp(req->path, "/api/admin/overview") == 0) {
            handle_admin_overview(fd, db, req);
            return;
        }
        if (strcmp(req->method, "GET") == 0 && strcmp(req->path, "/api/admin/users") == 0) {
            handle_admin_users(fd, db, req);
            return;
        }
        if (strcmp(req->method, "POST") == 0 && parse_path_id(req->path, "/api/admin/users/", "/verify", &id)) {
            handle_admin_verify_user(fd, db, req, id);
            return;
        }
        if (strcmp(req->method, "GET") == 0 && strcmp(req->path, "/api/admin/pickups") == 0) {
            handle_admin_pickups(fd, db, req);
            return;
        }
        if (strcmp(req->method, "GET") == 0 && strcmp(req->path, "/api/admin/audit") == 0) {
            handle_admin_audit(fd, db, req);
            return;
        }
        if (strcmp(req->method, "POST") == 0 && strcmp(req->path, "/api/admin/rates") == 0) {
            handle_admin_update_rate(fd, db, req);
            return;
        }
    }

    send_error(fd, 404, "Not Found", "Unknown API endpoint");
}

static int is_valid_ip_chars(const char *s) {
    if (!s || !*s || strlen(s) > 45) return 0;
    for (const char *p = s; *p; p++) {
        if (!isdigit((unsigned char)*p) && *p != '.' && *p != ':' &&
            !(*p >= 'a' && *p <= 'f') && !(*p >= 'A' && *p <= 'F')) {
            return 0;
        }
    }
    return 1;
}

static void apply_trusted_proxy_ip(http_req_t *req) {
    const char *trust = getenv("EWASTE_TRUST_PROXY");
    if (!trust || strcmp(trust, "1") != 0) return;
    if (strcmp(req->client_ip, "127.0.0.1") != 0 && strcmp(req->client_ip, "::1") != 0) return;

    /* Prefer rightmost X-Forwarded-For hop appended by the immediate reverse proxy */
    const char *xff = get_last_header(req, "X-Forwarded-For");
    if (xff && *xff) {
        const char *end = xff + strlen(xff);
        while (end > xff && (isspace((unsigned char)end[-1]) || end[-1] == ',')) end--;
        const char *start = end;
        while (start > xff && start[-1] != ',') start--;
        while (start < end && isspace((unsigned char)*start)) start++;

        size_t len = (size_t)(end - start);
        if (len > 0 && len < 64) {
            char last[64];
            memcpy(last, start, len);
            last[len] = '\0';
            if (is_valid_ip_chars(last)) {
                safe_strncpy(req->client_ip, last, sizeof(req->client_ip));
                return;
            }
        }
    }

    const char *xrip = get_header(req, "X-Real-IP");
    if (xrip && is_valid_ip_chars(xrip)) {
        safe_strncpy(req->client_ip, xrip, sizeof(req->client_ip));
    }
}

static int acquire_conn_slot(const char *peer_ip, int track_per_ip) {
    pthread_mutex_lock(&g_conn_lock);
    if (g_active_conns >= MAX_CONCURRENT_CONNS) {
        pthread_mutex_unlock(&g_conn_lock);
        return 0;
    }
    if (track_per_ip) {
        int found_idx = -1;
        int empty_idx = -1;
        for (int i = 0; i < MAX_CONCURRENT_CONNS; i++) {
            if (g_ip_conns[i].count > 0 && strcmp(g_ip_conns[i].ip, peer_ip) == 0) {
                found_idx = i;
                break;
            }
            if (g_ip_conns[i].count == 0 && empty_idx < 0) {
                empty_idx = i;
            }
        }
        if (found_idx >= 0) {
            if (g_ip_conns[found_idx].count >= MAX_CONNS_PER_IP) {
                pthread_mutex_unlock(&g_conn_lock);
                return 0;
            }
            g_ip_conns[found_idx].count++;
        } else if (empty_idx >= 0) {
            safe_strncpy(g_ip_conns[empty_idx].ip, peer_ip, sizeof(g_ip_conns[empty_idx].ip));
            g_ip_conns[empty_idx].count = 1;
        }
    }
    g_active_conns++;
    pthread_mutex_unlock(&g_conn_lock);
    return 1;
}

static void release_conn_slot(const char *peer_ip, int track_per_ip) {
    pthread_mutex_lock(&g_conn_lock);
    if (track_per_ip) {
        for (int i = 0; i < MAX_CONCURRENT_CONNS; i++) {
            if (g_ip_conns[i].count > 0 && strcmp(g_ip_conns[i].ip, peer_ip) == 0) {
                g_ip_conns[i].count--;
                if (g_ip_conns[i].count == 0) g_ip_conns[i].ip[0] = '\0';
                break;
            }
        }
    }
    g_active_conns--;
    pthread_mutex_unlock(&g_conn_lock);
}

static void send_503_nonblocking(int fd) {
    static const char resp[] =
        "HTTP/1.1 503 Service Unavailable\r\n"
        "Content-Type: application/json; charset=utf-8\r\n"
        "Content-Length: 26\r\n"
        "Connection: close\r\n\r\n"
        "{\"error\":\"Server busy\"}";
    (void)send(fd, resp, sizeof(resp) - 1, MSG_NOSIGNAL | MSG_DONTWAIT);
}

static void *handle_client(void *arg) {
    client_task_t *task = (client_task_t *)arg;
    int fd = task->client_fd;
    char peer_ip[64];
    safe_strncpy(peer_ip, task->client_ip, sizeof(peer_ip));
    int tracked_per_ip = task->tracked_per_ip;

    struct timeval tv = { .tv_sec = 4, .tv_usec = 0 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    http_req_t req;
    memset(&req, 0, sizeof(req));
    safe_strncpy(req.client_ip, peer_ip, sizeof(req.client_ip));

    int prc = parse_http_request(fd, &req);
    if (prc == -2) {
        send_error(fd, 413, "Payload Too Large", "Request body exceeds limit");
    } else if (prc == -3) {
        send_error(fd, 414, "URI Too Long", "Request URI exceeds limit");
    } else if (prc == -4) {
        send_error(fd, 400, "Bad Request", "Malformed HTTP headers");
    } else if (prc == -5) {
        send_error(fd, 501, "Not Implemented", "Transfer-Encoding not supported");
    } else if (prc == -6) {
        send_error(fd, 431, "Request Header Fields Too Large", "Too many or oversized headers");
    } else if (prc == 0) {
        apply_trusted_proxy_ip(&req);
        if (strncmp(req.path, "/api/", 5) == 0) {
            dispatch_api(fd, task->db, &req);
        } else if (strcmp(req.method, "GET") == 0) {
            serve_static(fd, task->public_dir, req.path);
        } else {
            send_error(fd, 405, "Method Not Allowed", "Method not allowed");
        }
    }

    free(req.body);
    close(fd);
    free(task);

    release_conn_slot(peer_ip, tracked_per_ip);
    return NULL;
}

int server_start(const char *host, int port, db_ctx_t *db, const char *public_dir) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        perror("socket");
        return -1;
    }

    int opt = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons((uint16_t)port);
    if (!host || strcmp(host, "0.0.0.0") == 0) {
        addr.sin_addr.s_addr = INADDR_ANY;
    } else if (inet_pton(AF_INET, host, &addr.sin_addr) != 1) {
        fprintf(stderr, "Invalid bind host: %s\n", host);
        close(fd);
        return -1;
    }

    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        perror("bind");
        close(fd);
        return -1;
    }

    if (listen(fd, 128) < 0) {
        perror("listen");
        close(fd);
        return -1;
    }

    g_listen_fd = fd;
    printf("ewaste-portal listening on http://%s:%d\n", host ? host : "0.0.0.0", port);
    fflush(stdout);

    while (g_running) {
        struct sockaddr_in cli_addr;
        socklen_t cli_len = sizeof(cli_addr);
        int client_fd = accept(fd, (struct sockaddr *)&cli_addr, &cli_len);
        if (client_fd < 0) {
            if (errno == EINTR) continue;
            break;
        }

        char peer_ip[64] = {0};
        inet_ntop(AF_INET, &cli_addr.sin_addr, peer_ip, sizeof(peer_ip));

        const char *trust_env = getenv("EWASTE_TRUST_PROXY");
        int is_trusted_loopback = (trust_env && strcmp(trust_env, "1") == 0 &&
                                   (strcmp(peer_ip, "127.0.0.1") == 0 || strcmp(peer_ip, "::1") == 0));
        int track_per_ip = !is_trusted_loopback;

        if (!acquire_conn_slot(peer_ip, track_per_ip)) {
            send_503_nonblocking(client_fd);
            close(client_fd);
            continue;
        }

        client_task_t *task = calloc(1, sizeof(*task));
        if (!task) {
            close(client_fd);
            release_conn_slot(peer_ip, track_per_ip);
            continue;
        }
        task->client_fd = client_fd;
        task->db = db;
        task->public_dir = public_dir;
        task->tracked_per_ip = track_per_ip;
        safe_strncpy(task->client_ip, peer_ip, sizeof(task->client_ip));

        pthread_t tid;
        pthread_attr_t attr;
        pthread_attr_init(&attr);
        pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
        if (pthread_create(&tid, &attr, handle_client, task) != 0) {
            pthread_attr_destroy(&attr);
            close(client_fd);
            free(task);
            release_conn_slot(peer_ip, track_per_ip);
            continue;
        }
        pthread_attr_destroy(&attr);
    }

    if (g_listen_fd >= 0) {
        close(g_listen_fd);
        g_listen_fd = -1;
    }
    return 0;
}
