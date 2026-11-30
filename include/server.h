#ifndef SERVER_H
#define SERVER_H

#include <stddef.h>
#include "auth.h"
#include "common.h"
#include "db.h"

typedef struct {
    char name[64];
    char value[1024];
} http_header_t;

typedef struct {
    char          method[16];
    char          path[MAX_PATH_LEN];
    char          query[MAX_QUERY_LEN];
    char          client_ip[64];
    http_header_t headers[MAX_HEADERS];
    size_t        header_count;
    char         *body;
    size_t        body_len;
    char          session_token[TOKEN_HEX_LEN];
    char          csrf_header[TOKEN_HEX_LEN];
    int           has_session;
    auth_user_t   user;
} http_req_t;

typedef struct {
    int         fd;
    db_ctx_t   *db;
    const char *public_dir;
} server_ctx_t;

int  server_start(const char *host, int port, db_ctx_t *db, const char *public_dir);
void server_stop(void);

/* Response helpers */
void send_json(int fd, int status_code, const char *status_text, const char *json_body);
void send_json_with_cookie(int fd, int status_code, const char *status_text,
                           const char *cookie_hdr, const char *json_body);
void send_error(int fd, int status_code, const char *status_text, const char *message);

/* Helper to extract integer path parameter like /api/pickups/42/accept */
int parse_path_id(const char *path, const char *prefix, const char *suffix, int64_t *out_id);

/* Query parameter helper */
int get_query_param(const char *query, const char *key, char *out, size_t out_size);

#endif
