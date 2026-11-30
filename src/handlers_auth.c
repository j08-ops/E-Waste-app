#include "handlers.h"
#include "auth.h"
#include "common.h"
#include "json.h"
#include <inttypes.h>
#include <openssl/rand.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void append_user_json(strbuf_t *sb, int64_t id, const char *name,
                             const char *email, const char *phone, const char *role,
                             const char *address, const char *service_area,
                             int verified, double rating) {
    sb_append_str(sb, "{");
    sb_appendf(sb, "\"id\":%" PRId64 ",", id);
    sb_append_str(sb, "\"name\":"); sb_append_json_str(sb, name); sb_append_str(sb, ",");
    sb_append_str(sb, "\"email\":"); sb_append_json_str(sb, email); sb_append_str(sb, ",");
    sb_append_str(sb, "\"phone\":"); sb_append_json_str(sb, phone); sb_append_str(sb, ",");
    sb_append_str(sb, "\"role\":"); sb_append_json_str(sb, role); sb_append_str(sb, ",");
    sb_append_str(sb, "\"address\":"); sb_append_json_str(sb, address); sb_append_str(sb, ",");
    sb_append_str(sb, "\"service_area\":"); sb_append_json_str(sb, service_area); sb_append_str(sb, ",");
    sb_appendf(sb, "\"verified\":%s,", verified ? "true" : "false");
    sb_appendf(sb, "\"rating\":%.2f", rating);
    sb_append_str(sb, "}");
}

static int create_session_cookie(db_ctx_t *db, int64_t user_id, const char *role,
                                 char *out_cookie, size_t cookie_sz,
                                 char *out_csrf, size_t csrf_sz) {
    char raw_token[TOKEN_HEX_LEN];
    char token_hash[TOKEN_HEX_LEN];
    char csrf[TOKEN_HEX_LEN];

    if (auth_random_hex(raw_token, TOKEN_BYTES) != 0) return -1;
    if (auth_sha256_hex(raw_token, token_hash) != 0) return -1;
    if (auth_random_hex(csrf, TOKEN_BYTES) != 0) return -1;

    int64_t now = now_epoch();
    int64_t exp = now + SESSION_TTL_SEC;

    pthread_mutex_lock(&db->lock);
    sqlite3_stmt *pstmt = NULL;
    if (sqlite3_prepare_v2(db->conn, "DELETE FROM sessions WHERE expires_at <= ?", -1, &pstmt, NULL) == SQLITE_OK) {
        sqlite3_bind_int64(pstmt, 1, now);
        sqlite3_step(pstmt);
        sqlite3_finalize(pstmt);
    }

    sqlite3_stmt *stmt = NULL;
    const char *sql =
        "INSERT INTO sessions (token_hash, user_id, role, csrf_token, expires_at) "
        "VALUES (?, ?, ?, ?, ?)";
    int rc = -1;
    if (sqlite3_prepare_v2(db->conn, sql, -1, &stmt, NULL) == SQLITE_OK) {
        sqlite3_bind_text(stmt, 1, token_hash, -1, SQLITE_STATIC);
        sqlite3_bind_int64(stmt, 2, user_id);
        sqlite3_bind_text(stmt, 3, role, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 4, csrf, -1, SQLITE_STATIC);
        sqlite3_bind_int64(stmt, 5, exp);
        if (sqlite3_step(stmt) == SQLITE_DONE) rc = 0;
        sqlite3_finalize(stmt);
    }
    pthread_mutex_unlock(&db->lock);

    if (rc != 0) return -1;

    const char *use_https = getenv("EWASTE_HTTPS");
    int secure_flag = (use_https && strcmp(use_https, "1") == 0);
    snprintf(out_cookie, cookie_sz,
             "ewaste_session=%s; HttpOnly; SameSite=Strict; Path=/; Max-Age=%d%s",
             raw_token, SESSION_TTL_SEC, secure_flag ? "; Secure" : "");
    safe_strncpy(out_csrf, csrf, csrf_sz);
    return 0;
}

static int generate_verify_code(char *out_code, size_t code_sz, char *out_hash) {
    unsigned int rnd = 0;
    if (RAND_bytes((unsigned char *)&rnd, sizeof(rnd)) != 1) return -1;
    snprintf(out_code, code_sz, "%06u", 100000U + (rnd % 900000U));
    if (auth_sha256_hex(out_code, out_hash) != 0) return -1;
    return 0;
}

static int is_prod_mode(void) {
    const char *prod = getenv("EWASTE_PROD");
    return (prod && strcmp(prod, "1") == 0);
}

void handle_register(int fd, db_ctx_t *db, const http_req_t *req) {
    json_value_t *body = json_parse(req->body);
    if (!body || body->type != JSON_OBJECT) {
        json_free(body);
        send_error(fd, 400, "Bad Request", "Invalid JSON payload");
        return;
    }

    const char *name = json_obj_get_str(body, "name");
    const char *email_raw = json_obj_get_str(body, "email");
    const char *phone = json_obj_get_str(body, "phone");
    const char *password = json_obj_get_str(body, "password");
    const char *role = json_obj_get_str(body, "role");
    const char *address = json_obj_get_str(body, "address");
    const char *service_area = json_obj_get_str(body, "service_area");

    char email[128] = {0};
    if (email_raw) normalize_email(email_raw, email, sizeof(email));

    if (!name || strlen(name) < 2 || strlen(name) > 100) {
        json_free(body);
        send_error(fd, 400, "Bad Request", "Name must be 2 to 100 characters");
        return;
    }
    if (!email_raw || !is_valid_email(email)) {
        json_free(body);
        send_error(fd, 400, "Bad Request", "Invalid email format");
        return;
    }
    if (!is_valid_phone(phone)) {
        json_free(body);
        send_error(fd, 400, "Bad Request", "Phone must have 10 to 15 digits");
        return;
    }
    if (!password || strlen(password) < 8 || strlen(password) > 128) {
        json_free(body);
        send_error(fd, 400, "Bad Request", "Password must be 8 to 128 characters");
        return;
    }
    if (!is_valid_role_self_register(role)) {
        json_free(body);
        send_error(fd, 400, "Bad Request", "Role must be 'user' or 'collector'");
        return;
    }
    if (address && strlen(address) > 240) {
        json_free(body);
        send_error(fd, 400, "Bad Request", "Address must be under 240 characters");
        return;
    }
    if (service_area && strlen(service_area) > 120) {
        json_free(body);
        send_error(fd, 400, "Bad Request", "Service area must be under 120 characters");
        return;
    }

    char salt[SALT_HEX_LEN];
    char pass_hash[HASH_HEX_LEN];
    if (auth_hash_password(password, salt, pass_hash) != 0) {
        json_free(body);
        send_error(fd, 500, "Internal Server Error", "Crypto failure");
        return;
    }

    char verify_code[16];
    char verify_hash[HASH_HEX_LEN];
    if (generate_verify_code(verify_code, sizeof(verify_code), verify_hash) != 0) {
        json_free(body);
        send_error(fd, 500, "Internal Server Error", "RNG failure");
        return;
    }

    int64_t now = now_epoch();
    int64_t verify_exp = now + VERIFY_CODE_TTL_SEC;
    int64_t new_id = 0;
    int duplicate = 0;

    pthread_mutex_lock(&db->lock);
    char *err = NULL;
    if (sqlite3_exec(db->conn, "BEGIN IMMEDIATE", NULL, NULL, &err) != SQLITE_OK) {
        sqlite3_free(err);
        pthread_mutex_unlock(&db->lock);
        json_free(body);
        send_error(fd, 500, "Internal Server Error", "Database error");
        return;
    }

    sqlite3_stmt *stmt = NULL;
    const char *sql =
        "INSERT INTO users (name, email, phone, password_hash, password_salt, role, "
        "address, service_area, verified, verify_code_hash, verify_expires_at, verify_attempts, created_at) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, 0, ?)";
    if (sqlite3_prepare_v2(db->conn, sql, -1, &stmt, NULL) == SQLITE_OK) {
        sqlite3_bind_text(stmt, 1, name, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 2, email, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 3, phone, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 4, pass_hash, -1, SQLITE_STATIC);
        sqlite3_bind_text(stmt, 5, salt, -1, SQLITE_STATIC);
        sqlite3_bind_text(stmt, 6, role, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 7, address ? address : "", -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 8, service_area ? service_area : "", -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 9, verify_hash, -1, SQLITE_STATIC);
        sqlite3_bind_int64(stmt, 10, verify_exp);
        sqlite3_bind_int64(stmt, 11, now);

        int step_rc = sqlite3_step(stmt);
        if (step_rc == SQLITE_DONE) {
            new_id = sqlite3_last_insert_rowid(db->conn);
        } else if (step_rc == SQLITE_CONSTRAINT) {
            duplicate = 1;
        }
        sqlite3_finalize(stmt);
    }

    if (new_id > 0) {
        sqlite3_stmt *wstmt = NULL;
        if (sqlite3_prepare_v2(
                db->conn,
                "INSERT INTO wallets (user_id, balance_paise, hold_until, updated_at) VALUES (?, 0, 0, ?)",
                -1, &wstmt, NULL) == SQLITE_OK) {
            sqlite3_bind_int64(wstmt, 1, new_id);
            sqlite3_bind_int64(wstmt, 2, now);
            if (sqlite3_step(wstmt) != SQLITE_DONE) new_id = 0;
            sqlite3_finalize(wstmt);
        } else {
            new_id = 0;
        }
    }

    if (new_id > 0) {
        db_audit(db, 1, new_id, "register", "user", new_id, "", role, req->client_ip);
        sqlite3_exec(db->conn, "COMMIT", NULL, NULL, NULL);
    } else {
        sqlite3_exec(db->conn, "ROLLBACK", NULL, NULL, NULL);
    }
    pthread_mutex_unlock(&db->lock);

    if (duplicate) {
        json_free(body);
        send_error(fd, 409, "Conflict", "An account with this email already exists");
        return;
    }
    if (new_id <= 0) {
        json_free(body);
        send_error(fd, 500, "Internal Server Error", "Could not create account");
        return;
    }

    char cookie_hdr[512];
    char csrf_tok[TOKEN_HEX_LEN];
    if (create_session_cookie(db, new_id, role, cookie_hdr, sizeof(cookie_hdr),
                              csrf_tok, sizeof(csrf_tok)) != 0) {
        json_free(body);
        send_error(fd, 500, "Internal Server Error", "Could not create session");
        return;
    }

    int is_prod = is_prod_mode();
    if (!is_prod) {
        fprintf(stderr, "[verify] user=%s code=%s\n", email, verify_code);
    }

    strbuf_t sb;
    sb_init(&sb, 512);
    sb_append_str(&sb, "{\"user\":");
    append_user_json(&sb, new_id, name, email, phone, role,
                     address ? address : "", service_area ? service_area : "", 0, 5.0);
    sb_append_str(&sb, ",\"csrf_token\":");
    sb_append_json_str(&sb, csrf_tok);
    if (!is_prod) {
        sb_append_str(&sb, ",\"demo_verify_code\":");
        sb_append_json_str(&sb, verify_code);
    }
    sb_append_str(&sb, "}");

    if (sb.oom) {
        sb_free(&sb);
        json_free(body);
        send_error(fd, 500, "Internal Server Error", "OOM");
        return;
    }
    send_json_with_cookie(fd, 201, "Created", cookie_hdr, sb.data);
    sb_free(&sb);
    json_free(body);
}

void handle_verify(int fd, db_ctx_t *db, const http_req_t *req) {
    if (req->user.suspended) {
        send_error(fd, 403, "Forbidden", "Account suspended by administrator");
        return;
    }
    json_value_t *body = json_parse(req->body);
    if (!body || body->type != JSON_OBJECT) {
        json_free(body);
        send_error(fd, 400, "Bad Request", "Invalid JSON payload");
        return;
    }

    const char *code = json_obj_get_str(body, "code");
    if (!code || strlen(code) != 6) {
        json_free(body);
        send_error(fd, 400, "Bad Request", "Verification code must be 6 digits");
        return;
    }

    char submitted_hash[HASH_HEX_LEN];
    auth_sha256_hex(code, submitted_hash);

    int ok = 0;
    int already = 0;
    int err_code = 400;
    const char *err_status = "Bad Request";
    char err_msg[128] = "Invalid verification code";
    int64_t now = now_epoch();

    pthread_mutex_lock(&db->lock);

    sqlite3_stmt *stmt = NULL;
    int verified = 0;
    int suspended = 0;
    char expected_hash[HASH_HEX_LEN] = {0};
    int64_t exp_at = 0;
    int attempts = 0;
    int found = 0;

    if (sqlite3_prepare_v2(
            db->conn,
            "SELECT verified, suspended, verify_code_hash, verify_expires_at, verify_attempts FROM users WHERE id = ?",
            -1, &stmt, NULL) == SQLITE_OK) {
        sqlite3_bind_int64(stmt, 1, req->user.user_id);
        if (sqlite3_step(stmt) == SQLITE_ROW) {
            verified = sqlite3_column_int(stmt, 0);
            suspended = sqlite3_column_int(stmt, 1);
            const char *h = (const char *)sqlite3_column_text(stmt, 2);
            if (h) safe_strncpy(expected_hash, h, sizeof(expected_hash));
            exp_at = sqlite3_column_int64(stmt, 3);
            attempts = sqlite3_column_int(stmt, 4);
            found = 1;
        }
        sqlite3_finalize(stmt);
    }

    if (found && suspended) {
        err_code = 403;
        err_status = "Forbidden";
        safe_strncpy(err_msg, "Account suspended by administrator", sizeof(err_msg));
    } else if (found && verified) {
        already = 1;
        ok = 1;
    } else if (found) {
        if (attempts >= VERIFY_MAX_ATTEMPTS || expected_hash[0] == '\0') {
            err_code = 429;
            err_status = "Too Many Requests";
            safe_strncpy(err_msg, "Too many failed attempts. Request a new verification code.", sizeof(err_msg));
        } else if (exp_at > 0 && now > exp_at) {
            err_code = 410;
            err_status = "Gone";
            safe_strncpy(err_msg, "Verification code expired. Request a new code.", sizeof(err_msg));
        } else if (auth_const_time_eq(submitted_hash, expected_hash)) {
            ok = 1;
        } else {
            int next_attempts = attempts + 1;
            int locked = (next_attempts >= VERIFY_MAX_ATTEMPTS);
            sqlite3_stmt *fstmt = NULL;
            const char *fsql = locked
                ? "UPDATE users SET verify_attempts = ?, verify_code_hash = '', verify_expires_at = 0 WHERE id = ?"
                : "UPDATE users SET verify_attempts = ? WHERE id = ?";
            if (sqlite3_prepare_v2(db->conn, fsql, -1, &fstmt, NULL) == SQLITE_OK) {
                sqlite3_bind_int(fstmt, 1, next_attempts);
                sqlite3_bind_int64(fstmt, 2, req->user.user_id);
                sqlite3_step(fstmt);
                sqlite3_finalize(fstmt);
            }
            db_audit(db, 1, req->user.user_id, "verify_failed", "user",
                     req->user.user_id, "", locked ? "locked" : "retry", req->client_ip);
            if (locked) {
                err_code = 429;
                err_status = "Too Many Requests";
                safe_strncpy(err_msg, "Too many failed attempts. Request a new verification code.", sizeof(err_msg));
            } else {
                snprintf(err_msg, sizeof(err_msg),
                         "Invalid verification code (%d attempt%s remaining)",
                         VERIFY_MAX_ATTEMPTS - next_attempts,
                         (VERIFY_MAX_ATTEMPTS - next_attempts) == 1 ? "" : "s");
            }
        }
    }

    if (ok && !already) {
        sqlite3_stmt *ustmt = NULL;
        if (sqlite3_prepare_v2(
                db->conn,
                "UPDATE users SET verified = 1, verify_code_hash = '', verify_expires_at = 0, verify_attempts = 0 WHERE id = ?",
                -1, &ustmt, NULL) == SQLITE_OK) {
            sqlite3_bind_int64(ustmt, 1, req->user.user_id);
            sqlite3_step(ustmt);
            sqlite3_finalize(ustmt);
            db_audit(db, 1, req->user.user_id, "verify_account", "user",
                     req->user.user_id, "unverified", "verified", req->client_ip);
        }
    }

    pthread_mutex_unlock(&db->lock);
    json_free(body);

    if (!ok) {
        send_error(fd, err_code, err_status, err_msg);
        return;
    }
    send_json(fd, 200, "OK", "{\"verified\":true}");
}

void handle_verify_resend(int fd, db_ctx_t *db, const http_req_t *req) {
    if (req->user.suspended) {
        send_error(fd, 403, "Forbidden", "Account suspended by administrator");
        return;
    }
    if (req->user.verified) {
        send_error(fd, 400, "Bad Request", "Account is already verified");
        return;
    }

    char verify_code[16];
    char verify_hash[HASH_HEX_LEN];
    if (generate_verify_code(verify_code, sizeof(verify_code), verify_hash) != 0) {
        send_error(fd, 500, "Internal Server Error", "RNG failure");
        return;
    }

    int64_t now = now_epoch();
    int64_t exp_at = now + VERIFY_CODE_TTL_SEC;
    int updated = 0;
    int rate_capped = 0;

    pthread_mutex_lock(&db->lock);
    int cur_count = 0;
    int64_t win_start = 0;
    int found = 0;
    sqlite3_stmt *qstmt = NULL;
    if (sqlite3_prepare_v2(
            db->conn,
            "SELECT verify_resend_count, verify_resend_window FROM users WHERE id = ? AND verified = 0 AND suspended = 0",
            -1, &qstmt, NULL) == SQLITE_OK) {
        sqlite3_bind_int64(qstmt, 1, req->user.user_id);
        if (sqlite3_step(qstmt) == SQLITE_ROW) {
            cur_count = sqlite3_column_int(qstmt, 0);
            win_start = sqlite3_column_int64(qstmt, 1);
            found = 1;
        }
        sqlite3_finalize(qstmt);
    }

    if (found) {
        if (win_start == 0 || now - win_start >= VERIFY_CODE_TTL_SEC) {
            win_start = now;
            cur_count = 0;
        }
        if (cur_count >= VERIFY_MAX_RESENDS) {
            rate_capped = 1;
        } else {
            sqlite3_stmt *stmt = NULL;
            if (sqlite3_prepare_v2(
                    db->conn,
                    "UPDATE users SET verify_code_hash = ?, verify_expires_at = ?, verify_attempts = 0, "
                    "verify_resend_count = ?, verify_resend_window = ? "
                    "WHERE id = ? AND verified = 0 AND suspended = 0",
                    -1, &stmt, NULL) == SQLITE_OK) {
                sqlite3_bind_text(stmt, 1, verify_hash, -1, SQLITE_STATIC);
                sqlite3_bind_int64(stmt, 2, exp_at);
                sqlite3_bind_int(stmt, 3, cur_count + 1);
                sqlite3_bind_int64(stmt, 4, win_start);
                sqlite3_bind_int64(stmt, 5, req->user.user_id);
                if (sqlite3_step(stmt) == SQLITE_DONE && sqlite3_changes(db->conn) == 1) {
                    updated = 1;
                }
                sqlite3_finalize(stmt);
            }
            if (updated) {
                db_audit(db, 1, req->user.user_id, "verify_resend", "user",
                         req->user.user_id, "", "", req->client_ip);
            }
        }
    }
    pthread_mutex_unlock(&db->lock);

    if (rate_capped) {
        send_error(fd, 429, "Too Many Requests", "Too many verification code requests. Try again in 15 minutes.");
        return;
    }
    if (!updated) {
        send_error(fd, 409, "Conflict", "Could not issue new verification code");
        return;
    }

    int is_prod = is_prod_mode();
    if (!is_prod) {
        fprintf(stderr, "[verify] user=%s code=%s (resent)\n", req->user.email, verify_code);
    }

    strbuf_t sb;
    sb_init(&sb, 128);
    sb_append_str(&sb, "{\"resent\":true");
    if (!is_prod) {
        sb_append_str(&sb, ",\"demo_verify_code\":");
        sb_append_json_str(&sb, verify_code);
    }
    sb_append_str(&sb, "}");
    if (sb.oom) {
        sb_free(&sb);
        send_error(fd, 500, "Internal Server Error", "OOM");
        return;
    }
    send_json(fd, 200, "OK", sb.data);
    sb_free(&sb);
}

static void build_session_cookie_hdr(const char *raw_token, char *out_cookie, size_t cookie_sz) {
    const char *use_https = getenv("EWASTE_HTTPS");
    int secure_flag = (use_https && strcmp(use_https, "1") == 0);
    snprintf(out_cookie, cookie_sz,
             "ewaste_session=%s; HttpOnly; SameSite=Strict; Path=/; Max-Age=%d%s",
             raw_token, SESSION_TTL_SEC, secure_flag ? "; Secure" : "");
}

void handle_login(int fd, db_ctx_t *db, const http_req_t *req) {
    json_value_t *body = json_parse(req->body);
    if (!body || body->type != JSON_OBJECT) {
        json_free(body);
        send_error(fd, 400, "Bad Request", "Invalid JSON payload");
        return;
    }

    const char *email_raw = json_obj_get_str(body, "email");
    const char *password = json_obj_get_str(body, "password");
    const char *selected_role = json_obj_get_str(body, "role");

    if (!email_raw || !password || !selected_role || strlen(selected_role) > 16) {
        json_free(body);
        send_error(fd, 400, "Bad Request", "Email, password, and valid role are required");
        return;
    }

    char email[128] = {0};
    normalize_email(email_raw, email, sizeof(email));

    int64_t uid = 0;
    char name[128] = {0}, phone[32] = {0}, role[16] = {0};
    char address[256] = {0}, service_area[128] = {0};
    char pass_hash[HASH_HEX_LEN] = {0}, pass_salt[SALT_HEX_LEN] = {0};
    int verified = 0;
    int suspended = 0;
    int failed_attempts = 0;
    int64_t locked_until = 0;
    double rating = 5.0;
    int found = 0;

    pthread_mutex_lock(&db->lock);
    sqlite3_stmt *stmt = NULL;
    const char *sql =
        "SELECT id, name, phone, password_hash, password_salt, role, address, service_area, "
        "       verified, suspended, failed_login_attempts, login_locked_until, rating "
        "FROM users WHERE LOWER(email) = ?";
    if (sqlite3_prepare_v2(db->conn, sql, -1, &stmt, NULL) == SQLITE_OK) {
        sqlite3_bind_text(stmt, 1, email, -1, SQLITE_TRANSIENT);
        if (sqlite3_step(stmt) == SQLITE_ROW) {
            uid = sqlite3_column_int64(stmt, 0);
            safe_strncpy(name, (const char *)sqlite3_column_text(stmt, 1), sizeof(name));
            safe_strncpy(phone, (const char *)sqlite3_column_text(stmt, 2), sizeof(phone));
            safe_strncpy(pass_hash, (const char *)sqlite3_column_text(stmt, 3), sizeof(pass_hash));
            safe_strncpy(pass_salt, (const char *)sqlite3_column_text(stmt, 4), sizeof(pass_salt));
            safe_strncpy(role, (const char *)sqlite3_column_text(stmt, 5), sizeof(role));
            safe_strncpy(address, (const char *)sqlite3_column_text(stmt, 6), sizeof(address));
            safe_strncpy(service_area, (const char *)sqlite3_column_text(stmt, 7), sizeof(service_area));
            verified = sqlite3_column_int(stmt, 8);
            suspended = sqlite3_column_int(stmt, 9);
            failed_attempts = sqlite3_column_int(stmt, 10);
            locked_until = sqlite3_column_int64(stmt, 11);
            rating = sqlite3_column_double(stmt, 12);
            found = 1;
        }
        sqlite3_finalize(stmt);
    }
    pthread_mutex_unlock(&db->lock);

    int64_t now = now_epoch();
    int is_locked = (found && locked_until > now);

    /* Always execute PBKDF2 to eliminate account-existence timing side-channels */
    static const char DUMMY_SALT[SALT_HEX_LEN] = "00000000000000000000000000000000";
    static const char DUMMY_HASH[HASH_HEX_LEN] =
        "0000000000000000000000000000000000000000000000000000000000000000";
    int pass_ok = (found && !is_locked)
        ? auth_verify_password(password, pass_salt, pass_hash)
        : (auth_verify_password(password, DUMMY_SALT, DUMMY_HASH) && 0);
    int role_ok = found ? (strcmp(role, selected_role) == 0) : 0;

    if (is_locked) {
        db_audit(db, 0, uid, "login_locked", "user", uid, "", selected_role, req->client_ip);
        json_free(body);
        send_error(fd, 429, "Too Many Requests", "Too many failed login attempts. Try again in 15 minutes.");
        return;
    }

    if (!found || !pass_ok || !role_ok) {
        if (found) {
            int next_failed = (locked_until > 0 && now >= locked_until) ? 1 : (failed_attempts + 1);
            int lock_now = (next_failed >= LOGIN_MAX_FAILED);
            int64_t next_lock_until = lock_now ? (now + LOGIN_LOCKOUT_SEC) : 0;

            pthread_mutex_lock(&db->lock);
            sqlite3_stmt *fstmt = NULL;
            if (sqlite3_prepare_v2(
                    db->conn,
                    "UPDATE users SET failed_login_attempts = ?, login_locked_until = ? WHERE id = ?",
                    -1, &fstmt, NULL) == SQLITE_OK) {
                sqlite3_bind_int(fstmt, 1, next_failed);
                sqlite3_bind_int64(fstmt, 2, next_lock_until);
                sqlite3_bind_int64(fstmt, 3, uid);
                sqlite3_step(fstmt);
                sqlite3_finalize(fstmt);
            }
            db_audit(db, 1, uid, "login_failed", "user", uid, "",
                     lock_now ? "locked" : selected_role, req->client_ip);
            pthread_mutex_unlock(&db->lock);
        } else {
            db_audit(db, 0, 0, "login_failed", "user", 0, "", selected_role, req->client_ip);
        }
        json_free(body);
        send_error(fd, 401, "Unauthorized", "Invalid credentials or role selection");
        return;
    }

    if (suspended) {
        db_audit(db, 0, uid, "login_suspended", "user", uid, "", role, req->client_ip);
        json_free(body);
        send_error(fd, 403, "Forbidden", "Account suspended by administrator");
        return;
    }

    if (failed_attempts > 0 || locked_until > 0) {
        pthread_mutex_lock(&db->lock);
        sqlite3_stmt *rstmt = NULL;
        if (sqlite3_prepare_v2(
                db->conn,
                "UPDATE users SET failed_login_attempts = 0, login_locked_until = 0 WHERE id = ?",
                -1, &rstmt, NULL) == SQLITE_OK) {
            sqlite3_bind_int64(rstmt, 1, uid);
            sqlite3_step(rstmt);
            sqlite3_finalize(rstmt);
        }
        pthread_mutex_unlock(&db->lock);
    }

    char cookie_hdr[512];
    char csrf_tok[TOKEN_HEX_LEN];
    if (create_session_cookie(db, uid, role, cookie_hdr, sizeof(cookie_hdr),
                              csrf_tok, sizeof(csrf_tok)) != 0) {
        json_free(body);
        send_error(fd, 500, "Internal Server Error", "Session creation failed");
        return;
    }

    db_audit(db, 0, uid, "login", "user", uid, "", role, req->client_ip);

    strbuf_t sb;
    sb_init(&sb, 512);
    sb_append_str(&sb, "{\"user\":");
    append_user_json(&sb, uid, name, email, phone, role, address, service_area, verified, rating);
    sb_append_str(&sb, ",\"csrf_token\":");
    sb_append_json_str(&sb, csrf_tok);
    sb_append_str(&sb, "}");

    if (sb.oom) {
        sb_free(&sb);
        json_free(body);
        send_error(fd, 500, "Internal Server Error", "OOM");
        return;
    }
    send_json_with_cookie(fd, 200, "OK", cookie_hdr, sb.data);
    sb_free(&sb);
    json_free(body);
}

void handle_logout(int fd, db_ctx_t *db, const http_req_t *req) {
    char token_hash[TOKEN_HEX_LEN];
    if (auth_sha256_hex(req->session_token, token_hash) == 0) {
        pthread_mutex_lock(&db->lock);
        sqlite3_stmt *stmt = NULL;
        if (sqlite3_prepare_v2(db->conn, "DELETE FROM sessions WHERE token_hash = ?", -1, &stmt, NULL) == SQLITE_OK) {
            sqlite3_bind_text(stmt, 1, token_hash, -1, SQLITE_STATIC);
            sqlite3_step(stmt);
            sqlite3_finalize(stmt);
        }
        db_audit(db, 1, req->user.user_id, "logout", "user", req->user.user_id, "", "", req->client_ip);
        pthread_mutex_unlock(&db->lock);
    }

    const char *use_https = getenv("EWASTE_HTTPS");
    int secure_flag = (use_https && strcmp(use_https, "1") == 0);
    char cookie_hdr[128];
    snprintf(cookie_hdr, sizeof(cookie_hdr),
             "ewaste_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0%s",
             secure_flag ? "; Secure" : "");
    send_json_with_cookie(fd, 200, "OK", cookie_hdr, "{\"logged_out\":true}");
}

void handle_change_password(int fd, db_ctx_t *db, const http_req_t *req) {
    json_value_t *body = json_parse(req->body);
    if (!body || body->type != JSON_OBJECT) {
        json_free(body);
        send_error(fd, 400, "Bad Request", "Invalid JSON payload");
        return;
    }

    const char *cur_pw = json_obj_get_str(body, "current_password");
    const char *new_pw = json_obj_get_str(body, "new_password");
    if (!cur_pw || !new_pw || strlen(new_pw) < 8 || strlen(new_pw) > 128) {
        json_free(body);
        send_error(fd, 400, "Bad Request", "current_password and new_password (8-128 chars) required");
        return;
    }

    char old_hash[HASH_HEX_LEN] = {0}, old_salt[SALT_HEX_LEN] = {0};
    int found = 0;
    pthread_mutex_lock(&db->lock);
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db->conn, "SELECT password_hash, password_salt FROM users WHERE id = ?",
                           -1, &stmt, NULL) == SQLITE_OK) {
        sqlite3_bind_int64(stmt, 1, req->user.user_id);
        if (sqlite3_step(stmt) == SQLITE_ROW) {
            safe_strncpy(old_hash, (const char *)sqlite3_column_text(stmt, 0), sizeof(old_hash));
            safe_strncpy(old_salt, (const char *)sqlite3_column_text(stmt, 1), sizeof(old_salt));
            found = 1;
        }
        sqlite3_finalize(stmt);
    }
    pthread_mutex_unlock(&db->lock);

    if (!found || !auth_verify_password(cur_pw, old_salt, old_hash)) {
        db_audit(db, 0, req->user.user_id, "change_password_failed", "user",
                 req->user.user_id, "", "", req->client_ip);
        json_free(body);
        send_error(fd, 401, "Unauthorized", "Current password is incorrect");
        return;
    }

    char new_salt[SALT_HEX_LEN], new_hash[HASH_HEX_LEN];
    if (auth_hash_password(new_pw, new_salt, new_hash) != 0) {
        json_free(body);
        send_error(fd, 500, "Internal Server Error", "Crypto failure");
        return;
    }
    json_free(body);

    char cur_tok_hash[TOKEN_HEX_LEN] = {0};
    char new_raw_tok[TOKEN_HEX_LEN] = {0};
    char new_tok_hash[TOKEN_HEX_LEN] = {0};
    char new_csrf[TOKEN_HEX_LEN] = {0};
    if (auth_sha256_hex(req->session_token, cur_tok_hash) != 0 ||
        auth_random_hex(new_raw_tok, TOKEN_BYTES) != 0 ||
        auth_sha256_hex(new_raw_tok, new_tok_hash) != 0 ||
        auth_random_hex(new_csrf, TOKEN_BYTES) != 0) {
        send_error(fd, 500, "Internal Server Error", "Crypto failure");
        return;
    }

    int64_t new_exp = now_epoch() + SESSION_TTL_SEC;
    int ok = 0;
    pthread_mutex_lock(&db->lock);
    if (sqlite3_exec(db->conn, "BEGIN IMMEDIATE", NULL, NULL, NULL) == SQLITE_OK) {
        sqlite3_stmt *ustmt = NULL;
        if (sqlite3_prepare_v2(
                db->conn,
                "UPDATE users SET password_hash = ?, password_salt = ?, "
                "failed_login_attempts = 0, login_locked_until = 0 WHERE id = ?",
                -1, &ustmt, NULL) == SQLITE_OK) {
            sqlite3_bind_text(ustmt, 1, new_hash, -1, SQLITE_STATIC);
            sqlite3_bind_text(ustmt, 2, new_salt, -1, SQLITE_STATIC);
            sqlite3_bind_int64(ustmt, 3, req->user.user_id);
            if (sqlite3_step(ustmt) == SQLITE_DONE) ok = 1;
            sqlite3_finalize(ustmt);
        }
        if (ok) {
            sqlite3_stmt *rstmt = NULL;
            if (sqlite3_prepare_v2(
                    db->conn,
                    "UPDATE sessions SET token_hash = ?, csrf_token = ?, expires_at = ? "
                    "WHERE user_id = ? AND token_hash = ?",
                    -1, &rstmt, NULL) == SQLITE_OK) {
                sqlite3_bind_text(rstmt, 1, new_tok_hash, -1, SQLITE_STATIC);
                sqlite3_bind_text(rstmt, 2, new_csrf, -1, SQLITE_STATIC);
                sqlite3_bind_int64(rstmt, 3, new_exp);
                sqlite3_bind_int64(rstmt, 4, req->user.user_id);
                sqlite3_bind_text(rstmt, 5, cur_tok_hash, -1, SQLITE_STATIC);
                if (sqlite3_step(rstmt) != SQLITE_DONE || sqlite3_changes(db->conn) != 1) ok = 0;
                sqlite3_finalize(rstmt);
            } else {
                ok = 0;
            }
        }
        if (ok) {
            sqlite3_stmt *sstmt = NULL;
            if (sqlite3_prepare_v2(
                    db->conn,
                    "DELETE FROM sessions WHERE user_id = ? AND token_hash != ?",
                    -1, &sstmt, NULL) == SQLITE_OK) {
                sqlite3_bind_int64(sstmt, 1, req->user.user_id);
                sqlite3_bind_text(sstmt, 2, new_tok_hash, -1, SQLITE_STATIC);
                if (sqlite3_step(sstmt) != SQLITE_DONE) ok = 0;
                sqlite3_finalize(sstmt);
            } else {
                ok = 0;
            }
        }
        if (ok) {
            db_audit(db, 1, req->user.user_id, "change_password", "user",
                     req->user.user_id, "", "", req->client_ip);
            sqlite3_exec(db->conn, "COMMIT", NULL, NULL, NULL);
        } else {
            sqlite3_exec(db->conn, "ROLLBACK", NULL, NULL, NULL);
        }
    }
    pthread_mutex_unlock(&db->lock);

    if (!ok) {
        send_error(fd, 500, "Internal Server Error", "Could not update password");
        return;
    }

    char cookie_hdr[512];
    build_session_cookie_hdr(new_raw_tok, cookie_hdr, sizeof(cookie_hdr));
    strbuf_t sb;
    sb_init(&sb, 192);
    sb_append_str(&sb, "{\"password_updated\":true,\"csrf_token\":");
    sb_append_json_str(&sb, new_csrf);
    sb_append_str(&sb, "}");
    if (sb.oom) {
        sb_free(&sb);
        send_error(fd, 500, "Internal Server Error", "OOM");
        return;
    }
    send_json_with_cookie(fd, 200, "OK", cookie_hdr, sb.data);
    sb_free(&sb);
}

void handle_me(int fd, db_ctx_t *db, const http_req_t *req) {
    int64_t balance = 0;
    int64_t reserved = 0;
    int64_t hold_until = 0;

    pthread_mutex_lock(&db->lock);
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(
            db->conn,
            "SELECT balance_paise, reserved_paise, hold_until FROM wallets WHERE user_id = ?",
            -1, &stmt, NULL) == SQLITE_OK) {
        sqlite3_bind_int64(stmt, 1, req->user.user_id);
        if (sqlite3_step(stmt) == SQLITE_ROW) {
            balance = sqlite3_column_int64(stmt, 0);
            reserved = sqlite3_column_int64(stmt, 1);
            hold_until = sqlite3_column_int64(stmt, 2);
        }
        sqlite3_finalize(stmt);
    }
    pthread_mutex_unlock(&db->lock);

    strbuf_t sb;
    sb_init(&sb, 512);
    sb_append_str(&sb, "{\"user\":");
    append_user_json(&sb, req->user.user_id, req->user.name, req->user.email,
                     req->user.phone, req->user.role, req->user.address,
                     req->user.service_area, req->user.verified, req->user.rating);
    sb_appendf(&sb, ",\"wallet\":{\"balance_paise\":%" PRId64 ",\"reserved_paise\":%" PRId64 ",\"hold_until\":%" PRId64 "}",
               balance, reserved, hold_until);
    sb_append_str(&sb, ",\"csrf_token\":");
    sb_append_json_str(&sb, req->user.csrf_token);
    sb_append_str(&sb, "}");

    if (sb.oom) {
        sb_free(&sb);
        send_error(fd, 500, "Internal Server Error", "OOM");
        return;
    }
    send_json(fd, 200, "OK", sb.data);
    sb_free(&sb);
}
