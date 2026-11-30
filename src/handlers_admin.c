#include "handlers.h"
#include "common.h"
#include "json.h"
#include <inttypes.h>
#include <stdio.h>
#include <string.h>

void handle_admin_overview(int fd, db_ctx_t *db, const http_req_t *req) {
    (void)req;
    int64_t total_users = 0, total_collectors = 0, total_pickups = 0;
    int64_t active_pickups = 0, completed_pickups = 0, settled_paise = 0;

    pthread_mutex_lock(&db->lock);
    sqlite3_stmt *stmt = NULL;

    if (sqlite3_prepare_v2(db->conn, "SELECT COUNT(*) FROM users WHERE role='user'", -1, &stmt, NULL) == SQLITE_OK) {
        if (sqlite3_step(stmt) == SQLITE_ROW) total_users = sqlite3_column_int64(stmt, 0);
        sqlite3_finalize(stmt);
    }
    if (sqlite3_prepare_v2(db->conn, "SELECT COUNT(*) FROM users WHERE role='collector'", -1, &stmt, NULL) == SQLITE_OK) {
        if (sqlite3_step(stmt) == SQLITE_ROW) total_collectors = sqlite3_column_int64(stmt, 0);
        sqlite3_finalize(stmt);
    }
    if (sqlite3_prepare_v2(db->conn, "SELECT COUNT(*) FROM pickup_requests", -1, &stmt, NULL) == SQLITE_OK) {
        if (sqlite3_step(stmt) == SQLITE_ROW) total_pickups = sqlite3_column_int64(stmt, 0);
        sqlite3_finalize(stmt);
    }
    if (sqlite3_prepare_v2(db->conn, "SELECT COUNT(*) FROM pickup_requests WHERE status IN ('requested','accepted','arrived','quoted')", -1, &stmt, NULL) == SQLITE_OK) {
        if (sqlite3_step(stmt) == SQLITE_ROW) active_pickups = sqlite3_column_int64(stmt, 0);
        sqlite3_finalize(stmt);
    }
    if (sqlite3_prepare_v2(db->conn, "SELECT COUNT(*) FROM pickup_requests WHERE status IN ('paid','completed')", -1, &stmt, NULL) == SQLITE_OK) {
        if (sqlite3_step(stmt) == SQLITE_ROW) completed_pickups = sqlite3_column_int64(stmt, 0);
        sqlite3_finalize(stmt);
    }
    if (sqlite3_prepare_v2(db->conn, "SELECT COALESCE(SUM(amount_paise), 0) FROM ledger_transactions WHERE type='pickup_payout'", -1, &stmt, NULL) == SQLITE_OK) {
        if (sqlite3_step(stmt) == SQLITE_ROW) settled_paise = sqlite3_column_int64(stmt, 0);
        sqlite3_finalize(stmt);
    }

    pthread_mutex_unlock(&db->lock);

    strbuf_t sb;
    sb_init(&sb, 256);
    sb_appendf(&sb,
               "{\"total_users\":%" PRId64 ",\"total_collectors\":%" PRId64 ","
               "\"total_pickups\":%" PRId64 ",\"active_pickups\":%" PRId64 ","
               "\"completed_pickups\":%" PRId64 ",\"settled_paise\":%" PRId64 "}",
               total_users, total_collectors, total_pickups,
               active_pickups, completed_pickups, settled_paise);
    if (sb.oom) {
        sb_free(&sb);
        send_error(fd, 500, "Internal Server Error", "OOM");
        return;
    }
    send_json(fd, 200, "OK", sb.data);
    sb_free(&sb);
}

void handle_admin_users(int fd, db_ctx_t *db, const http_req_t *req) {
    (void)req;
    strbuf_t sb;
    sb_init(&sb, 2048);
    sb_append_str(&sb, "{\"users\":[");

    pthread_mutex_lock(&db->lock);
    sqlite3_stmt *stmt = NULL;
    const char *sql =
        "SELECT u.id, u.name, u.email, u.phone, u.role, u.service_area, u.verified, u.rating, u.created_at, COALESCE(w.balance_paise, 0) "
        "FROM users u LEFT JOIN wallets w ON w.user_id = u.id ORDER BY u.id DESC LIMIT 200";
    if (sqlite3_prepare_v2(db->conn, sql, -1, &stmt, NULL) == SQLITE_OK) {
        int first = 1;
        while (sqlite3_step(stmt) == SQLITE_ROW) {
            if (!first) sb_append_str(&sb, ",");
            first = 0;
            sb_append_str(&sb, "{");
            sb_appendf(&sb, "\"id\":%" PRId64 ",", sqlite3_column_int64(stmt, 0));
            sb_append_str(&sb, "\"name\":"); sb_append_json_str(&sb, (const char *)sqlite3_column_text(stmt, 1)); sb_append_str(&sb, ",");
            sb_append_str(&sb, "\"email\":"); sb_append_json_str(&sb, (const char *)sqlite3_column_text(stmt, 2)); sb_append_str(&sb, ",");
            sb_append_str(&sb, "\"phone\":"); sb_append_json_str(&sb, (const char *)sqlite3_column_text(stmt, 3)); sb_append_str(&sb, ",");
            sb_append_str(&sb, "\"role\":"); sb_append_json_str(&sb, (const char *)sqlite3_column_text(stmt, 4)); sb_append_str(&sb, ",");
            sb_append_str(&sb, "\"service_area\":"); sb_append_json_str(&sb, (const char *)sqlite3_column_text(stmt, 5)); sb_append_str(&sb, ",");
            sb_appendf(&sb, "\"verified\":%s,", sqlite3_column_int(stmt, 6) ? "true" : "false");
            sb_appendf(&sb, "\"rating\":%.2f,", sqlite3_column_double(stmt, 7));
            sb_appendf(&sb, "\"created_at\":%" PRId64 ",", sqlite3_column_int64(stmt, 8));
            sb_appendf(&sb, "\"balance_paise\":%" PRId64 "}", sqlite3_column_int64(stmt, 9));
        }
        sqlite3_finalize(stmt);
    }
    pthread_mutex_unlock(&db->lock);

    sb_append_str(&sb, "]}");
    if (sb.oom) {
        sb_free(&sb);
        send_error(fd, 500, "Internal Server Error", "OOM");
        return;
    }
    send_json(fd, 200, "OK", sb.data);
    sb_free(&sb);
}

void handle_admin_verify_user(int fd, db_ctx_t *db, const http_req_t *req, int64_t target_id) {
    json_value_t *body = json_parse(req->body);
    int verified = 1;
    if (body && body->type == JSON_OBJECT) {
        int bval = 1;
        if (json_obj_get_bool(body, "verified", &bval)) verified = bval;
    }
    json_free(body);

    int found = 0;
    int is_admin_target = 0;
    int changed = 0;
    pthread_mutex_lock(&db->lock);
    if (sqlite3_exec(db->conn, "BEGIN IMMEDIATE", NULL, NULL, NULL) == SQLITE_OK) {
        sqlite3_stmt *qstmt = NULL;
        if (sqlite3_prepare_v2(db->conn, "SELECT role FROM users WHERE id = ?", -1, &qstmt, NULL) == SQLITE_OK) {
            sqlite3_bind_int64(qstmt, 1, target_id);
            if (sqlite3_step(qstmt) == SQLITE_ROW) {
                const char *r = (const char *)sqlite3_column_text(qstmt, 0);
                found = 1;
                if (r && strcmp(r, "admin") == 0) is_admin_target = 1;
            }
            sqlite3_finalize(qstmt);
        }
        if (found && !is_admin_target) {
            sqlite3_stmt *stmt = NULL;
            if (sqlite3_prepare_v2(
                    db->conn,
                    "UPDATE users SET verified = ?, suspended = ? WHERE id = ?",
                    -1, &stmt, NULL) == SQLITE_OK) {
                sqlite3_bind_int(stmt, 1, verified ? 1 : 0);
                sqlite3_bind_int(stmt, 2, verified ? 0 : 1);
                sqlite3_bind_int64(stmt, 3, target_id);
                if (sqlite3_step(stmt) == SQLITE_DONE) changed = sqlite3_changes(db->conn);
                sqlite3_finalize(stmt);
            }
            if (changed == 1 && !verified) {
                sqlite3_stmt *sstmt = NULL;
                if (sqlite3_prepare_v2(db->conn, "DELETE FROM sessions WHERE user_id = ?", -1, &sstmt, NULL) == SQLITE_OK) {
                    sqlite3_bind_int64(sstmt, 1, target_id);
                    sqlite3_step(sstmt);
                    sqlite3_finalize(sstmt);
                }
            }
            if (changed == 1) {
                db_audit(db, 1, req->user.user_id, "admin_set_verified", "user",
                         target_id, "", verified ? "verified" : "suspended", req->client_ip);
            }
        }
        sqlite3_exec(db->conn, "COMMIT", NULL, NULL, NULL);
    }
    pthread_mutex_unlock(&db->lock);

    if (!found) {
        send_error(fd, 404, "Not Found", "User not found");
        return;
    }
    if (is_admin_target) {
        send_error(fd, 403, "Forbidden", "Cannot modify verification of admin accounts");
        return;
    }
    if (changed != 1) {
        send_error(fd, 500, "Internal Server Error", "Could not update user");
        return;
    }
    send_json(fd, 200, "OK", verified ? "{\"verified\":true}" : "{\"verified\":false}");
}

void handle_admin_pickups(int fd, db_ctx_t *db, const http_req_t *req) {
    handle_list_pickups(fd, db, req);
}

void handle_admin_audit(int fd, db_ctx_t *db, const http_req_t *req) {
    (void)req;
    strbuf_t sb;
    sb_init(&sb, 2048);
    sb_append_str(&sb, "{\"audit\":[");

    pthread_mutex_lock(&db->lock);
    sqlite3_stmt *stmt = NULL;
    const char *sql =
        "SELECT id, user_id, action, entity_type, entity_id, from_status, to_status, ip, timestamp "
        "FROM audit_log ORDER BY id DESC LIMIT 100";
    if (sqlite3_prepare_v2(db->conn, sql, -1, &stmt, NULL) == SQLITE_OK) {
        int first = 1;
        while (sqlite3_step(stmt) == SQLITE_ROW) {
            if (!first) sb_append_str(&sb, ",");
            first = 0;
            sb_append_str(&sb, "{");
            sb_appendf(&sb, "\"id\":%" PRId64 ",", sqlite3_column_int64(stmt, 0));
            if (sqlite3_column_type(stmt, 1) == SQLITE_NULL) {
                sb_append_str(&sb, "\"user_id\":null,");
            } else {
                sb_appendf(&sb, "\"user_id\":%" PRId64 ",", sqlite3_column_int64(stmt, 1));
            }
            sb_append_str(&sb, "\"action\":"); sb_append_json_str(&sb, (const char *)sqlite3_column_text(stmt, 2)); sb_append_str(&sb, ",");
            sb_append_str(&sb, "\"entity_type\":"); sb_append_json_str(&sb, (const char *)sqlite3_column_text(stmt, 3)); sb_append_str(&sb, ",");
            sb_appendf(&sb, "\"entity_id\":%" PRId64 ",", sqlite3_column_int64(stmt, 4));
            sb_append_str(&sb, "\"from_status\":"); sb_append_json_str(&sb, (const char *)sqlite3_column_text(stmt, 5)); sb_append_str(&sb, ",");
            sb_append_str(&sb, "\"to_status\":"); sb_append_json_str(&sb, (const char *)sqlite3_column_text(stmt, 6)); sb_append_str(&sb, ",");
            sb_append_str(&sb, "\"ip\":"); sb_append_json_str(&sb, (const char *)sqlite3_column_text(stmt, 7)); sb_append_str(&sb, ",");
            sb_appendf(&sb, "\"timestamp\":%" PRId64 "}", sqlite3_column_int64(stmt, 8));
        }
        sqlite3_finalize(stmt);
    }
    pthread_mutex_unlock(&db->lock);

    sb_append_str(&sb, "]}");
    if (sb.oom) {
        sb_free(&sb);
        send_error(fd, 500, "Internal Server Error", "OOM");
        return;
    }
    send_json(fd, 200, "OK", sb.data);
    sb_free(&sb);
}

void handle_admin_update_rate(int fd, db_ctx_t *db, const http_req_t *req) {
    json_value_t *body = json_parse(req->body);
    if (!body || body->type != JSON_OBJECT) {
        json_free(body);
        send_error(fd, 400, "Bad Request", "Invalid JSON payload");
        return;
    }

    const char *category = json_obj_get_str(body, "category");
    int64_t rate = 0, min_p = 0, max_p = 0;
    if (!category ||
        !json_obj_get_int64(body, "rate_per_kg_paise", &rate) ||
        !json_obj_get_int64(body, "min_payout_paise", &min_p) ||
        !json_obj_get_int64(body, "max_payout_paise", &max_p) ||
        rate <= 0 || rate > 100000000 ||
        min_p < 0 || max_p < min_p || max_p > 100000000) {
        json_free(body);
        send_error(fd, 400, "Bad Request", "Valid category and rates (up to Rs 10,00,000) required");
        return;
    }

    char cat_copy[64];
    safe_strncpy(cat_copy, category, sizeof(cat_copy));
    json_free(body);

    int changed = 0;
    pthread_mutex_lock(&db->lock);
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(
            db->conn,
            "UPDATE ewaste_rates SET rate_per_kg_paise = ?, min_payout_paise = ?, max_payout_paise = ? "
            "WHERE category = ?",
            -1, &stmt, NULL) == SQLITE_OK) {
        sqlite3_bind_int64(stmt, 1, rate);
        sqlite3_bind_int64(stmt, 2, min_p);
        sqlite3_bind_int64(stmt, 3, max_p);
        sqlite3_bind_text(stmt, 4, cat_copy, -1, SQLITE_STATIC);
        if (sqlite3_step(stmt) == SQLITE_DONE) changed = sqlite3_changes(db->conn);
        sqlite3_finalize(stmt);
    }
    if (changed == 1) {
        db_audit(db, 1, req->user.user_id, "update_rate", "rate", 0, "", cat_copy, req->client_ip);
    }
    pthread_mutex_unlock(&db->lock);

    if (changed != 1) {
        send_error(fd, 404, "Not Found", "Category not found");
        return;
    }
    send_json(fd, 200, "OK", "{\"updated\":true}");
}
