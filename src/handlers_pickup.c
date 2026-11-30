#include "handlers.h"
#include "common.h"
#include "json.h"
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

static void append_pickup_row(strbuf_t *sb, sqlite3_stmt *stmt, int redact_for_open_feed) {
    int64_t id = sqlite3_column_int64(stmt, 0);
    int64_t household_id = sqlite3_column_int64(stmt, 1);
    int64_t collector_id = sqlite3_column_type(stmt, 2) == SQLITE_NULL ? 0 : sqlite3_column_int64(stmt, 2);
    const char *category = (const char *)sqlite3_column_text(stmt, 3);
    double est_kg = sqlite3_column_double(stmt, 4);
    double act_kg = sqlite3_column_double(stmt, 5);
    int64_t quoted_paise = sqlite3_column_int64(stmt, 6);
    const char *address = (const char *)sqlite3_column_text(stmt, 7);
    double lat = sqlite3_column_double(stmt, 8);
    double lon = sqlite3_column_double(stmt, 9);
    const char *notes = (const char *)sqlite3_column_text(stmt, 10);
    const char *status = (const char *)sqlite3_column_text(stmt, 11);
    int has_rating = (sqlite3_column_type(stmt, 12) != SQLITE_NULL);
    int collector_rating = has_rating ? sqlite3_column_int(stmt, 12) : 0;
    int64_t created_at = sqlite3_column_int64(stmt, 13);
    int64_t updated_at = sqlite3_column_int64(stmt, 14);
    const char *hh_name = (const char *)sqlite3_column_text(stmt, 15);
    const char *hh_phone = (const char *)sqlite3_column_text(stmt, 16);
    const char *col_name = (const char *)sqlite3_column_text(stmt, 17);
    double col_rating = sqlite3_column_double(stmt, 18);

    sb_append_str(sb, "{");
    sb_appendf(sb, "\"id\":%" PRId64 ",", id);
    sb_appendf(sb, "\"household_id\":%" PRId64 ",", household_id);
    if (collector_id > 0) sb_appendf(sb, "\"collector_id\":%" PRId64 ",", collector_id);
    else sb_append_str(sb, "\"collector_id\":null,");

    sb_append_str(sb, "\"category\":"); sb_append_json_str(sb, category); sb_append_str(sb, ",");
    sb_appendf(sb, "\"estimated_weight_kg\":%.2f,", est_kg);
    sb_appendf(sb, "\"actual_weight_kg\":%.2f,", act_kg);
    sb_appendf(sb, "\"quoted_amount_paise\":%" PRId64 ",", quoted_paise);
    sb_append_str(sb, "\"pickup_address\":");
    sb_append_json_str(sb, redact_for_open_feed ? "Hidden until job accepted" : address);
    sb_append_str(sb, ",");
    double out_lat = redact_for_open_feed ? (round(lat * 100.0) / 100.0) : lat;
    double out_lon = redact_for_open_feed ? (round(lon * 100.0) / 100.0) : lon;
    sb_appendf(sb, "\"pickup_lat\":%.6f,\"pickup_lon\":%.6f,", out_lat, out_lon);
    sb_append_str(sb, "\"notes\":"); sb_append_json_str(sb, notes); sb_append_str(sb, ",");
    sb_append_str(sb, "\"status\":"); sb_append_json_str(sb, status); sb_append_str(sb, ",");

    if (has_rating) sb_appendf(sb, "\"collector_rating\":%d,", collector_rating);
    else sb_append_str(sb, "\"collector_rating\":null,");

    sb_appendf(sb, "\"created_at\":%" PRId64 ",\"updated_at\":%" PRId64 ",", created_at, updated_at);
    sb_append_str(sb, "\"household_name\":");
    sb_append_json_str(sb, redact_for_open_feed ? "Verified Household" : hh_name);
    sb_append_str(sb, ",");
    sb_append_str(sb, "\"household_phone\":");
    sb_append_json_str(sb, redact_for_open_feed ? "" : hh_phone);
    sb_append_str(sb, ",");
    sb_append_str(sb, "\"collector_name\":");
    sb_append_json_str(sb, col_name ? col_name : "");
    sb_appendf(sb, ",\"collector_avg_rating\":%.2f", col_name ? col_rating : 0.0);
    sb_append_str(sb, "}");
}

void handle_create_pickup(int fd, db_ctx_t *db, const http_req_t *req) {
    if (strcmp(req->user.role, "user") != 0) {
        send_error(fd, 403, "Forbidden", "Only household users can request pickups");
        return;
    }
    if (!req->user.verified) {
        send_error(fd, 403, "Forbidden", "Verify your account before creating pickup requests");
        return;
    }

    json_value_t *body = json_parse(req->body);
    if (!body || body->type != JSON_OBJECT) {
        json_free(body);
        send_error(fd, 400, "Bad Request", "Invalid JSON payload");
        return;
    }

    const char *category = json_obj_get_str(body, "category");
    const char *address = json_obj_get_str(body, "pickup_address");
    const char *notes = json_obj_get_str(body, "notes");
    double est_kg = 0.0;
    double lat = 0.0;
    double lon = 0.0;

    size_t addr_nonspace = 0;
    if (address) {
        for (const char *p = address; *p; p++) {
            if (*p != ' ' && *p != '\t') addr_nonspace++;
        }
    }
    if (!category || !address || strlen(address) < 5 || strlen(address) > 240 || addr_nonspace < 5) {
        json_free(body);
        send_error(fd, 400, "Bad Request", "Valid category and pickup_address (5-240 chars) required");
        return;
    }
    if (!json_obj_get_double(body, "estimated_weight_kg", &est_kg) || est_kg < 0.1 || est_kg > 500.0) {
        json_free(body);
        send_error(fd, 400, "Bad Request", "Estimated weight must be between 0.1 and 500 kg");
        return;
    }
    if (!json_obj_get_double(body, "pickup_lat", &lat) ||
        !json_obj_get_double(body, "pickup_lon", &lon) ||
        !is_valid_geo(lat, lon)) {
        json_free(body);
        send_error(fd, 400, "Bad Request", "Pickup coordinates outside supported service area (lat 6..38, lon 68..98)");
        return;
    }
    if (notes && strlen(notes) > 300) {
        json_free(body);
        send_error(fd, 400, "Bad Request", "Notes must be under 300 characters");
        return;
    }

    pthread_mutex_lock(&db->lock);

    /* Validate category against ewaste_rates */
    int cat_ok = 0;
    sqlite3_stmt *rstmt = NULL;
    if (sqlite3_prepare_v2(db->conn, "SELECT 1 FROM ewaste_rates WHERE category = ?", -1, &rstmt, NULL) == SQLITE_OK) {
        sqlite3_bind_text(rstmt, 1, category, -1, SQLITE_TRANSIENT);
        if (sqlite3_step(rstmt) == SQLITE_ROW) cat_ok = 1;
        sqlite3_finalize(rstmt);
    }
    if (!cat_ok) {
        pthread_mutex_unlock(&db->lock);
        json_free(body);
        send_error(fd, 400, "Bad Request", "Unsupported e-waste category");
        return;
    }

    /* Rate-limit active open pickups per household */
    int open_count = 0;
    sqlite3_stmt *cstmt = NULL;
    if (sqlite3_prepare_v2(
            db->conn,
            "SELECT COUNT(*) FROM pickup_requests "
            "WHERE household_id = ? AND status IN ('requested','accepted','arrived','quoted')",
            -1, &cstmt, NULL) == SQLITE_OK) {
        sqlite3_bind_int64(cstmt, 1, req->user.user_id);
        if (sqlite3_step(cstmt) == SQLITE_ROW) open_count = sqlite3_column_int(cstmt, 0);
        sqlite3_finalize(cstmt);
    }
    if (open_count >= MAX_OPEN_PICKUPS_PER_USER) {
        pthread_mutex_unlock(&db->lock);
        json_free(body);
        send_error(fd, 429, "Too Many Requests", "Maximum 5 active pickups allowed per household");
        return;
    }

    int64_t now = now_epoch();
    int64_t new_id = 0;
    sqlite3_stmt *istmt = NULL;
    const char *isql =
        "INSERT INTO pickup_requests "
        "(household_id, category, estimated_weight_kg, pickup_address, pickup_lat, pickup_lon, notes, status, created_at, updated_at) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, 'requested', ?, ?)";
    if (sqlite3_prepare_v2(db->conn, isql, -1, &istmt, NULL) == SQLITE_OK) {
        sqlite3_bind_int64(istmt, 1, req->user.user_id);
        sqlite3_bind_text(istmt, 2, category, -1, SQLITE_TRANSIENT);
        sqlite3_bind_double(istmt, 3, est_kg);
        sqlite3_bind_text(istmt, 4, address, -1, SQLITE_TRANSIENT);
        sqlite3_bind_double(istmt, 5, lat);
        sqlite3_bind_double(istmt, 6, lon);
        sqlite3_bind_text(istmt, 7, notes ? notes : "", -1, SQLITE_TRANSIENT);
        sqlite3_bind_int64(istmt, 8, now);
        sqlite3_bind_int64(istmt, 9, now);
        if (sqlite3_step(istmt) == SQLITE_DONE) {
            new_id = sqlite3_last_insert_rowid(db->conn);
        }
        sqlite3_finalize(istmt);
    }

    if (new_id > 0) {
        db_audit(db, 1, req->user.user_id, "create_pickup", "pickup",
                 new_id, "", "requested", req->client_ip);
    }
    pthread_mutex_unlock(&db->lock);
    json_free(body);

    if (new_id <= 0) {
        send_error(fd, 500, "Internal Server Error", "Failed to create pickup");
        return;
    }

    strbuf_t sb;
    sb_init(&sb, 128);
    sb_appendf(&sb, "{\"id\":%" PRId64 ",\"status\":\"requested\"}", new_id);
    if (sb.oom) {
        sb_free(&sb);
        send_error(fd, 500, "Internal Server Error", "OOM");
        return;
    }
    send_json(fd, 201, "Created", sb.data);
    sb_free(&sb);
}

void handle_list_pickups(int fd, db_ctx_t *db, const http_req_t *req) {
    char feed[32] = {0};
    get_query_param(req->query, "feed", feed, sizeof(feed));

    int is_open_feed = (strcmp(req->user.role, "collector") == 0 && strcmp(feed, "open") == 0);
    int is_admin = (strcmp(req->user.role, "admin") == 0);

    const char *base_select =
        "SELECT p.id, p.household_id, p.collector_id, p.category, p.estimated_weight_kg, "
        "       p.actual_weight_kg, p.quoted_amount_paise, p.pickup_address, p.pickup_lat, p.pickup_lon, "
        "       p.notes, p.status, p.collector_rating, p.created_at, p.updated_at, "
        "       hu.name, hu.phone, cu.name, COALESCE(cu.rating, 5.0) "
        "FROM pickup_requests p "
        "JOIN users hu ON hu.id = p.household_id "
        "LEFT JOIN users cu ON cu.id = p.collector_id ";

    char sql[1024];
    if (is_admin) {
        snprintf(sql, sizeof(sql), "%s ORDER BY p.id DESC LIMIT 200", base_select);
    } else if (is_open_feed) {
        snprintf(sql, sizeof(sql), "%s WHERE p.status = 'requested' AND p.collector_id IS NULL ORDER BY p.id DESC LIMIT 100", base_select);
    } else if (strcmp(req->user.role, "collector") == 0) {
        snprintf(sql, sizeof(sql), "%s WHERE p.collector_id = ? ORDER BY p.updated_at DESC LIMIT 100", base_select);
    } else {
        snprintf(sql, sizeof(sql), "%s WHERE p.household_id = ? ORDER BY p.id DESC LIMIT 100", base_select);
    }

    strbuf_t sb;
    sb_init(&sb, 2048);
    sb_append_str(&sb, "{\"pickups\":[");

    pthread_mutex_lock(&db->lock);
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db->conn, sql, -1, &stmt, NULL) == SQLITE_OK) {
        if (!is_admin && !is_open_feed) {
            sqlite3_bind_int64(stmt, 1, req->user.user_id);
        }
        int first = 1;
        while (sqlite3_step(stmt) == SQLITE_ROW) {
            if (!first) sb_append_str(&sb, ",");
            first = 0;
            append_pickup_row(&sb, stmt, is_open_feed);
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

void handle_accept_pickup(int fd, db_ctx_t *db, const http_req_t *req, int64_t pickup_id) {
    if (strcmp(req->user.role, "collector") != 0) {
        send_error(fd, 403, "Forbidden", "Only collectors can accept pickups");
        return;
    }
    if (!req->user.verified) {
        send_error(fd, 403, "Forbidden", "Verify your collector account before accepting pickups");
        return;
    }

    int changed = 0;
    int cap_hit = 0;
    pthread_mutex_lock(&db->lock);

    int active_jobs = 0;
    sqlite3_stmt *cstmt = NULL;
    if (sqlite3_prepare_v2(
            db->conn,
            "SELECT COUNT(*) FROM pickup_requests "
            "WHERE collector_id = ? AND status IN ('accepted','arrived','quoted')",
            -1, &cstmt, NULL) == SQLITE_OK) {
        sqlite3_bind_int64(cstmt, 1, req->user.user_id);
        if (sqlite3_step(cstmt) == SQLITE_ROW) active_jobs = sqlite3_column_int(cstmt, 0);
        sqlite3_finalize(cstmt);
    }

    if (active_jobs >= MAX_ACTIVE_JOBS_PER_COLLECTOR) {
        cap_hit = 1;
    } else {
        sqlite3_stmt *stmt = NULL;
        const char *sql =
            "UPDATE pickup_requests SET collector_id = ?, status = 'accepted', updated_at = ? "
            "WHERE id = ? AND status = 'requested' AND collector_id IS NULL";
        if (sqlite3_prepare_v2(db->conn, sql, -1, &stmt, NULL) == SQLITE_OK) {
            sqlite3_bind_int64(stmt, 1, req->user.user_id);
            sqlite3_bind_int64(stmt, 2, now_epoch());
            sqlite3_bind_int64(stmt, 3, pickup_id);
            if (sqlite3_step(stmt) == SQLITE_DONE) {
                changed = sqlite3_changes(db->conn);
            }
            sqlite3_finalize(stmt);
        }
        if (changed == 1) {
            db_audit(db, 1, req->user.user_id, "accept_pickup", "pickup",
                     pickup_id, "requested", "accepted", req->client_ip);
        }
    }
    pthread_mutex_unlock(&db->lock);

    if (cap_hit) {
        send_error(fd, 429, "Too Many Requests", "Maximum 5 active accepted jobs allowed per collector");
        return;
    }
    if (changed != 1) {
        send_error(fd, 409, "Conflict", "Pickup is no longer available to accept");
        return;
    }
    send_json(fd, 200, "OK", "{\"status\":\"accepted\"}");
}

void handle_arrive_pickup(int fd, db_ctx_t *db, const http_req_t *req, int64_t pickup_id) {
    if (strcmp(req->user.role, "collector") != 0) {
        send_error(fd, 403, "Forbidden", "Collector role required");
        return;
    }
    if (!req->user.verified) {
        send_error(fd, 403, "Forbidden", "Account must be verified");
        return;
    }

    int changed = 0;
    pthread_mutex_lock(&db->lock);
    sqlite3_stmt *stmt = NULL;
    const char *sql =
        "UPDATE pickup_requests SET status = 'arrived', updated_at = ? "
        "WHERE id = ? AND collector_id = ? AND status = 'accepted'";
    if (sqlite3_prepare_v2(db->conn, sql, -1, &stmt, NULL) == SQLITE_OK) {
        sqlite3_bind_int64(stmt, 1, now_epoch());
        sqlite3_bind_int64(stmt, 2, pickup_id);
        sqlite3_bind_int64(stmt, 3, req->user.user_id);
        if (sqlite3_step(stmt) == SQLITE_DONE) {
            changed = sqlite3_changes(db->conn);
        }
        sqlite3_finalize(stmt);
    }
    if (changed == 1) {
        db_audit(db, 1, req->user.user_id, "arrive_pickup", "pickup",
                 pickup_id, "accepted", "arrived", req->client_ip);
    }
    pthread_mutex_unlock(&db->lock);

    if (changed != 1) {
        send_error(fd, 409, "Conflict", "Pickup must be in 'accepted' status and assigned to you");
        return;
    }
    send_json(fd, 200, "OK", "{\"status\":\"arrived\"}");
}

void handle_cancel_pickup(int fd, db_ctx_t *db, const http_req_t *req, int64_t pickup_id) {
    if (!req->user.verified) {
        send_error(fd, 403, "Forbidden", "Account must be verified");
        return;
    }
    int changed = 0;
    const char *new_status = "cancelled";

    pthread_mutex_lock(&db->lock);
    sqlite3_stmt *stmt = NULL;
    if (strcmp(req->user.role, "user") == 0) {
        const char *sql =
            "UPDATE pickup_requests SET status = 'cancelled', updated_at = ? "
            "WHERE id = ? AND household_id = ? AND status IN ('requested','accepted','arrived')";
        if (sqlite3_prepare_v2(db->conn, sql, -1, &stmt, NULL) == SQLITE_OK) {
            sqlite3_bind_int64(stmt, 1, now_epoch());
            sqlite3_bind_int64(stmt, 2, pickup_id);
            sqlite3_bind_int64(stmt, 3, req->user.user_id);
            if (sqlite3_step(stmt) == SQLITE_DONE) changed = sqlite3_changes(db->conn);
            sqlite3_finalize(stmt);
        }
    } else if (strcmp(req->user.role, "collector") == 0) {
        new_status = "requested";
        const char *sql =
            "UPDATE pickup_requests SET collector_id = NULL, status = 'requested', updated_at = ? "
            "WHERE id = ? AND collector_id = ? AND status IN ('accepted','arrived')";
        if (sqlite3_prepare_v2(db->conn, sql, -1, &stmt, NULL) == SQLITE_OK) {
            sqlite3_bind_int64(stmt, 1, now_epoch());
            sqlite3_bind_int64(stmt, 2, pickup_id);
            sqlite3_bind_int64(stmt, 3, req->user.user_id);
            if (sqlite3_step(stmt) == SQLITE_DONE) changed = sqlite3_changes(db->conn);
            sqlite3_finalize(stmt);
        }
    }

    if (changed == 1) {
        db_audit(db, 1, req->user.user_id, "cancel_or_release_pickup", "pickup",
                 pickup_id, "", new_status, req->client_ip);
    }
    pthread_mutex_unlock(&db->lock);

    if (changed != 1) {
        send_error(fd, 409, "Conflict", "Cannot cancel pickup in its current state");
        return;
    }
    strbuf_t sb;
    sb_init(&sb, 64);
    sb_appendf(&sb, "{\"status\":\"%s\"}", new_status);
    send_json(fd, 200, "OK", sb.data);
    sb_free(&sb);
}

void handle_complete_pickup(int fd, db_ctx_t *db, const http_req_t *req, int64_t pickup_id) {
    if (strcmp(req->user.role, "collector") != 0) {
        send_error(fd, 403, "Forbidden", "Collector role required");
        return;
    }
    if (!req->user.verified) {
        send_error(fd, 403, "Forbidden", "Account must be verified");
        return;
    }

    int changed = 0;
    pthread_mutex_lock(&db->lock);
    sqlite3_stmt *stmt = NULL;
    const char *sql =
        "UPDATE pickup_requests SET status = 'completed', updated_at = ? "
        "WHERE id = ? AND collector_id = ? AND status = 'paid'";
    if (sqlite3_prepare_v2(db->conn, sql, -1, &stmt, NULL) == SQLITE_OK) {
        sqlite3_bind_int64(stmt, 1, now_epoch());
        sqlite3_bind_int64(stmt, 2, pickup_id);
        sqlite3_bind_int64(stmt, 3, req->user.user_id);
        if (sqlite3_step(stmt) == SQLITE_DONE) changed = sqlite3_changes(db->conn);
        sqlite3_finalize(stmt);
    }
    if (changed == 1) {
        db_audit(db, 1, req->user.user_id, "complete_pickup", "pickup",
                 pickup_id, "paid", "completed", req->client_ip);
    }
    pthread_mutex_unlock(&db->lock);

    if (changed != 1) {
        send_error(fd, 409, "Conflict", "Pickup must be paid before marking completed");
        return;
    }
    send_json(fd, 200, "OK", "{\"status\":\"completed\"}");
}

void handle_rate_pickup(int fd, db_ctx_t *db, const http_req_t *req, int64_t pickup_id) {
    if (strcmp(req->user.role, "user") != 0) {
        send_error(fd, 403, "Forbidden", "Household user required");
        return;
    }
    if (!req->user.verified) {
        send_error(fd, 403, "Forbidden", "Account must be verified");
        return;
    }

    json_value_t *body = json_parse(req->body);
    int64_t rating = 0;
    if (!body || !json_obj_get_int64(body, "rating", &rating) || rating < 1 || rating > 5) {
        json_free(body);
        send_error(fd, 400, "Bad Request", "Rating must be integer 1 to 5");
        return;
    }
    json_free(body);

    int ok = 0;
    pthread_mutex_lock(&db->lock);
    if (sqlite3_exec(db->conn, "BEGIN IMMEDIATE", NULL, NULL, NULL) == SQLITE_OK) {
        int64_t collector_id = 0;
        sqlite3_stmt *qstmt = NULL;
        if (sqlite3_prepare_v2(
                db->conn,
                "SELECT collector_id FROM pickup_requests "
                "WHERE id = ? AND household_id = ? AND status IN ('paid','completed') "
                "AND collector_rating IS NULL AND collector_id IS NOT NULL",
                -1, &qstmt, NULL) == SQLITE_OK) {
            sqlite3_bind_int64(qstmt, 1, pickup_id);
            sqlite3_bind_int64(qstmt, 2, req->user.user_id);
            if (sqlite3_step(qstmt) == SQLITE_ROW) {
                collector_id = sqlite3_column_int64(qstmt, 0);
            }
            sqlite3_finalize(qstmt);
        }

        if (collector_id > 0) {
            sqlite3_stmt *ustmt = NULL;
            if (sqlite3_prepare_v2(
                    db->conn,
                    "UPDATE pickup_requests SET collector_rating = ?, updated_at = ? WHERE id = ?",
                    -1, &ustmt, NULL) == SQLITE_OK) {
                sqlite3_bind_int64(ustmt, 1, rating);
                sqlite3_bind_int64(ustmt, 2, now_epoch());
                sqlite3_bind_int64(ustmt, 3, pickup_id);
                if (sqlite3_step(ustmt) == SQLITE_DONE) ok = 1;
                sqlite3_finalize(ustmt);
            }
            if (ok) {
                sqlite3_stmt *cstmt = NULL;
                if (sqlite3_prepare_v2(
                        db->conn,
                        "UPDATE users SET rating = ((rating * rating_count) + ?) / (rating_count + 1), "
                        "rating_count = rating_count + 1 WHERE id = ?",
                        -1, &cstmt, NULL) == SQLITE_OK) {
                    sqlite3_bind_double(cstmt, 1, (double)rating);
                    sqlite3_bind_int64(cstmt, 2, collector_id);
                    if (sqlite3_step(cstmt) != SQLITE_DONE) ok = 0;
                    sqlite3_finalize(cstmt);
                } else {
                    ok = 0;
                }
            }
        }

        if (ok) {
            db_audit(db, 1, req->user.user_id, "rate_collector", "pickup",
                     pickup_id, "", "", req->client_ip);
            sqlite3_exec(db->conn, "COMMIT", NULL, NULL, NULL);
        } else {
            sqlite3_exec(db->conn, "ROLLBACK", NULL, NULL, NULL);
        }
    }
    pthread_mutex_unlock(&db->lock);

    if (!ok) {
        send_error(fd, 409, "Conflict", "Cannot rate this pickup");
        return;
    }
    send_json(fd, 200, "OK", "{\"rated\":true}");
}
