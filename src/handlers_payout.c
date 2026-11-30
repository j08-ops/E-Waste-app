#include "handlers.h"
#include "common.h"
#include "json.h"
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void handle_list_rates(int fd, db_ctx_t *db, const http_req_t *req) {
    (void)req;
    strbuf_t sb;
    sb_init(&sb, 1024);
    sb_append_str(&sb, "{\"rates\":[");

    pthread_mutex_lock(&db->lock);
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(
            db->conn,
            "SELECT id, category, rate_per_kg_paise, min_payout_paise, max_payout_paise FROM ewaste_rates ORDER BY id",
            -1, &stmt, NULL) == SQLITE_OK) {
        int first = 1;
        while (sqlite3_step(stmt) == SQLITE_ROW) {
            if (!first) sb_append_str(&sb, ",");
            first = 0;
            sb_append_str(&sb, "{");
            sb_appendf(&sb, "\"id\":%" PRId64 ",", sqlite3_column_int64(stmt, 0));
            sb_append_str(&sb, "\"category\":");
            sb_append_json_str(&sb, (const char *)sqlite3_column_text(stmt, 1));
            sb_appendf(&sb, ",\"rate_per_kg_paise\":%" PRId64 ",", sqlite3_column_int64(stmt, 2));
            sb_appendf(&sb, "\"min_payout_paise\":%" PRId64 ",", sqlite3_column_int64(stmt, 3));
            sb_appendf(&sb, "\"max_payout_paise\":%" PRId64 "}", sqlite3_column_int64(stmt, 4));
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

void handle_quote_pickup(int fd, db_ctx_t *db, const http_req_t *req, int64_t pickup_id) {
    if (strcmp(req->user.role, "collector") != 0) {
        send_error(fd, 403, "Forbidden", "Only collectors can submit quotes");
        return;
    }
    if (!req->user.verified) {
        send_error(fd, 403, "Forbidden", "Account must be verified");
        return;
    }

    json_value_t *body = json_parse(req->body);
    if (!body || body->type != JSON_OBJECT) {
        json_free(body);
        send_error(fd, 400, "Bad Request", "Invalid JSON payload");
        return;
    }

    double actual_kg = 0.0;
    if (!json_obj_get_double(body, "actual_weight_kg", &actual_kg) || actual_kg < 0.05 || actual_kg > 1000.0) {
        json_free(body);
        send_error(fd, 400, "Bad Request", "actual_weight_kg must be between 0.05 and 1000");
        return;
    }

    int64_t custom_quote = 0;
    int has_custom = 0;
    if (json_obj_get(body, "quoted_amount_paise") != NULL) {
        if (!json_obj_get_int64(body, "quoted_amount_paise", &custom_quote) || custom_quote <= 0) {
            json_free(body);
            send_error(fd, 400, "Bad Request", "quoted_amount_paise must be a positive integer");
            return;
        }
        has_custom = 1;
    }
    json_free(body);

    int err_code = 0;
    const char *err_msg = NULL;
    int64_t final_quote = 0;

    pthread_mutex_lock(&db->lock);
    if (sqlite3_exec(db->conn, "BEGIN IMMEDIATE", NULL, NULL, NULL) != SQLITE_OK) {
        pthread_mutex_unlock(&db->lock);
        send_error(fd, 500, "Internal Server Error", "Database lock failed");
        return;
    }

    int64_t rate_paise = 0, min_p = 0, max_p = 0;
    int64_t col_balance = 0, col_reserved = 0;
    int rejections = 0;
    int pickup_ok = 0;

    sqlite3_stmt *pstmt = NULL;
    if (sqlite3_prepare_v2(
            db->conn,
            "SELECT p.quote_rejections, r.rate_per_kg_paise, r.min_payout_paise, r.max_payout_paise, "
            "       w.balance_paise, w.reserved_paise "
            "FROM pickup_requests p "
            "JOIN ewaste_rates r ON r.category = p.category "
            "JOIN wallets w ON w.user_id = p.collector_id "
            "WHERE p.id = ? AND p.collector_id = ? AND p.status = 'arrived'",
            -1, &pstmt, NULL) == SQLITE_OK) {
        sqlite3_bind_int64(pstmt, 1, pickup_id);
        sqlite3_bind_int64(pstmt, 2, req->user.user_id);
        if (sqlite3_step(pstmt) == SQLITE_ROW) {
            rejections = sqlite3_column_int(pstmt, 0);
            rate_paise = sqlite3_column_int64(pstmt, 1);
            min_p = sqlite3_column_int64(pstmt, 2);
            max_p = sqlite3_column_int64(pstmt, 3);
            col_balance = sqlite3_column_int64(pstmt, 4);
            col_reserved = sqlite3_column_int64(pstmt, 5);
            pickup_ok = 1;
        }
        sqlite3_finalize(pstmt);
    }

    if (!pickup_ok) {
        err_code = 409;
        err_msg = "Pickup must be in 'arrived' status and assigned to you";
    } else if (rejections >= MAX_QUOTE_REJECTIONS) {
        err_code = 429;
        err_msg = "Maximum quote rejections reached for this pickup";
    } else {
        final_quote = has_custom
            ? custom_quote
            : (int64_t)llround(actual_kg * (double)rate_paise);

        if (final_quote < min_p || final_quote > max_p) {
            err_code = 400;
            err_msg = "Quoted amount is outside category payout bounds";
        } else if (col_balance - col_reserved < final_quote) {
            err_code = 402;
            err_msg = "Insufficient available collector wallet balance to cover this quote. Top up wallet first.";
        } else {
            int64_t now = now_epoch();
            int res_ok = 0;
            sqlite3_stmt *rstmt = NULL;
            if (sqlite3_prepare_v2(
                    db->conn,
                    "UPDATE wallets SET reserved_paise = reserved_paise + ?, updated_at = ? "
                    "WHERE user_id = ? AND (balance_paise - reserved_paise) >= ?",
                    -1, &rstmt, NULL) == SQLITE_OK) {
                sqlite3_bind_int64(rstmt, 1, final_quote);
                sqlite3_bind_int64(rstmt, 2, now);
                sqlite3_bind_int64(rstmt, 3, req->user.user_id);
                sqlite3_bind_int64(rstmt, 4, final_quote);
                if (sqlite3_step(rstmt) == SQLITE_DONE && sqlite3_changes(db->conn) == 1) {
                    res_ok = 1;
                }
                sqlite3_finalize(rstmt);
            }

            if (!res_ok) {
                err_code = 402;
                err_msg = "Insufficient available collector wallet balance to cover this quote.";
            } else {
                sqlite3_stmt *ustmt = NULL;
                if (sqlite3_prepare_v2(
                        db->conn,
                        "UPDATE pickup_requests SET actual_weight_kg = ?, quoted_amount_paise = ?, "
                        "status = 'quoted', updated_at = ? WHERE id = ? AND collector_id = ? AND status = 'arrived'",
                        -1, &ustmt, NULL) == SQLITE_OK) {
                    sqlite3_bind_double(ustmt, 1, actual_kg);
                    sqlite3_bind_int64(ustmt, 2, final_quote);
                    sqlite3_bind_int64(ustmt, 3, now);
                    sqlite3_bind_int64(ustmt, 4, pickup_id);
                    sqlite3_bind_int64(ustmt, 5, req->user.user_id);
                    if (sqlite3_step(ustmt) != SQLITE_DONE || sqlite3_changes(db->conn) != 1) {
                        err_code = 409;
                        err_msg = "Quote update failed";
                    } else {
                        db_audit(db, 1, req->user.user_id, "quote_pickup", "pickup",
                                 pickup_id, "arrived", "quoted", req->client_ip);
                    }
                    sqlite3_finalize(ustmt);
                } else {
                    err_code = 500;
                    err_msg = "Database error";
                }
            }
        }
    }

    if (err_code == 0) {
        sqlite3_exec(db->conn, "COMMIT", NULL, NULL, NULL);
    } else {
        sqlite3_exec(db->conn, "ROLLBACK", NULL, NULL, NULL);
    }
    pthread_mutex_unlock(&db->lock);

    if (err_code != 0) {
        const char *st = "Conflict";
        if (err_code == 400) st = "Bad Request";
        else if (err_code == 402) st = "Payment Required";
        else if (err_code == 429) st = "Too Many Requests";
        else if (err_code == 500) st = "Internal Server Error";
        send_error(fd, err_code, st, err_msg);
        return;
    }

    strbuf_t sb;
    sb_init(&sb, 128);
    sb_appendf(&sb, "{\"status\":\"quoted\",\"actual_weight_kg\":%.2f,\"quoted_amount_paise\":%" PRId64 "}",
               actual_kg, final_quote);
    if (sb.oom) {
        sb_free(&sb);
        send_error(fd, 500, "Internal Server Error", "OOM");
        return;
    }
    send_json(fd, 200, "OK", sb.data);
    sb_free(&sb);
}

void handle_settle_pickup(int fd, db_ctx_t *db, const http_req_t *req, int64_t pickup_id) {
    if (strcmp(req->user.role, "user") != 0) {
        send_error(fd, 403, "Forbidden", "Only the household user can approve quote and receive payment");
        return;
    }
    if (!req->user.verified) {
        send_error(fd, 403, "Forbidden", "Account must be verified");
        return;
    }

    int err_code = 0;
    const char *err_msg = NULL;
    int64_t paid_amount = 0;

    pthread_mutex_lock(&db->lock);
    if (sqlite3_exec(db->conn, "BEGIN IMMEDIATE", NULL, NULL, NULL) != SQLITE_OK) {
        pthread_mutex_unlock(&db->lock);
        send_error(fd, 500, "Internal Server Error", "Database lock failed");
        return;
    }

    int64_t household_id = 0, collector_id = 0, quoted_paise = 0;
    char status[32] = {0};

    sqlite3_stmt *qstmt = NULL;
    if (sqlite3_prepare_v2(
            db->conn,
            "SELECT household_id, collector_id, quoted_amount_paise, status "
            "FROM pickup_requests WHERE id = ?",
            -1, &qstmt, NULL) == SQLITE_OK) {
        sqlite3_bind_int64(qstmt, 1, pickup_id);
        if (sqlite3_step(qstmt) == SQLITE_ROW) {
            household_id = sqlite3_column_int64(qstmt, 0);
            collector_id = sqlite3_column_type(qstmt, 1) == SQLITE_NULL ? 0 : sqlite3_column_int64(qstmt, 1);
            quoted_paise = sqlite3_column_int64(qstmt, 2);
            safe_strncpy(status, (const char *)sqlite3_column_text(qstmt, 3), sizeof(status));
        }
        sqlite3_finalize(qstmt);
    }

    if (household_id != req->user.user_id || household_id == 0) {
        err_code = 403;
        err_msg = "Pickup not found for this household";
    } else if (strcmp(status, "quoted") != 0 || collector_id <= 0 || quoted_paise <= 0) {
        err_code = 409;
        err_msg = "Pickup must be in 'quoted' status to settle";
    } else {
        int64_t now = now_epoch();

        /* 1. Debit collector wallet and release reserved funds safely */
        int debit_ok = 0;
        sqlite3_stmt *dstmt = NULL;
        if (sqlite3_prepare_v2(
                db->conn,
                "UPDATE wallets SET balance_paise = balance_paise - ?, "
                "reserved_paise = MAX(0, reserved_paise - ?), updated_at = ? "
                "WHERE user_id = ? AND balance_paise >= ?",
                -1, &dstmt, NULL) == SQLITE_OK) {
            sqlite3_bind_int64(dstmt, 1, quoted_paise);
            sqlite3_bind_int64(dstmt, 2, quoted_paise);
            sqlite3_bind_int64(dstmt, 3, now);
            sqlite3_bind_int64(dstmt, 4, collector_id);
            sqlite3_bind_int64(dstmt, 5, quoted_paise);
            if (sqlite3_step(dstmt) == SQLITE_DONE && sqlite3_changes(db->conn) == 1) {
                debit_ok = 1;
            }
            sqlite3_finalize(dstmt);
        }

        if (!debit_ok) {
            err_code = 402;
            err_msg = "Collector wallet has insufficient balance";
        } else {
            /* 2. Credit household wallet + 30 min withdrawal cooldown */
            int credit_ok = 0;
            sqlite3_stmt *cstmt = NULL;
            if (sqlite3_prepare_v2(
                    db->conn,
                    "UPDATE wallets SET balance_paise = balance_paise + ?, hold_until = ?, updated_at = ? "
                    "WHERE user_id = ?",
                    -1, &cstmt, NULL) == SQLITE_OK) {
                sqlite3_bind_int64(cstmt, 1, quoted_paise);
                sqlite3_bind_int64(cstmt, 2, now + WITHDRAWAL_COOLDOWN_SEC);
                sqlite3_bind_int64(cstmt, 3, now);
                sqlite3_bind_int64(cstmt, 4, household_id);
                if (sqlite3_step(cstmt) == SQLITE_DONE && sqlite3_changes(db->conn) == 1) {
                    credit_ok = 1;
                }
                sqlite3_finalize(cstmt);
            }

            /* 3. Insert idempotent ledger record (UNIQUE pickup_id) */
            int ledger_ok = 0;
            if (credit_ok) {
                sqlite3_stmt *lstmt = NULL;
                if (sqlite3_prepare_v2(
                        db->conn,
                        "INSERT INTO ledger_transactions "
                        "(pickup_id, from_user_id, to_user_id, amount_paise, type, payout_destination, created_at) "
                        "VALUES (?, ?, ?, ?, 'pickup_payout', 'ewaste_wallet', ?)",
                        -1, &lstmt, NULL) == SQLITE_OK) {
                    sqlite3_bind_int64(lstmt, 1, pickup_id);
                    sqlite3_bind_int64(lstmt, 2, collector_id);
                    sqlite3_bind_int64(lstmt, 3, household_id);
                    sqlite3_bind_int64(lstmt, 4, quoted_paise);
                    sqlite3_bind_int64(lstmt, 5, now);
                    if (sqlite3_step(lstmt) == SQLITE_DONE) ledger_ok = 1;
                    sqlite3_finalize(lstmt);
                }
            }

            /* 4. Transition pickup status to paid */
            int status_ok = 0;
            if (ledger_ok) {
                sqlite3_stmt *ustmt = NULL;
                if (sqlite3_prepare_v2(
                        db->conn,
                        "UPDATE pickup_requests SET status = 'paid', updated_at = ? WHERE id = ? AND status = 'quoted'",
                        -1, &ustmt, NULL) == SQLITE_OK) {
                    sqlite3_bind_int64(ustmt, 1, now);
                    sqlite3_bind_int64(ustmt, 2, pickup_id);
                    if (sqlite3_step(ustmt) == SQLITE_DONE && sqlite3_changes(db->conn) == 1) {
                        status_ok = 1;
                    }
                    sqlite3_finalize(ustmt);
                }
            }

            if (status_ok) {
                paid_amount = quoted_paise;
                db_audit(db, 1, req->user.user_id, "settle_payout", "pickup",
                         pickup_id, "quoted", "paid", req->client_ip);
            } else {
                err_code = 409;
                err_msg = "Settlement failed or already paid";
            }
        }
    }

    if (err_code == 0) {
        sqlite3_exec(db->conn, "COMMIT", NULL, NULL, NULL);
    } else {
        sqlite3_exec(db->conn, "ROLLBACK", NULL, NULL, NULL);
    }
    pthread_mutex_unlock(&db->lock);

    if (err_code != 0) {
        send_error(fd, err_code, err_code == 402 ? "Payment Required" : "Conflict", err_msg);
        return;
    }

    strbuf_t sb;
    sb_init(&sb, 128);
    sb_appendf(&sb, "{\"status\":\"paid\",\"amount_paise\":%" PRId64 "}", paid_amount);
    if (sb.oom) {
        sb_free(&sb);
        send_error(fd, 500, "Internal Server Error", "OOM");
        return;
    }
    send_json(fd, 200, "OK", sb.data);
    sb_free(&sb);
}

void handle_reject_quote(int fd, db_ctx_t *db, const http_req_t *req, int64_t pickup_id) {
    if (strcmp(req->user.role, "user") != 0) {
        send_error(fd, 403, "Forbidden", "Household user required");
        return;
    }
    if (!req->user.verified) {
        send_error(fd, 403, "Forbidden", "Account must be verified");
        return;
    }

    int changed = 0;
    pthread_mutex_lock(&db->lock);
    if (sqlite3_exec(db->conn, "BEGIN IMMEDIATE", NULL, NULL, NULL) == SQLITE_OK) {
        int64_t collector_id = 0, quoted_paise = 0;
        sqlite3_stmt *qstmt = NULL;
        if (sqlite3_prepare_v2(
                db->conn,
                "SELECT collector_id, quoted_amount_paise FROM pickup_requests "
                "WHERE id = ? AND household_id = ? AND status = 'quoted'",
                -1, &qstmt, NULL) == SQLITE_OK) {
            sqlite3_bind_int64(qstmt, 1, pickup_id);
            sqlite3_bind_int64(qstmt, 2, req->user.user_id);
            if (sqlite3_step(qstmt) == SQLITE_ROW) {
                collector_id = sqlite3_column_type(qstmt, 0) == SQLITE_NULL ? 0 : sqlite3_column_int64(qstmt, 0);
                quoted_paise = sqlite3_column_int64(qstmt, 1);
            }
            sqlite3_finalize(qstmt);
        }

        if (collector_id > 0) {
            int64_t now = now_epoch();
            sqlite3_stmt *stmt = NULL;
            if (sqlite3_prepare_v2(
                    db->conn,
                    "UPDATE pickup_requests SET status = 'arrived', quoted_amount_paise = 0, "
                    "actual_weight_kg = 0, quote_rejections = quote_rejections + 1, updated_at = ? "
                    "WHERE id = ? AND household_id = ? AND status = 'quoted'",
                    -1, &stmt, NULL) == SQLITE_OK) {
                sqlite3_bind_int64(stmt, 1, now);
                sqlite3_bind_int64(stmt, 2, pickup_id);
                sqlite3_bind_int64(stmt, 3, req->user.user_id);
                if (sqlite3_step(stmt) == SQLITE_DONE) changed = sqlite3_changes(db->conn);
                sqlite3_finalize(stmt);
            }
            if (changed == 1 && quoted_paise > 0) {
                sqlite3_stmt *rstmt = NULL;
                if (sqlite3_prepare_v2(
                        db->conn,
                        "UPDATE wallets SET reserved_paise = MAX(0, reserved_paise - ?), updated_at = ? "
                        "WHERE user_id = ?",
                        -1, &rstmt, NULL) == SQLITE_OK) {
                    sqlite3_bind_int64(rstmt, 1, quoted_paise);
                    sqlite3_bind_int64(rstmt, 2, now);
                    sqlite3_bind_int64(rstmt, 3, collector_id);
                    if (sqlite3_step(rstmt) != SQLITE_DONE) changed = 0;
                    sqlite3_finalize(rstmt);
                } else {
                    changed = 0;
                }
            }
        }
        if (changed == 1) {
            db_audit(db, 1, req->user.user_id, "reject_quote", "pickup",
                     pickup_id, "quoted", "arrived", req->client_ip);
            sqlite3_exec(db->conn, "COMMIT", NULL, NULL, NULL);
        } else {
            sqlite3_exec(db->conn, "ROLLBACK", NULL, NULL, NULL);
        }
    }
    pthread_mutex_unlock(&db->lock);

    if (changed != 1) {
        send_error(fd, 409, "Conflict", "Pickup is not in 'quoted' status");
        return;
    }
    send_json(fd, 200, "OK", "{\"status\":\"arrived\"}");
}

void handle_get_wallet(int fd, db_ctx_t *db, const http_req_t *req) {
    int64_t balance = 0, reserved = 0, hold_until = 0, updated_at = 0;

    strbuf_t sb;
    sb_init(&sb, 1024);

    pthread_mutex_lock(&db->lock);

    sqlite3_stmt *wstmt = NULL;
    if (sqlite3_prepare_v2(
            db->conn,
            "SELECT balance_paise, reserved_paise, hold_until, updated_at FROM wallets WHERE user_id = ?",
            -1, &wstmt, NULL) == SQLITE_OK) {
        sqlite3_bind_int64(wstmt, 1, req->user.user_id);
        if (sqlite3_step(wstmt) == SQLITE_ROW) {
            balance = sqlite3_column_int64(wstmt, 0);
            reserved = sqlite3_column_int64(wstmt, 1);
            hold_until = sqlite3_column_int64(wstmt, 2);
            updated_at = sqlite3_column_int64(wstmt, 3);
        }
        sqlite3_finalize(wstmt);
    }

    sb_appendf(&sb,
               "{\"balance_paise\":%" PRId64 ",\"reserved_paise\":%" PRId64
               ",\"hold_until\":%" PRId64 ",\"updated_at\":%" PRId64 ",\"transactions\":[",
               balance, reserved, hold_until, updated_at);

    sqlite3_stmt *tstmt = NULL;
    const char *tsql =
        "SELECT id, pickup_id, from_user_id, to_user_id, amount_paise, type, payout_destination, created_at "
        "FROM ledger_transactions "
        "WHERE from_user_id = ? OR to_user_id = ? "
        "ORDER BY id DESC LIMIT 30";
    if (sqlite3_prepare_v2(db->conn, tsql, -1, &tstmt, NULL) == SQLITE_OK) {
        sqlite3_bind_int64(tstmt, 1, req->user.user_id);
        sqlite3_bind_int64(tstmt, 2, req->user.user_id);
        int first = 1;
        while (sqlite3_step(tstmt) == SQLITE_ROW) {
            if (!first) sb_append_str(&sb, ",");
            first = 0;
            int64_t tid = sqlite3_column_int64(tstmt, 0);
            int has_pid = (sqlite3_column_type(tstmt, 1) != SQLITE_NULL);
            int64_t pid = has_pid ? sqlite3_column_int64(tstmt, 1) : 0;
            int has_from = (sqlite3_column_type(tstmt, 2) != SQLITE_NULL);
            int64_t from_id = has_from ? sqlite3_column_int64(tstmt, 2) : 0;
            int64_t to_id = sqlite3_column_int64(tstmt, 3);
            int64_t amt = sqlite3_column_int64(tstmt, 4);
            const char *ttype = (const char *)sqlite3_column_text(tstmt, 5);
            const char *dest = (const char *)sqlite3_column_text(tstmt, 6);
            int64_t cat = sqlite3_column_int64(tstmt, 7);

            sb_append_str(&sb, "{");
            sb_appendf(&sb, "\"id\":%" PRId64 ",", tid);
            if (has_pid) sb_appendf(&sb, "\"pickup_id\":%" PRId64 ",", pid);
            else sb_append_str(&sb, "\"pickup_id\":null,");
            if (has_from) sb_appendf(&sb, "\"from_user_id\":%" PRId64 ",", from_id);
            else sb_append_str(&sb, "\"from_user_id\":null,");
            sb_appendf(&sb, "\"to_user_id\":%" PRId64 ",\"amount_paise\":%" PRId64 ",", to_id, amt);
            sb_append_str(&sb, "\"type\":"); sb_append_json_str(&sb, ttype); sb_append_str(&sb, ",");
            sb_append_str(&sb, "\"payout_destination\":"); sb_append_json_str(&sb, dest); sb_append_str(&sb, ",");
            sb_appendf(&sb, "\"created_at\":%" PRId64 "}", cat);
        }
        sqlite3_finalize(tstmt);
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

void handle_wallet_topup(int fd, db_ctx_t *db, const http_req_t *req) {
    int is_admin = (strcmp(req->user.role, "admin") == 0);
    int is_collector = (strcmp(req->user.role, "collector") == 0);
    if (!is_collector && !is_admin) {
        send_error(fd, 403, "Forbidden", "Only collectors or admins can top up wallet");
        return;
    }
    if (!is_admin && !req->user.verified) {
        send_error(fd, 403, "Forbidden", "Account must be verified");
        return;
    }

    const char *prod = getenv("EWASTE_PROD");
    if (prod && strcmp(prod, "1") == 0 && !is_admin) {
        send_error(fd, 403, "Forbidden", "Demo self-topup is disabled in production");
        return;
    }

    json_value_t *body = json_parse(req->body);
    int64_t amount = 0;
    if (!body || !json_obj_get_int64(body, "amount_paise", &amount) || amount < 100 || amount > 5000000) {
        json_free(body);
        send_error(fd, 400, "Bad Request", "amount_paise must be between 100 (Rs 1) and 5000000 (Rs 50,000)");
        return;
    }
    int64_t target_user_id = req->user.user_id;
    int64_t req_uid = 0;
    if (is_admin && json_obj_get_int64(body, "user_id", &req_uid) && req_uid > 0) {
        target_user_id = req_uid;
    }
    json_free(body);

    int ok = 0;
    int not_found = 0;
    int64_t new_bal = 0;
    int64_t now = now_epoch();

    pthread_mutex_lock(&db->lock);
    if (sqlite3_exec(db->conn, "BEGIN IMMEDIATE", NULL, NULL, NULL) == SQLITE_OK) {
        sqlite3_stmt *ustmt = NULL;
        if (sqlite3_prepare_v2(
                db->conn,
                "UPDATE wallets SET balance_paise = balance_paise + ?, updated_at = ? WHERE user_id = ?",
                -1, &ustmt, NULL) == SQLITE_OK) {
            sqlite3_bind_int64(ustmt, 1, amount);
            sqlite3_bind_int64(ustmt, 2, now);
            sqlite3_bind_int64(ustmt, 3, target_user_id);
            if (sqlite3_step(ustmt) == SQLITE_DONE) {
                if (sqlite3_changes(db->conn) == 1) ok = 1;
                else not_found = 1;
            }
            sqlite3_finalize(ustmt);
        }
        if (ok) {
            sqlite3_stmt *lstmt = NULL;
            if (sqlite3_prepare_v2(
                    db->conn,
                    "INSERT INTO ledger_transactions (pickup_id, from_user_id, to_user_id, amount_paise, type, payout_destination, created_at) "
                    "VALUES (NULL, NULL, ?, ?, 'topup', ?, ?)",
                    -1, &lstmt, NULL) == SQLITE_OK) {
                sqlite3_bind_int64(lstmt, 1, target_user_id);
                sqlite3_bind_int64(lstmt, 2, amount);
                sqlite3_bind_text(lstmt, 3, is_admin ? "admin_credit" : "collector_deposit", -1, SQLITE_STATIC);
                sqlite3_bind_int64(lstmt, 4, now);
                if (sqlite3_step(lstmt) != SQLITE_DONE) ok = 0;
                sqlite3_finalize(lstmt);
            } else {
                ok = 0;
            }
        }
        if (ok) {
            sqlite3_stmt *qstmt = NULL;
            if (sqlite3_prepare_v2(db->conn, "SELECT balance_paise FROM wallets WHERE user_id = ?",
                                   -1, &qstmt, NULL) == SQLITE_OK) {
                sqlite3_bind_int64(qstmt, 1, target_user_id);
                if (sqlite3_step(qstmt) == SQLITE_ROW) new_bal = sqlite3_column_int64(qstmt, 0);
                sqlite3_finalize(qstmt);
            }
            db_audit(db, 1, req->user.user_id, "wallet_topup", "wallet",
                     target_user_id, "", "", req->client_ip);
            sqlite3_exec(db->conn, "COMMIT", NULL, NULL, NULL);
        } else {
            sqlite3_exec(db->conn, "ROLLBACK", NULL, NULL, NULL);
        }
    }
    pthread_mutex_unlock(&db->lock);

    if (not_found) {
        send_error(fd, 404, "Not Found", "Target user wallet not found");
        return;
    }
    if (!ok) {
        send_error(fd, 500, "Internal Server Error", "Topup failed");
        return;
    }

    strbuf_t sb;
    sb_init(&sb, 96);
    sb_appendf(&sb, "{\"balance_paise\":%" PRId64 "}", new_bal);
    if (sb.oom) {
        sb_free(&sb);
        send_error(fd, 500, "Internal Server Error", "OOM");
        return;
    }
    send_json(fd, 200, "OK", sb.data);
    sb_free(&sb);
}

static int is_valid_payout_dest(const char *s) {
    if (!s) return 0;
    size_t len = strlen(s);
    if (len < 4 || len > 100) return 0;
    size_t nonspace = 0;
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c < 0x20 || c > 0x7e) return 0;
        if (c != ' ') nonspace++;
    }
    return nonspace >= 4;
}

void handle_wallet_withdraw(int fd, db_ctx_t *db, const http_req_t *req) {
    if (!req->user.verified) {
        send_error(fd, 403, "Forbidden", "Account must be verified before withdrawing funds");
        return;
    }
    json_value_t *body = json_parse(req->body);
    int64_t amount = 0;
    const char *dest = body ? json_obj_get_str(body, "destination") : NULL;
    if (!body || !json_obj_get_int64(body, "amount_paise", &amount) ||
        amount < 1000 || amount > MAX_WITHDRAWAL_PAISE || !is_valid_payout_dest(dest)) {
        json_free(body);
        send_error(fd, 400, "Bad Request",
                   "Withdrawal must be 1000 to 5000000 paise (Rs 10 - Rs 50,000) with valid UPI/bank destination");
        return;
    }

    char dest_copy[128];
    safe_strncpy(dest_copy, dest, sizeof(dest_copy));
    json_free(body);

    int err_code = 0;
    const char *err_msg = NULL;
    int64_t new_bal = 0;
    int64_t now = now_epoch();

    pthread_mutex_lock(&db->lock);
    if (sqlite3_exec(db->conn, "BEGIN IMMEDIATE", NULL, NULL, NULL) == SQLITE_OK) {
        int64_t cur_bal = 0, cur_reserved = 0, hold_until = 0;
        sqlite3_stmt *qstmt = NULL;
        if (sqlite3_prepare_v2(db->conn, "SELECT balance_paise, reserved_paise, hold_until FROM wallets WHERE user_id = ?",
                               -1, &qstmt, NULL) == SQLITE_OK) {
            sqlite3_bind_int64(qstmt, 1, req->user.user_id);
            if (sqlite3_step(qstmt) == SQLITE_ROW) {
                cur_bal = sqlite3_column_int64(qstmt, 0);
                cur_reserved = sqlite3_column_int64(qstmt, 1);
                hold_until = sqlite3_column_int64(qstmt, 2);
            }
            sqlite3_finalize(qstmt);
        }

        if (now < hold_until) {
            err_code = 423;
            err_msg = "Withdrawal cooldown active (30 min safety hold after payout)";
        } else if (cur_bal - cur_reserved < amount) {
            err_code = 400;
            err_msg = cur_reserved > 0
                ? "Insufficient available balance (funds reserved for active quotes)"
                : "Insufficient wallet balance";
        } else {
            int ok = 0;
            sqlite3_stmt *ustmt = NULL;
            if (sqlite3_prepare_v2(
                    db->conn,
                    "UPDATE wallets SET balance_paise = balance_paise - ?, updated_at = ? "
                    "WHERE user_id = ? AND (balance_paise - reserved_paise) >= ?",
                    -1, &ustmt, NULL) == SQLITE_OK) {
                sqlite3_bind_int64(ustmt, 1, amount);
                sqlite3_bind_int64(ustmt, 2, now);
                sqlite3_bind_int64(ustmt, 3, req->user.user_id);
                sqlite3_bind_int64(ustmt, 4, amount);
                if (sqlite3_step(ustmt) == SQLITE_DONE && sqlite3_changes(db->conn) == 1) ok = 1;
                sqlite3_finalize(ustmt);
            }
            if (ok) {
                sqlite3_stmt *lstmt = NULL;
                if (sqlite3_prepare_v2(
                        db->conn,
                        "INSERT INTO ledger_transactions (pickup_id, from_user_id, to_user_id, amount_paise, type, payout_destination, created_at) "
                        "VALUES (NULL, ?, ?, ?, 'withdrawal', ?, ?)",
                        -1, &lstmt, NULL) == SQLITE_OK) {
                    sqlite3_bind_int64(lstmt, 1, req->user.user_id);
                    sqlite3_bind_int64(lstmt, 2, req->user.user_id);
                    sqlite3_bind_int64(lstmt, 3, amount);
                    sqlite3_bind_text(lstmt, 4, dest_copy, -1, SQLITE_STATIC);
                    sqlite3_bind_int64(lstmt, 5, now);
                    if (sqlite3_step(lstmt) != SQLITE_DONE) ok = 0;
                    sqlite3_finalize(lstmt);
                } else {
                    ok = 0;
                }
            }
            if (ok) {
                new_bal = cur_bal - amount;
                db_audit(db, 1, req->user.user_id, "wallet_withdraw", "wallet",
                         req->user.user_id, "", "", req->client_ip);
            } else {
                err_code = 500;
                err_msg = "Withdrawal failed";
            }
        }

        if (err_code == 0) sqlite3_exec(db->conn, "COMMIT", NULL, NULL, NULL);
        else sqlite3_exec(db->conn, "ROLLBACK", NULL, NULL, NULL);
    } else {
        err_code = 500;
        err_msg = "Database busy";
    }
    pthread_mutex_unlock(&db->lock);

    if (err_code != 0) {
        send_error(fd, err_code, err_code == 423 ? "Locked" : "Bad Request", err_msg);
        return;
    }

    strbuf_t sb;
    sb_init(&sb, 96);
    sb_appendf(&sb, "{\"balance_paise\":%" PRId64 ",\"withdrawn_paise\":%" PRId64 "}", new_bal, amount);
    if (sb.oom) {
        sb_free(&sb);
        send_error(fd, 500, "Internal Server Error", "OOM");
        return;
    }
    send_json(fd, 200, "OK", sb.data);
    sb_free(&sb);
}
