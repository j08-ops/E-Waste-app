#ifndef HANDLERS_H
#define HANDLERS_H

#include "db.h"
#include "server.h"

/* Auth handlers */
void handle_register(int fd, db_ctx_t *db, const http_req_t *req);
void handle_verify(int fd, db_ctx_t *db, const http_req_t *req);
void handle_verify_resend(int fd, db_ctx_t *db, const http_req_t *req);
void handle_login(int fd, db_ctx_t *db, const http_req_t *req);
void handle_logout(int fd, db_ctx_t *db, const http_req_t *req);
void handle_change_password(int fd, db_ctx_t *db, const http_req_t *req);
void handle_me(int fd, db_ctx_t *db, const http_req_t *req);

/* Pickup handlers */
void handle_create_pickup(int fd, db_ctx_t *db, const http_req_t *req);
void handle_list_pickups(int fd, db_ctx_t *db, const http_req_t *req);
void handle_accept_pickup(int fd, db_ctx_t *db, const http_req_t *req, int64_t pickup_id);
void handle_arrive_pickup(int fd, db_ctx_t *db, const http_req_t *req, int64_t pickup_id);
void handle_cancel_pickup(int fd, db_ctx_t *db, const http_req_t *req, int64_t pickup_id);
void handle_complete_pickup(int fd, db_ctx_t *db, const http_req_t *req, int64_t pickup_id);
void handle_rate_pickup(int fd, db_ctx_t *db, const http_req_t *req, int64_t pickup_id);

/* Payout & Wallet handlers */
void handle_list_rates(int fd, db_ctx_t *db, const http_req_t *req);
void handle_quote_pickup(int fd, db_ctx_t *db, const http_req_t *req, int64_t pickup_id);
void handle_settle_pickup(int fd, db_ctx_t *db, const http_req_t *req, int64_t pickup_id);
void handle_reject_quote(int fd, db_ctx_t *db, const http_req_t *req, int64_t pickup_id);
void handle_get_wallet(int fd, db_ctx_t *db, const http_req_t *req);
void handle_wallet_topup(int fd, db_ctx_t *db, const http_req_t *req);
void handle_wallet_withdraw(int fd, db_ctx_t *db, const http_req_t *req);

/* Admin handlers */
void handle_admin_overview(int fd, db_ctx_t *db, const http_req_t *req);
void handle_admin_users(int fd, db_ctx_t *db, const http_req_t *req);
void handle_admin_verify_user(int fd, db_ctx_t *db, const http_req_t *req, int64_t target_id);
void handle_admin_pickups(int fd, db_ctx_t *db, const http_req_t *req);
void handle_admin_audit(int fd, db_ctx_t *db, const http_req_t *req);
void handle_admin_update_rate(int fd, db_ctx_t *db, const http_req_t *req);

#endif
