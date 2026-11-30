#include "db.h"
#include "auth.h"
#include "common.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int db_open(db_ctx_t *db, const char *path) {
    memset(db, 0, sizeof(*db));
    if (pthread_mutex_init(&db->lock, NULL) != 0) {
        return -1;
    }
    if (sqlite3_open(path, &db->conn) != SQLITE_OK) {
        fprintf(stderr, "sqlite3_open failed: %s\n",
                db->conn ? sqlite3_errmsg(db->conn) : "oom");
        if (db->conn) sqlite3_close(db->conn);
        db->conn = NULL;
        pthread_mutex_destroy(&db->lock);
        return -1;
    }
    sqlite3_busy_timeout(db->conn, 5000);

    char *err = NULL;
    if (sqlite3_exec(db->conn,
                     "PRAGMA journal_mode=WAL;"
                     "PRAGMA synchronous=NORMAL;"
                     "PRAGMA foreign_keys=ON;",
                     NULL, NULL, &err) != SQLITE_OK) {
        fprintf(stderr, "SQLite PRAGMA error: %s\n", err ? err : "unknown");
        sqlite3_free(err);
        db_close(db);
        return -1;
    }
    return 0;
}

void db_close(db_ctx_t *db) {
    if (db->conn) {
        sqlite3_close(db->conn);
        db->conn = NULL;
    }
    pthread_mutex_destroy(&db->lock);
}

static const char *SCHEMA_SQL =
    "CREATE TABLE IF NOT EXISTS users ("
    "  id INTEGER PRIMARY KEY AUTOINCREMENT,"
    "  name TEXT NOT NULL,"
    "  email TEXT NOT NULL UNIQUE,"
    "  phone TEXT NOT NULL,"
    "  password_hash TEXT NOT NULL,"
    "  password_salt TEXT NOT NULL,"
    "  role TEXT NOT NULL CHECK(role IN ('user','collector','admin')),"
    "  address TEXT NOT NULL DEFAULT '',"
    "  service_area TEXT NOT NULL DEFAULT '',"
    "  verified INTEGER NOT NULL DEFAULT 0,"
    "  suspended INTEGER NOT NULL DEFAULT 0,"
    "  verify_code_hash TEXT NOT NULL DEFAULT '',"
    "  verify_expires_at INTEGER NOT NULL DEFAULT 0,"
    "  verify_attempts INTEGER NOT NULL DEFAULT 0,"
    "  verify_resend_count INTEGER NOT NULL DEFAULT 0,"
    "  verify_resend_window INTEGER NOT NULL DEFAULT 0,"
    "  failed_login_attempts INTEGER NOT NULL DEFAULT 0,"
    "  login_locked_until INTEGER NOT NULL DEFAULT 0,"
    "  rating REAL NOT NULL DEFAULT 5.0,"
    "  rating_count INTEGER NOT NULL DEFAULT 0,"
    "  created_at INTEGER NOT NULL"
    ");"
    "CREATE TABLE IF NOT EXISTS sessions ("
    "  token_hash TEXT PRIMARY KEY,"
    "  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,"
    "  role TEXT NOT NULL,"
    "  csrf_token TEXT NOT NULL,"
    "  expires_at INTEGER NOT NULL"
    ");"
    "CREATE INDEX IF NOT EXISTS idx_sessions_exp ON sessions(expires_at);"
    "CREATE TABLE IF NOT EXISTS ewaste_rates ("
    "  id INTEGER PRIMARY KEY AUTOINCREMENT,"
    "  category TEXT NOT NULL UNIQUE,"
    "  rate_per_kg_paise INTEGER NOT NULL,"
    "  min_payout_paise INTEGER NOT NULL,"
    "  max_payout_paise INTEGER NOT NULL"
    ");"
    "CREATE TABLE IF NOT EXISTS pickup_requests ("
    "  id INTEGER PRIMARY KEY AUTOINCREMENT,"
    "  household_id INTEGER NOT NULL REFERENCES users(id),"
    "  collector_id INTEGER REFERENCES users(id),"
    "  category TEXT NOT NULL,"
    "  estimated_weight_kg REAL NOT NULL,"
    "  actual_weight_kg REAL NOT NULL DEFAULT 0,"
    "  quoted_amount_paise INTEGER NOT NULL DEFAULT 0,"
    "  pickup_address TEXT NOT NULL,"
    "  pickup_lat REAL NOT NULL,"
    "  pickup_lon REAL NOT NULL,"
    "  notes TEXT NOT NULL DEFAULT '',"
    "  status TEXT NOT NULL CHECK(status IN ('requested','accepted','arrived','quoted','paid','completed','cancelled')),"
    "  quote_rejections INTEGER NOT NULL DEFAULT 0,"
    "  collector_rating INTEGER DEFAULT NULL,"
    "  created_at INTEGER NOT NULL,"
    "  updated_at INTEGER NOT NULL"
    ");"
    "CREATE INDEX IF NOT EXISTS idx_pickups_status ON pickup_requests(status);"
    "CREATE INDEX IF NOT EXISTS idx_pickups_household ON pickup_requests(household_id);"
    "CREATE INDEX IF NOT EXISTS idx_pickups_collector ON pickup_requests(collector_id);"
    "CREATE TABLE IF NOT EXISTS wallets ("
    "  user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,"
    "  balance_paise INTEGER NOT NULL DEFAULT 0 CHECK(balance_paise >= 0),"
    "  reserved_paise INTEGER NOT NULL DEFAULT 0 CHECK(reserved_paise >= 0),"
    "  hold_until INTEGER NOT NULL DEFAULT 0,"
    "  updated_at INTEGER NOT NULL"
    ");"
    "CREATE TABLE IF NOT EXISTS ledger_transactions ("
    "  id INTEGER PRIMARY KEY AUTOINCREMENT,"
    "  pickup_id INTEGER UNIQUE REFERENCES pickup_requests(id),"
    "  from_user_id INTEGER REFERENCES users(id),"
    "  to_user_id INTEGER NOT NULL REFERENCES users(id),"
    "  amount_paise INTEGER NOT NULL CHECK(amount_paise > 0),"
    "  type TEXT NOT NULL CHECK(type IN ('pickup_payout','topup','withdrawal')),"
    "  payout_destination TEXT NOT NULL DEFAULT '',"
    "  created_at INTEGER NOT NULL"
    ");"
    "CREATE TABLE IF NOT EXISTS audit_log ("
    "  id INTEGER PRIMARY KEY AUTOINCREMENT,"
    "  user_id INTEGER,"
    "  action TEXT NOT NULL,"
    "  entity_type TEXT NOT NULL,"
    "  entity_id INTEGER NOT NULL DEFAULT 0,"
    "  from_status TEXT NOT NULL DEFAULT '',"
    "  to_status TEXT NOT NULL DEFAULT '',"
    "  ip TEXT NOT NULL DEFAULT '',"
    "  timestamp INTEGER NOT NULL"
    ");";

static const char *SEED_RATES_SQL =
    "INSERT OR IGNORE INTO ewaste_rates (category, rate_per_kg_paise, min_payout_paise, max_payout_paise) VALUES "
    "  ('Laptop/PC', 25000, 15000, 1500000),"
    "  ('Smartphone/Tablet', 45000, 10000, 1000000),"
    "  ('Large Appliance', 8500, 20000, 800000),"
    "  ('Battery/UPS', 12000, 5000, 500000),"
    "  ('Cables/Misc', 6000, 2000, 200000);";

static int seed_default_admin(db_ctx_t *db) {
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db->conn, "SELECT COUNT(*) FROM users WHERE role='admin'", -1, &stmt, NULL) != SQLITE_OK) {
        return -1;
    }
    int count = 0;
    if (sqlite3_step(stmt) == SQLITE_ROW) {
        count = sqlite3_column_int(stmt, 0);
    }
    sqlite3_finalize(stmt);

    if (count > 0) return 0;

    const char *prod = getenv("EWASTE_PROD");
    int is_prod = (prod && strcmp(prod, "1") == 0);
    const char *env_pass = getenv("EWASTE_ADMIN_PASS");

    const char *admin_pass = NULL;
    if (is_prod) {
        if (!env_pass || strlen(env_pass) < 12) {
            fprintf(stderr,
                    "[init] FATAL: EWASTE_PROD=1 requires EWASTE_ADMIN_PASS (>= 12 chars) to bootstrap admin\n");
            return -1;
        }
        admin_pass = env_pass;
    } else {
        admin_pass = (env_pass && strlen(env_pass) >= 8) ? env_pass : "Admin@12345!";
    }

    char salt[SALT_HEX_LEN];
    char hash[HASH_HEX_LEN];
    if (auth_hash_password(admin_pass, salt, hash) != 0) {
        return -1;
    }

    int64_t now = now_epoch();
    if (sqlite3_prepare_v2(
            db->conn,
            "INSERT INTO users (name, email, phone, password_hash, password_salt, role, address, service_area, verified, created_at) "
            "VALUES ('Portal Admin', 'admin@ewaste.local', '9999999999', ?, ?, 'admin', 'HQ', 'All', 1, ?)",
            -1, &stmt, NULL) != SQLITE_OK) {
        return -1;
    }
    sqlite3_bind_text(stmt, 1, hash, -1, SQLITE_STATIC);
    sqlite3_bind_text(stmt, 2, salt, -1, SQLITE_STATIC);
    sqlite3_bind_int64(stmt, 3, now);

    int rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    if (rc != SQLITE_DONE) return -1;

    sqlite3_int64 admin_id = sqlite3_last_insert_rowid(db->conn);
    if (sqlite3_prepare_v2(
            db->conn,
            "INSERT OR IGNORE INTO wallets (user_id, balance_paise, hold_until, updated_at) VALUES (?, 0, 0, ?)",
            -1, &stmt, NULL) == SQLITE_OK) {
        sqlite3_bind_int64(stmt, 1, admin_id);
        sqlite3_bind_int64(stmt, 2, now);
        sqlite3_step(stmt);
        sqlite3_finalize(stmt);
    }

    if (!env_pass && !is_prod) {
        fprintf(stderr, "[init] Dev mode: seeded default admin admin@ewaste.local (set EWASTE_ADMIN_PASS in prod)\n");
    }
    return 0;
}

static int ensure_table_column(sqlite3 *conn, const char *table, const char *col_name, const char *alter_sql) {
    char pragma_sql[128];
    snprintf(pragma_sql, sizeof(pragma_sql), "PRAGMA table_info(%s)", table);
    sqlite3_stmt *stmt = NULL;
    int exists = 0;
    if (sqlite3_prepare_v2(conn, pragma_sql, -1, &stmt, NULL) != SQLITE_OK) {
        return -1;
    }
    while (sqlite3_step(stmt) == SQLITE_ROW) {
        const char *name = (const char *)sqlite3_column_text(stmt, 1);
        if (name && strcmp(name, col_name) == 0) {
            exists = 1;
            break;
        }
    }
    sqlite3_finalize(stmt);
    if (exists) return 0;

    char *err = NULL;
    if (sqlite3_exec(conn, alter_sql, NULL, NULL, &err) != SQLITE_OK) {
        fprintf(stderr, "Migration error (%s.%s): %s\n", table, col_name, err ? err : "unknown");
        sqlite3_free(err);
        return -1;
    }
    return 0;
}

int db_init_schema(db_ctx_t *db) {
    pthread_mutex_lock(&db->lock);

    char *err = NULL;
    if (sqlite3_exec(db->conn, SCHEMA_SQL, NULL, NULL, &err) != SQLITE_OK) {
        fprintf(stderr, "Schema init error: %s\n", err ? err : "unknown");
        sqlite3_free(err);
        pthread_mutex_unlock(&db->lock);
        return -1;
    }
    if (ensure_table_column(db->conn, "users", "verify_expires_at",
                            "ALTER TABLE users ADD COLUMN verify_expires_at INTEGER NOT NULL DEFAULT 0") != 0 ||
        ensure_table_column(db->conn, "users", "verify_attempts",
                            "ALTER TABLE users ADD COLUMN verify_attempts INTEGER NOT NULL DEFAULT 0") != 0 ||
        ensure_table_column(db->conn, "users", "verify_resend_count",
                            "ALTER TABLE users ADD COLUMN verify_resend_count INTEGER NOT NULL DEFAULT 0") != 0 ||
        ensure_table_column(db->conn, "users", "verify_resend_window",
                            "ALTER TABLE users ADD COLUMN verify_resend_window INTEGER NOT NULL DEFAULT 0") != 0 ||
        ensure_table_column(db->conn, "users", "suspended",
                            "ALTER TABLE users ADD COLUMN suspended INTEGER NOT NULL DEFAULT 0") != 0 ||
        ensure_table_column(db->conn, "users", "failed_login_attempts",
                            "ALTER TABLE users ADD COLUMN failed_login_attempts INTEGER NOT NULL DEFAULT 0") != 0 ||
        ensure_table_column(db->conn, "users", "login_locked_until",
                            "ALTER TABLE users ADD COLUMN login_locked_until INTEGER NOT NULL DEFAULT 0") != 0 ||
        ensure_table_column(db->conn, "pickup_requests", "quote_rejections",
                            "ALTER TABLE pickup_requests ADD COLUMN quote_rejections INTEGER NOT NULL DEFAULT 0") != 0 ||
        ensure_table_column(db->conn, "wallets", "reserved_paise",
                            "ALTER TABLE wallets ADD COLUMN reserved_paise INTEGER NOT NULL DEFAULT 0") != 0) {
        pthread_mutex_unlock(&db->lock);
        return -1;
    }
    if (sqlite3_exec(db->conn, SEED_RATES_SQL, NULL, NULL, &err) != SQLITE_OK) {
        fprintf(stderr, "Seed rates error: %s\n", err ? err : "unknown");
        sqlite3_free(err);
        pthread_mutex_unlock(&db->lock);
        return -1;
    }

    /* Prune expired sessions on startup */
    sqlite3_stmt *sstmt = NULL;
    if (sqlite3_prepare_v2(db->conn, "DELETE FROM sessions WHERE expires_at <= ?", -1, &sstmt, NULL) == SQLITE_OK) {
        sqlite3_bind_int64(sstmt, 1, now_epoch());
        sqlite3_step(sstmt);
        sqlite3_finalize(sstmt);
    }

    int rc = seed_default_admin(db);

    pthread_mutex_unlock(&db->lock);
    return rc;
}

void db_audit(db_ctx_t *db, int lock_held, int64_t user_id,
              const char *action, const char *entity_type, int64_t entity_id,
              const char *from_status, const char *to_status, const char *ip) {
    static unsigned int audit_writes = 0;
    if (!lock_held) pthread_mutex_lock(&db->lock);

    sqlite3_stmt *stmt = NULL;
    const char *sql =
        "INSERT INTO audit_log (user_id, action, entity_type, entity_id, from_status, to_status, ip, timestamp) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?)";
    if (sqlite3_prepare_v2(db->conn, sql, -1, &stmt, NULL) == SQLITE_OK) {
        if (user_id > 0) sqlite3_bind_int64(stmt, 1, user_id);
        else sqlite3_bind_null(stmt, 1);

        sqlite3_bind_text(stmt, 2, action ? action : "", -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 3, entity_type ? entity_type : "", -1, SQLITE_TRANSIENT);
        sqlite3_bind_int64(stmt, 4, entity_id);
        sqlite3_bind_text(stmt, 5, from_status ? from_status : "", -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 6, to_status ? to_status : "", -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 7, ip ? ip : "", -1, SQLITE_TRANSIENT);
        sqlite3_bind_int64(stmt, 8, now_epoch());
        sqlite3_step(stmt);
        sqlite3_finalize(stmt);
    }

    if ((++audit_writes % 200U) == 0U) {
        sqlite3_stmt *pstmt = NULL;
        const char *psql =
            "DELETE FROM audit_log WHERE id <= "
            "(SELECT id FROM audit_log ORDER BY id DESC LIMIT 1 OFFSET ?)";
        if (sqlite3_prepare_v2(db->conn, psql, -1, &pstmt, NULL) == SQLITE_OK) {
            sqlite3_bind_int(pstmt, 1, AUDIT_LOG_MAX_ROWS);
            sqlite3_step(pstmt);
            sqlite3_finalize(pstmt);
        }
    }

    if (!lock_held) pthread_mutex_unlock(&db->lock);
}
