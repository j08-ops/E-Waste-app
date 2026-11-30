#ifndef DB_H
#define DB_H

#include <pthread.h>
#include <sqlite3.h>
#include <stdint.h>

typedef struct {
    sqlite3        *conn;
    pthread_mutex_t lock;
} db_ctx_t;

int  db_open(db_ctx_t *db, const char *path);
void db_close(db_ctx_t *db);
int  db_init_schema(db_ctx_t *db);

/* Audit log helper (acquires db->lock only if caller passes lock_held=0) */
void db_audit(db_ctx_t *db, int lock_held, int64_t user_id,
              const char *action, const char *entity_type, int64_t entity_id,
              const char *from_status, const char *to_status, const char *ip);

#endif
