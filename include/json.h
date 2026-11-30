#ifndef JSON_H
#define JSON_H

#include <stddef.h>
#include <stdint.h>

typedef enum {
    JSON_NULL = 0,
    JSON_BOOL,
    JSON_NUMBER,
    JSON_STRING,
    JSON_ARRAY,
    JSON_OBJECT
} json_type_t;

typedef struct json_value json_value_t;

typedef struct {
    char         *key;
    json_value_t *value;
} json_kv_t;

struct json_value {
    json_type_t type;
    union {
        int    bool_val;
        double num_val;
        char  *str_val;
        struct {
            json_value_t **items;
            size_t         count;
        } arr;
        struct {
            json_kv_t *entries;
            size_t     count;
        } obj;
    } u;
};

/* Parse JSON text (returns NULL on syntax error or excessive nesting). */
json_value_t *json_parse(const char *text);
void          json_free(json_value_t *val);

/* Object lookup helpers */
const json_value_t *json_obj_get(const json_value_t *obj, const char *key);
const char         *json_obj_get_str(const json_value_t *obj, const char *key);
int                 json_obj_get_int64(const json_value_t *obj, const char *key, int64_t *out);
int                 json_obj_get_double(const json_value_t *obj, const char *key, double *out);
int                 json_obj_get_bool(const json_value_t *obj, const char *key, int *out);

/* Growable string builder for generating JSON responses safely */
typedef struct {
    char  *data;
    size_t len;
    size_t cap;
    int    oom;
} strbuf_t;

void sb_init(strbuf_t *sb, size_t initial_cap);
void sb_free(strbuf_t *sb);
void sb_append_str(strbuf_t *sb, const char *s);
void sb_appendf(strbuf_t *sb, const char *fmt, ...);
void sb_append_json_str(strbuf_t *sb, const char *s);

#endif
