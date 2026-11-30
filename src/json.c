#include "json.h"
#include <ctype.h>
#include <math.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define JSON_MAX_DEPTH 16

typedef struct {
    const char *p;
    int         depth;
} json_cursor_t;

static void skip_ws(json_cursor_t *c) {
    while (*c->p == ' ' || *c->p == '\t' || *c->p == '\n' || *c->p == '\r') {
        c->p++;
    }
}

static json_value_t *parse_value(json_cursor_t *c);

static char *parse_string_raw(json_cursor_t *c) {
    if (*c->p != '"') return NULL;
    c->p++;

    strbuf_t sb;
    sb_init(&sb, 64);

    while (*c->p && *c->p != '"') {
        unsigned char ch = (unsigned char)*c->p;
        if (ch < 0x20) {
            sb_free(&sb);
            return NULL;
        }
        if (ch == '\\') {
            c->p++;
            char esc = *c->p;
            if (!esc) {
                sb_free(&sb);
                return NULL;
            }
            switch (esc) {
                case '"':  sb_appendf(&sb, "\""); break;
                case '\\': sb_appendf(&sb, "\\"); break;
                case '/':  sb_appendf(&sb, "/"); break;
                case 'b':  sb_appendf(&sb, "\b"); break;
                case 'f':  sb_appendf(&sb, "\f"); break;
                case 'n':  sb_appendf(&sb, "\n"); break;
                case 'r':  sb_appendf(&sb, "\r"); break;
                case 't':  sb_appendf(&sb, "\t"); break;
                case 'u': {
                    unsigned int cp = 0;
                    for (int i = 0; i < 4; i++) {
                        c->p++;
                        char h = *c->p;
                        if (!isxdigit((unsigned char)h)) {
                            sb_free(&sb);
                            return NULL;
                        }
                        cp <<= 4;
                        if (h >= '0' && h <= '9') cp |= (unsigned int)(h - '0');
                        else if (h >= 'a' && h <= 'f') cp |= (unsigned int)(h - 'a' + 10);
                        else cp |= (unsigned int)(h - 'A' + 10);
                    }
                    if (cp < 0x80) {
                        char b[2] = {(char)cp, '\0'};
                        sb_append_str(&sb, b);
                    } else if (cp < 0x800) {
                        char b[3] = {
                            (char)(0xC0 | (cp >> 6)),
                            (char)(0x80 | (cp & 0x3F)),
                            '\0'
                        };
                        sb_append_str(&sb, b);
                    } else {
                        char b[4] = {
                            (char)(0xE0 | (cp >> 12)),
                            (char)(0x80 | ((cp >> 6) & 0x3F)),
                            (char)(0x80 | (cp & 0x3F)),
                            '\0'
                        };
                        sb_append_str(&sb, b);
                    }
                    break;
                }
                default:
                    sb_free(&sb);
                    return NULL;
            }
            c->p++;
        } else {
            char b[2] = {*c->p, '\0'};
            sb_append_str(&sb, b);
            c->p++;
        }
        if (sb.oom || sb.len > 65536) {
            sb_free(&sb);
            return NULL;
        }
    }

    if (*c->p != '"') {
        sb_free(&sb);
        return NULL;
    }
    c->p++;
    return sb.data;
}

static json_value_t *parse_number(json_cursor_t *c) {
    char *end = NULL;
    double val = strtod(c->p, &end);
    if (end == c->p || !isfinite(val)) {
        return NULL;
    }
    c->p = end;
    json_value_t *v = calloc(1, sizeof(*v));
    if (!v) return NULL;
    v->type = JSON_NUMBER;
    v->u.num_val = val;
    return v;
}

static json_value_t *parse_array(json_cursor_t *c) {
    c->p++; /* skip '[' */
    json_value_t *v = calloc(1, sizeof(*v));
    if (!v) return NULL;
    v->type = JSON_ARRAY;

    skip_ws(c);
    if (*c->p == ']') {
        c->p++;
        return v;
    }

    size_t cap = 4;
    v->u.arr.items = calloc(cap, sizeof(json_value_t *));
    if (!v->u.arr.items) {
        free(v);
        return NULL;
    }

    while (1) {
        skip_ws(c);
        json_value_t *item = parse_value(c);
        if (!item) {
            json_free(v);
            return NULL;
        }
        if (v->u.arr.count == cap) {
            if (cap > 1024) {
                json_free(item);
                json_free(v);
                return NULL;
            }
            cap *= 2;
            json_value_t **tmp = realloc(v->u.arr.items, cap * sizeof(json_value_t *));
            if (!tmp) {
                json_free(item);
                json_free(v);
                return NULL;
            }
            v->u.arr.items = tmp;
        }
        v->u.arr.items[v->u.arr.count++] = item;

        skip_ws(c);
        if (*c->p == ',') {
            c->p++;
        } else if (*c->p == ']') {
            c->p++;
            break;
        } else {
            json_free(v);
            return NULL;
        }
    }
    return v;
}

static json_value_t *parse_object(json_cursor_t *c) {
    c->p++; /* skip '{' */
    json_value_t *v = calloc(1, sizeof(*v));
    if (!v) return NULL;
    v->type = JSON_OBJECT;

    skip_ws(c);
    if (*c->p == '}') {
        c->p++;
        return v;
    }

    size_t cap = 8;
    v->u.obj.entries = calloc(cap, sizeof(json_kv_t));
    if (!v->u.obj.entries) {
        free(v);
        return NULL;
    }

    while (1) {
        skip_ws(c);
        char *key = parse_string_raw(c);
        if (!key) {
            json_free(v);
            return NULL;
        }
        skip_ws(c);
        if (*c->p != ':') {
            free(key);
            json_free(v);
            return NULL;
        }
        c->p++;
        skip_ws(c);

        json_value_t *val = parse_value(c);
        if (!val) {
            free(key);
            json_free(v);
            return NULL;
        }

        if (v->u.obj.count == cap) {
            if (cap > 512) {
                free(key);
                json_free(val);
                json_free(v);
                return NULL;
            }
            cap *= 2;
            json_kv_t *tmp = realloc(v->u.obj.entries, cap * sizeof(json_kv_t));
            if (!tmp) {
                free(key);
                json_free(val);
                json_free(v);
                return NULL;
            }
            v->u.obj.entries = tmp;
        }
        v->u.obj.entries[v->u.obj.count].key = key;
        v->u.obj.entries[v->u.obj.count].value = val;
        v->u.obj.count++;

        skip_ws(c);
        if (*c->p == ',') {
            c->p++;
        } else if (*c->p == '}') {
            c->p++;
            break;
        } else {
            json_free(v);
            return NULL;
        }
    }
    return v;
}

static json_value_t *parse_value(json_cursor_t *c) {
    if (c->depth >= JSON_MAX_DEPTH) return NULL;
    c->depth++;

    skip_ws(c);
    json_value_t *res = NULL;

    if (*c->p == '"') {
        char *s = parse_string_raw(c);
        if (s) {
            res = calloc(1, sizeof(*res));
            if (res) {
                res->type = JSON_STRING;
                res->u.str_val = s;
            } else {
                free(s);
            }
        }
    } else if (*c->p == '{') {
        res = parse_object(c);
    } else if (*c->p == '[') {
        res = parse_array(c);
    } else if (strncmp(c->p, "true", 4) == 0) {
        c->p += 4;
        res = calloc(1, sizeof(*res));
        if (res) { res->type = JSON_BOOL; res->u.bool_val = 1; }
    } else if (strncmp(c->p, "false", 5) == 0) {
        c->p += 5;
        res = calloc(1, sizeof(*res));
        if (res) { res->type = JSON_BOOL; res->u.bool_val = 0; }
    } else if (strncmp(c->p, "null", 4) == 0) {
        c->p += 4;
        res = calloc(1, sizeof(*res));
        if (res) { res->type = JSON_NULL; }
    } else if (*c->p == '-' || isdigit((unsigned char)*c->p)) {
        res = parse_number(c);
    }

    c->depth--;
    return res;
}

json_value_t *json_parse(const char *text) {
    if (!text) return NULL;
    json_cursor_t c = { .p = text, .depth = 0 };
    json_value_t *v = parse_value(&c);
    if (!v) return NULL;
    skip_ws(&c);
    if (*c.p != '\0') {
        json_free(v);
        return NULL;
    }
    return v;
}

void json_free(json_value_t *val) {
    if (!val) return;
    switch (val->type) {
        case JSON_STRING:
            free(val->u.str_val);
            break;
        case JSON_ARRAY:
            for (size_t i = 0; i < val->u.arr.count; i++) {
                json_free(val->u.arr.items[i]);
            }
            free(val->u.arr.items);
            break;
        case JSON_OBJECT:
            for (size_t i = 0; i < val->u.obj.count; i++) {
                free(val->u.obj.entries[i].key);
                json_free(val->u.obj.entries[i].value);
            }
            free(val->u.obj.entries);
            break;
        default:
            break;
    }
    free(val);
}

const json_value_t *json_obj_get(const json_value_t *obj, const char *key) {
    if (!obj || obj->type != JSON_OBJECT || !key) return NULL;
    for (size_t i = 0; i < obj->u.obj.count; i++) {
        if (strcmp(obj->u.obj.entries[i].key, key) == 0) {
            return obj->u.obj.entries[i].value;
        }
    }
    return NULL;
}

const char *json_obj_get_str(const json_value_t *obj, const char *key) {
    const json_value_t *v = json_obj_get(obj, key);
    if (!v || v->type != JSON_STRING) return NULL;
    return v->u.str_val;
}

int json_obj_get_int64(const json_value_t *obj, const char *key, int64_t *out) {
    const json_value_t *v = json_obj_get(obj, key);
    if (!v || v->type != JSON_NUMBER) return 0;
    /* Keep within exact IEEE-754 integer precision to prevent llround overflow UB */
    if (!isfinite(v->u.num_val) ||
        v->u.num_val < -9007199254740991.0 ||
        v->u.num_val > 9007199254740991.0) {
        return 0;
    }
    *out = (int64_t)llround(v->u.num_val);
    return 1;
}

int json_obj_get_double(const json_value_t *obj, const char *key, double *out) {
    const json_value_t *v = json_obj_get(obj, key);
    if (!v || v->type != JSON_NUMBER) return 0;
    *out = v->u.num_val;
    return 1;
}

int json_obj_get_bool(const json_value_t *obj, const char *key, int *out) {
    const json_value_t *v = json_obj_get(obj, key);
    if (!v || v->type != JSON_BOOL) return 0;
    *out = v->u.bool_val ? 1 : 0;
    return 1;
}

void sb_init(strbuf_t *sb, size_t initial_cap) {
    sb->cap = initial_cap < 64 ? 64 : initial_cap;
    sb->data = malloc(sb->cap);
    sb->len = 0;
    sb->oom = (sb->data == NULL);
    if (sb->data) sb->data[0] = '\0';
}

void sb_free(strbuf_t *sb) {
    free(sb->data);
    sb->data = NULL;
    sb->len = 0;
    sb->cap = 0;
}

static int sb_ensure(strbuf_t *sb, size_t extra) {
    if (sb->oom) return 0;
    if (extra > SIZE_MAX - sb->len - 1) {
        sb->oom = 1;
        return 0;
    }
    size_t needed = sb->len + extra + 1;
    if (needed <= sb->cap) return 1;
    size_t new_cap = sb->cap;
    while (new_cap < needed) {
        if (new_cap > SIZE_MAX / 2) {
            new_cap = needed;
            break;
        }
        new_cap *= 2;
    }
    char *tmp = realloc(sb->data, new_cap);
    if (!tmp) {
        sb->oom = 1;
        return 0;
    }
    sb->data = tmp;
    sb->cap = new_cap;
    return 1;
}

void sb_append_str(strbuf_t *sb, const char *s) {
    if (!s) s = "";
    size_t n = strlen(s);
    if (!sb_ensure(sb, n)) return;
    memcpy(sb->data + sb->len, s, n);
    sb->len += n;
    sb->data[sb->len] = '\0';
}

void sb_appendf(strbuf_t *sb, const char *fmt, ...) {
    if (sb->oom) return;
    va_list ap;
    va_start(ap, fmt);
    int needed = vsnprintf(NULL, 0, fmt, ap);
    va_end(ap);
    if (needed < 0) return;

    if (!sb_ensure(sb, (size_t)needed)) return;
    va_start(ap, fmt);
    vsnprintf(sb->data + sb->len, (size_t)needed + 1, fmt, ap);
    va_end(ap);
    sb->len += (size_t)needed;
}

void sb_append_json_str(strbuf_t *sb, const char *s) {
    if (!s) {
        sb_append_str(sb, "null");
        return;
    }
    sb_append_str(sb, "\"");
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        switch (*p) {
            case '"':  sb_append_str(sb, "\\\""); break;
            case '\\': sb_append_str(sb, "\\\\"); break;
            case '\b': sb_append_str(sb, "\\b"); break;
            case '\f': sb_append_str(sb, "\\f"); break;
            case '\n': sb_append_str(sb, "\\n"); break;
            case '\r': sb_append_str(sb, "\\r"); break;
            case '\t': sb_append_str(sb, "\\t"); break;
            default:
                if (*p < 0x20) {
                    sb_appendf(sb, "\\u%04x", (unsigned int)*p);
                } else {
                    char c[2] = {(char)*p, '\0'};
                    sb_append_str(sb, c);
                }
                break;
        }
    }
    sb_append_str(sb, "\"");
}
