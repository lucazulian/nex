#include "net/mmdb.h"

#include <stdio.h>

enum {
    T_EXTENDED = 0,
    T_POINTER = 1,
    T_STRING = 2,
    T_DOUBLE = 3,
    T_BYTES = 4,
    T_UINT16 = 5,
    T_UINT32 = 6,
    T_MAP = 7,
    T_INT32 = 8,
    T_UINT64 = 9,
    T_UINT128 = 10,
    T_ARRAY = 11,
    T_CONTAINER = 12,
    T_END = 13,
    T_BOOL = 14,
    T_FLOAT = 15,
};

// Nesting and work a lookup may cost: a database cannot make a lookup loop or recurse deeply.
#define MAX_DEPTH 32
#define MAX_STEPS 100000

static const u8 k_marker[] = {0xab, 0xcd, 0xef, 'M', 'a', 'x', 'M',
                              'i',  'n',  'd',  '.', 'c', 'o', 'm'};

// A section of the file values are decoded from: the data section, or the metadata, each with
// pointers counted from its start.
typedef struct Section {
    const u8 *d;
    usize len;
    u32 steps;
} Section;

typedef struct Head {
    u32 type, size;
    usize body; // where the value's own bytes start
    bool pointer;
    usize after_pointer; // for a pointer: where the value after it starts
} Head;

static bool read_plain_head(Section *s, usize at, Head *h) {
    if (++s->steps > MAX_STEPS || at >= s->len) return false;
    u8 ctrl = s->d[at++];
    u32 t = ctrl >> 5;
    if (t == T_POINTER) return false;
    if (t == T_EXTENDED) {
        if (at >= s->len) return false;
        t = 7u + s->d[at++];
        if (t < T_INT32 || t > T_FLOAT) return false;
    }
    u32 n = ctrl & 0x1f;
    if (n >= 29) {
        usize extra = n - 28;
        if (at + extra > s->len) return false;
        const u8 *b = s->d + at;
        if (n == 29)
            n = 29 + b[0];
        else if (n == 30)
            n = 285 + ((u32)b[0] << 8 | b[1]);
        else
            n = 65821 + ((u32)b[0] << 16 | (u32)b[1] << 8 | b[2]);
        at += extra;
    }
    h->type = t;
    h->size = n;
    h->body = at;
    h->pointer = false;
    return true;
}

// The head at `at`; a pointer is followed once (what it points to is never a pointer).
static bool read_head(Section *s, usize at, Head *h) {
    if (at >= s->len) return false;
    u8 ctrl = s->d[at];
    if (ctrl >> 5 != T_POINTER) return read_plain_head(s, at, h);
    u32 ss = (ctrl >> 3) & 3, vvv = ctrl & 7;
    usize need = ss + 1;
    if (at + 1 + need > s->len) return false;
    const u8 *b = s->d + at + 1;
    u64 ptr;
    switch (ss) {
    case 0:
        ptr = (u64)vvv << 8 | b[0];
        break;
    case 1:
        ptr = 2048 + ((u64)vvv << 16 | (u64)b[0] << 8 | b[1]);
        break;
    case 2:
        ptr = 526336 + ((u64)vvv << 24 | (u64)b[0] << 16 | (u64)b[1] << 8 | b[2]);
        break;
    default:
        ptr = (u64)b[0] << 24 | (u64)b[1] << 16 | (u64)b[2] << 8 | b[3];
        break;
    }
    if (ptr >= s->len) return false;
    if (!read_plain_head(s, (usize)ptr, h)) return false;
    h->pointer = true;
    h->after_pointer = at + 1 + need;
    return true;
}

static bool fits(const Section *s, usize at, usize n) {
    return at <= s->len && n <= s->len - at;
}

// Where the value starting at `at` ends.
static bool skip(Section *s, usize at, usize *next, u32 depth) {
    Head h;
    if (depth > MAX_DEPTH || !read_head(s, at, &h)) return false;
    if (h.pointer) {
        *next = h.after_pointer;
        return true;
    }
    usize pos = h.body;
    switch (h.type) {
    case T_MAP:
    case T_ARRAY: {
        u64 items = (u64)h.size * (h.type == T_MAP ? 2 : 1);
        for (u64 i = 0; i < items; i++)
            if (!skip(s, pos, &pos, depth + 1)) return false;
        *next = pos;
        return true;
    }
    case T_BOOL:
        *next = pos;
        return h.size <= 1;
    case T_CONTAINER:
    case T_END:
        return false;
    default:
        if (!fits(s, pos, h.size)) return false;
        *next = pos + h.size;
        return true;
    }
}

static bool to_value(Section *s, const Head *h, MmdbValue *out) {
    memset(out, 0, sizeof *out);
    const u8 *b = s->d + h->body;
    switch (h->type) {
    case T_STRING:
    case T_BYTES:
        if (!fits(s, h->body, h->size)) return false;
        out->type = h->type == T_STRING ? MMDB_STRING : MMDB_BYTES;
        out->string = (Str){(const char *)b, h->size};
        return true;
    case T_UINT16:
    case T_UINT32:
    case T_UINT64:
    case T_UINT128: {
        u32 max = h->type == T_UINT16 ? 2 : h->type == T_UINT32 ? 4 : h->type == T_UINT64 ? 8 : 16;
        if (h->size > max || !fits(s, h->body, h->size)) return false;
        out->type = MMDB_UINT;
        u32 n = h->size, skip_bytes = n > 8 ? n - 8 : 0; // a uint128 keeps its low 64 bits
        out->uint = 0;
        for (u32 i = skip_bytes; i < n; i++) out->uint = out->uint << 8 | b[i];
        return true;
    }
    case T_INT32: {
        if (h->size > 4 || !fits(s, h->body, h->size)) return false;
        u32 v = 0;
        for (u32 i = 0; i < h->size; i++) v = v << 8 | b[i];
        if (h->size == 4) {
            i32 sv;
            memcpy(&sv, &v, 4);
            out->sint = sv;
        } else {
            out->sint = (i64)v;
        }
        out->type = MMDB_INT;
        return true;
    }
    case T_DOUBLE: {
        if (h->size != 8 || !fits(s, h->body, 8)) return false;
        u64 v = 0;
        for (int i = 0; i < 8; i++) v = v << 8 | b[i];
        memcpy(&out->number, &v, 8);
        out->type = MMDB_DOUBLE;
        return true;
    }
    case T_FLOAT: {
        if (h->size != 4 || !fits(s, h->body, 4)) return false;
        u32 v = (u32)b[0] << 24 | (u32)b[1] << 16 | (u32)b[2] << 8 | b[3];
        f32 f;
        memcpy(&f, &v, 4);
        out->number = f;
        out->type = MMDB_DOUBLE;
        return true;
    }
    case T_BOOL:
        if (h->size > 1) return false;
        out->type = MMDB_BOOL;
        out->boolean = h->size == 1;
        return true;
    case T_MAP:
    case T_ARRAY:
        out->type = h->type == T_MAP ? MMDB_MAP : MMDB_ARRAY;
        out->size = h->size;
        out->first = h->body;
        return true;
    default:
        return false;
    }
}

// The value at `at`, and where the next one starts.
static bool value_at(Section *s, usize at, MmdbValue *out, usize *next) {
    Head h;
    if (!read_head(s, at, &h) || !to_value(s, &h, out)) return false;
    if (h.pointer) {
        *next = h.after_pointer;
        return true;
    }
    return skip(s, at, next, 0);
}

// In the map `map`, the value of `key`.
static bool map_lookup(Section *s, const MmdbValue *map, Str key, MmdbValue *out) {
    if (map->type != MMDB_MAP) return false;
    usize pos = map->first;
    for (u32 i = 0; i < map->size; i++) {
        MmdbValue k;
        if (!value_at(s, pos, &k, &pos) || k.type != MMDB_STRING) return false;
        if (str_eq(k.string, key)) {
            usize ignored;
            return value_at(s, pos, out, &ignored);
        }
        if (!skip(s, pos, &pos, 0)) return false;
    }
    return false;
}

static Section data_section(const Mmdb *db) {
    return (Section){db->data + db->data_start, db->len - db->data_start, 0};
}

bool mmdb_get(const Mmdb *db, usize offset, const char *const *path, u32 depth, MmdbValue *out) {
    Section s = data_section(db);
    MmdbValue v;
    usize ignored;
    if (!value_at(&s, offset, &v, &ignored)) return false;
    for (u32 i = 0; i < depth; i++) {
        MmdbValue inner;
        if (!map_lookup(&s, &v, str_from_cstr(path[i]), &inner)) return false;
        v = inner;
    }
    *out = v;
    return true;
}

static bool meta_uint(Section *s, const MmdbValue *map, const char *key, u64 *out) {
    MmdbValue v;
    if (!map_lookup(s, map, str_from_cstr(key), &v) || v.type != MMDB_UINT) return false;
    *out = v.uint;
    return true;
}

static u32 record(const Mmdb *db, u32 node, int bit) {
    const u8 *b = db->data + (usize)node * db->record_size / 4;
    switch (db->record_size) {
    case 24:
        b += bit ? 3 : 0;
        return (u32)b[0] << 16 | (u32)b[1] << 8 | b[2];
    case 28:
        if (bit) return ((u32)(b[3] & 0x0f) << 24) | (u32)b[4] << 16 | (u32)b[5] << 8 | b[6];
        return ((u32)(b[3] & 0xf0) << 20) | (u32)b[0] << 16 | (u32)b[1] << 8 | b[2];
    default:
        b += bit ? 4 : 0;
        return (u32)b[0] << 24 | (u32)b[1] << 16 | (u32)b[2] << 8 | b[3];
    }
}

bool mmdb_open(Mmdb *db, const u8 *data, usize len, Str *error, Arena *arena) {
    memset(db, 0, sizeof *db);
    *error = (Str){0};
    // The metadata follows the last marker, within the last 128 KiB.
    usize lo = len > 131072 ? len - 131072 : 0, found = STR_NPOS;
    for (usize i = len >= sizeof k_marker ? len - sizeof k_marker + 1 : 0; i-- > lo;) {
        if (!memcmp(data + i, k_marker, sizeof k_marker)) {
            found = i;
            break;
        }
    }
    if (found == STR_NPOS) {
        *error = S("not a MaxMind DB file");
        return false;
    }
    Section meta = {data + found + sizeof k_marker, len - found - sizeof k_marker, 0};
    MmdbValue map;
    usize ignored;
    u64 nodes, record_size, version, major;
    if (!value_at(&meta, 0, &map, &ignored) || map.type != MMDB_MAP ||
        !meta_uint(&meta, &map, "node_count", &nodes) ||
        !meta_uint(&meta, &map, "record_size", &record_size) ||
        !meta_uint(&meta, &map, "ip_version", &version) ||
        !meta_uint(&meta, &map, "binary_format_major_version", &major)) {
        *error = S("the database's metadata is malformed");
        return false;
    }
    if (major != 2) {
        *error = str_fmt(arena, "format version %llu is not supported", (unsigned long long)major);
        return false;
    }
    if (record_size != 24 && record_size != 28 && record_size != 32) {
        *error = str_fmt(arena, "a record size of %llu bits is not supported",
                         (unsigned long long)record_size);
        return false;
    }
    if (version != 4 && version != 6) {
        *error = S("the database is neither IPv4 nor IPv6");
        return false;
    }
    u64 tree = nodes * record_size / 4;
    if (nodes == 0 || nodes > 0xfffffff0u || tree + 16 > found) {
        *error = S("the database's search tree does not fit in the file");
        return false;
    }
    db->data = data;
    db->len = found;
    db->node_count = (u32)nodes;
    db->record_size = (u32)record_size;
    db->ip_version = (u32)version;
    db->tree_size = (usize)tree;
    db->data_start = (usize)tree + 16;
    MmdbValue type;
    if (map_lookup(&meta, &map, S("database_type"), &type) && type.type == MMDB_STRING)
        snprintf(db->database_type, sizeof db->database_type, "%.*s", STR_ARG(type.string));
    // IPv4 addresses live under ::/96 of an IPv6 tree.
    u32 node = 0;
    if (version == 6)
        for (int i = 0; i < 96 && node < db->node_count; i++) node = record(db, node, 0);
    db->ipv4_start = node;
    return true;
}

bool mmdb_find(const Mmdb *db, IpAddr ip, usize *offset) {
    if (!db->data || (ip.family != 4 && ip.family != 6)) return false;
    if (ip.family == 6 && db->ip_version == 4) return false;
    u32 node = ip.family == 4 && db->ip_version == 6 ? db->ipv4_start : 0;
    u32 bits = ip.family == 4 ? 32 : 128;
    for (u32 i = 0; i < bits && node < db->node_count; i++)
        node = record(db, node, (ip.bytes[i / 8] >> (7 - i % 8)) & 1);
    if (node <= db->node_count) return false; // no data, or a tree deeper than an address
    u64 at = (u64)node - db->node_count - 16;
    if (at >= db->len - db->data_start) return false;
    *offset = (usize)at;
    return true;
}

static void copy_string(char *out, usize cap, Str s) {
    usize n = MIN(s.len, cap - 1);
    memcpy(out, s.ptr, n);
    out[n] = 0;
}

bool mmdb_geo(const Mmdb *db, IpAddr ip, GeoInfo *out) {
    usize at;
    if (!mmdb_find(db, ip, &at)) return false;
    bool any = false;
    MmdbValue v;
    static const char *const country[] = {"country", "iso_code"};
    static const char *const registered[] = {"registered_country", "iso_code"};
    if ((mmdb_get(db, at, country, 2, &v) || mmdb_get(db, at, registered, 2, &v)) &&
        v.type == MMDB_STRING && v.string.len == 2) {
        copy_string(out->country, sizeof out->country, v.string);
        any = true;
    }
    static const char *const asn[] = {"autonomous_system_number"};
    if (mmdb_get(db, at, asn, 1, &v) && v.type == MMDB_UINT && v.uint <= 0xffffffffu) {
        out->asn = (u32)v.uint;
        any = true;
    }
    static const char *const org[] = {"autonomous_system_organization"};
    if (mmdb_get(db, at, org, 1, &v) && v.type == MMDB_STRING) {
        copy_string(out->as_org, sizeof out->as_org, v.string);
        any = true;
    }
    return any;
}

// --- writing -------------------------------------------------------------------------------

static void put_head(ByteBuf *out, u32 type, u32 size) {
    u8 first = type <= 7 ? (u8)(type << 5) : 0;
    u8 ext = type > 7 ? (u8)(type - 7) : 0;
    u8 extra[3];
    u32 n = 0;
    if (size < 29) {
        first |= (u8)size;
    } else if (size < 285) {
        first |= 29;
        extra[n++] = (u8)(size - 29);
    } else if (size < 65821) {
        first |= 30;
        u32 v = size - 285;
        extra[n++] = (u8)(v >> 8), extra[n++] = (u8)v;
    } else {
        first |= 31;
        u32 v = size - 65821;
        extra[n++] = (u8)(v >> 16), extra[n++] = (u8)(v >> 8), extra[n++] = (u8)v;
    }
    array_push(out, first);
    if (type > 7) array_push(out, ext);
    array_append(out, extra, (usize)n);
}

static void put_string(ByteBuf *out, const char *s) {
    u32 n = (u32)strlen(s);
    put_head(out, T_STRING, n);
    array_append(out, (const u8 *)s, (usize)n);
}

static void put_uint(ByteBuf *out, u32 type, u64 v) {
    u8 b[8];
    u32 n = 0;
    for (u64 x = v; x; x >>= 8) n++;
    for (u32 i = 0; i < n; i++) b[i] = (u8)(v >> (8 * (n - 1 - i)));
    put_head(out, type, n);
    array_append(out, b, (usize)n);
}

static void put_record28(u8 *b, u32 left, u32 right) {
    b[0] = (u8)(left >> 16), b[1] = (u8)(left >> 8), b[2] = (u8)left;
    b[3] = (u8)(((left >> 24) & 0xf) << 4 | ((right >> 24) & 0xf));
    b[4] = (u8)(right >> 16), b[5] = (u8)(right >> 8), b[6] = (u8)right;
}

// Records while the tree is built: a node, nothing, or the data of entry k.
#define REC_EMPTY 0xffffffffu
#define REC_DATA 0x80000000u

void mmdb_write(ByteBuf *out, const MmdbEntry *entries, u32 count, const char *database_type) {
    typedef Array(u32) Records;
    Records recs = {0}; // two per node
    array_push(&recs, REC_EMPTY);
    array_push(&recs, REC_EMPTY);
    for (u32 e = 0; e < count; e++) {
        u8 bits128[16] = {0};
        u32 depth;
        if (entries[e].net.family == 4) {
            memcpy(bits128 + 12, entries[e].net.bytes, 4);
            depth = 96 + MIN(entries[e].bits, 32u);
        } else {
            memcpy(bits128, entries[e].net.bytes, 16);
            depth = MIN(entries[e].bits, 128u);
        }
        u32 node = 0;
        for (u32 i = 0; i < depth; i++) {
            int bit = (bits128[i / 8] >> (7 - i % 8)) & 1;
            u32 *slot = &recs.items[node * 2 + (u32)bit];
            if (i + 1 == depth) {
                *slot = REC_DATA | e;
                break;
            }
            if (*slot == REC_EMPTY || (*slot & REC_DATA)) {
                u32 inherit = *slot, fresh = (u32)(recs.len / 2);
                array_push(&recs, inherit);
                array_push(&recs, inherit);
                slot = &recs.items[node * 2 + (u32)bit]; // the push may have moved it
                *slot = fresh;
            }
            node = *slot;
        }
    }
    u32 nodes = (u32)(recs.len / 2);
    // The data section: one map per entry.
    ByteBuf data = {0};
    u32 *offsets = calloc(count ? count : 1, sizeof *offsets);
    ASSERT(offsets);
    for (u32 e = 0; e < count; e++) {
        offsets[e] = (u32)data.len;
        const MmdbEntry *m = &entries[e];
        u32 fields = (m->country ? 1 : 0) + (m->asn ? 1 : 0) + (m->as_org ? 1 : 0);
        put_head(&data, T_MAP, fields);
        if (m->country) {
            put_string(&data, "country");
            put_head(&data, T_MAP, 1);
            put_string(&data, "iso_code");
            put_string(&data, m->country);
        }
        if (m->asn) {
            put_string(&data, "autonomous_system_number");
            put_uint(&data, T_UINT32, m->asn);
        }
        if (m->as_org) {
            put_string(&data, "autonomous_system_organization");
            put_string(&data, m->as_org);
        }
    }
    usize tree_at = out->len;
    array_reserve(out, out->len + (usize)nodes * 7);
    out->len += (usize)nodes * 7;
    for (u32 n = 0; n < nodes; n++) {
        u32 v[2];
        for (int b = 0; b < 2; b++) {
            u32 r = recs.items[n * 2 + (u32)b];
            v[b] = r == REC_EMPTY ? nodes : r & REC_DATA ? nodes + 16 + offsets[r & ~REC_DATA] : r;
        }
        put_record28(out->items + tree_at + (usize)n * 7, v[0], v[1]);
    }
    static const u8 zeros[16] = {0};
    array_append(out, zeros, 16);
    array_append(out, data.items, data.len);
    array_append(out, k_marker, sizeof k_marker);
    put_head(out, T_MAP, 9);
    put_string(out, "node_count");
    put_uint(out, T_UINT32, nodes);
    put_string(out, "record_size");
    put_uint(out, T_UINT16, 28);
    put_string(out, "ip_version");
    put_uint(out, T_UINT16, 6);
    put_string(out, "database_type");
    put_string(out, database_type);
    put_string(out, "binary_format_major_version");
    put_uint(out, T_UINT16, 2);
    put_string(out, "binary_format_minor_version");
    put_uint(out, T_UINT16, 0);
    put_string(out, "build_epoch");
    put_uint(out, T_UINT64, 1700000000);
    put_string(out, "languages");
    put_head(out, T_ARRAY, 0);
    put_string(out, "description");
    put_head(out, T_MAP, 0);
    free(offsets);
    array_free(&data);
    array_free(&recs);
}
