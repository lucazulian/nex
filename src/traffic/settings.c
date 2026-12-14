#include "traffic/settings.h"

#include "base/json.h"

#include <math.h>
#include <stdio.h>
#include <stdlib.h>

void settings_default(Settings *s) {
    memset(s, 0, sizeof *s);
    snprintf(s->theme, sizeof s->theme, "system");
    s->font_size = 13;
    s->sidebar = true;
    s->frame_meter = true;
    s->snaplen = 262144;
    s->payload_bytes = 256;
    s->dissect = true;
    s->streams = true;
    s->stream_kb = 256;
    s->streams_mb = 128;
    s->packets_per_s = 1000;
    s->bytes_per_s = 10000000;
    s->notify_favorites = true;
    s->notify_blacklisted = true;
    s->notify_system = true;
    s->reverse_dns = true;
    s->chart_seconds = 60;
    s->telemetry_metrics = true;
    s->telemetry_diagnostics = true;
    s->hang_ms = 2000;
}

static void copy(char *out, usize cap, Str s) {
    usize n = MIN(s.len, cap - 1);
    // Cut at a character's start, so what is kept is still UTF-8.
    if (n < s.len)
        while (n > 0 && ((u8)s.ptr[n] & 0xc0) == 0x80) n--;
    memcpy(out, s.ptr, n);
    out[n] = 0;
}

static void get_str(const JsonValue *v, const char *key, char *out, usize cap) {
    const JsonValue *x = json_get(v, key);
    if (x && x->type == JSON_STRING) copy(out, cap, x->string);
}

static void get_bool(const JsonValue *v, const char *key, bool *out) {
    const JsonValue *x = json_get(v, key);
    if (x && x->type == JSON_BOOL) *out = x->boolean;
}

static void get_u64(const JsonValue *v, const char *key, u64 lo, u64 hi, u64 *out) {
    const JsonValue *x = json_get(v, key);
    if (!x || x->type != JSON_NUMBER || isnan(x->number)) return;
    f64 n = x->number;
    *out = n <= (f64)lo ? lo : n >= (f64)hi ? hi : (u64)n;
}

static void get_u32(const JsonValue *v, const char *key, u32 lo, u32 hi, u32 *out) {
    u64 x = *out;
    get_u64(v, key, lo, hi, &x);
    *out = (u32)x;
}

// An alert: { "enabled": true, "threshold": 1000 }.
static void get_alert(const JsonValue *v, const char *key, bool *on, u64 *threshold) {
    const JsonValue *a = json_get(v, key);
    if (!a || a->type != JSON_OBJECT) return;
    get_bool(a, "enabled", on);
    get_u64(a, "threshold", 1, 1000000000000ull, threshold);
}

bool settings_parse(Settings *s, Str json, Arena *arena, Str *error) {
    JsonValue *root = json_parse(arena, json, error);
    if (!root) return false;
    if (root->type != JSON_OBJECT) {
        *error = S("the settings are not a JSON object");
        return false;
    }
    Settings n = *s;
    get_str(root, "theme", n.theme, sizeof n.theme);
    const JsonValue *fs = json_get(root, "font_size");
    if (fs && fs->type == JSON_NUMBER && !isnan(fs->number))
        n.font_size = (f32)CLAMP(fs->number, 9.0, 24.0);
    get_bool(root, "sidebar", &n.sidebar);
    get_bool(root, "frame_meter", &n.frame_meter);

    const JsonValue *cap = json_get(root, "capture");
    get_str(cap, "device", n.device, sizeof n.device);
    get_str(cap, "filter", n.filter, sizeof n.filter);
    get_bool(cap, "promiscuous", &n.promiscuous);
    get_u32(cap, "snaplen", 64, 262144, &n.snaplen);
    get_u32(cap, "payload_bytes", 0, 1024, &n.payload_bytes);
    get_bool(cap, "dissect", &n.dissect);
    get_bool(cap, "streams", &n.streams);
    get_u32(cap, "stream_kb", 16, 16384, &n.stream_kb);
    get_u32(cap, "streams_mb", 8, 2048, &n.streams_mb);

    const JsonValue *no = json_get(root, "notifications");
    get_alert(no, "packets", &n.notify_packets, &n.packets_per_s);
    get_alert(no, "bytes", &n.notify_bytes, &n.bytes_per_s);
    get_bool(no, "favorites", &n.notify_favorites);
    get_bool(no, "blacklisted", &n.notify_blacklisted);
    get_bool(no, "sound", &n.notify_sound);
    get_bool(no, "system", &n.notify_system);

    const JsonValue *hosts = json_get(root, "hosts");
    get_bool(hosts, "reverse_dns", &n.reverse_dns);
    get_str(hosts, "country_db", n.country_db, sizeof n.country_db);
    get_str(hosts, "asn_db", n.asn_db, sizeof n.asn_db);
    get_str(hosts, "blacklist", n.blacklist, sizeof n.blacklist);
    const JsonValue *fav = json_get(hosts, "favorites");
    if (fav && fav->type == JSON_ARRAY) {
        n.favorite_count = 0;
        for (u32 i = 0; i < fav->item_count && n.favorite_count < SETTINGS_FAVORITES; i++) {
            const JsonValue *item = fav->items[i];
            IpAddr ip;
            if (item->type != JSON_STRING || !ip_parse(item->string, &ip)) continue;
            ip_format(ip, n.favorites[n.favorite_count++], IP_TEXT_MAX);
        }
    }

    const JsonValue *chart = json_get(root, "chart");
    get_u32(chart, "seconds", 30, 3600, &n.chart_seconds);
    const JsonValue *unit = json_get(chart, "unit");
    if (unit && unit->type == JSON_STRING) {
        if (str_eq(unit->string, S("packets"))) n.chart_packets = true;
        if (str_eq(unit->string, S("bytes"))) n.chart_packets = false;
    }
    get_str(root, "export_dir", n.export_dir, sizeof n.export_dir);

    // "telemetry": true or false for both, or { "metrics", "diagnostics", "hang_ms" }.
    const JsonValue *tel = json_get(root, "telemetry");
    if (tel && tel->type == JSON_BOOL) n.telemetry_metrics = n.telemetry_diagnostics = tel->boolean;
    get_bool(tel, "metrics", &n.telemetry_metrics);
    get_bool(tel, "diagnostics", &n.telemetry_diagnostics);
    const JsonValue *hang = json_get(tel, "hang_ms");
    if (hang && hang->type == JSON_NUMBER && !isnan(hang->number))
        n.hang_ms = hang->number <= 0 ? 0 : (u32)CLAMP(hang->number, 100.0, 600000.0);
    *s = n;
    return true;
}

static void w_str(JsonWriter *w, const char *key, const char *value) {
    json_key(w, key);
    json_write_str(w, str_from_cstr(value));
}
static void w_bool(JsonWriter *w, const char *key, bool value) {
    json_key(w, key);
    json_write_bool(w, value);
}
static void w_int(JsonWriter *w, const char *key, u64 value) {
    json_key(w, key);
    json_write_int(w, (i64)value);
}
static void w_alert(JsonWriter *w, const char *key, bool on, u64 threshold) {
    json_key(w, key);
    json_begin_object(w);
    w_bool(w, "enabled", on);
    w_int(w, "threshold", threshold);
    json_end_object(w);
}

void settings_write(const Settings *s, ByteBuf *out) {
    JsonWriter w = json_writer_pretty(out, 2);
    json_begin_object(&w);
    w_str(&w, "theme", s->theme);
    json_key(&w, "font_size");
    json_write_num(&w, s->font_size);
    w_bool(&w, "sidebar", s->sidebar);
    w_bool(&w, "frame_meter", s->frame_meter);

    json_key(&w, "capture");
    json_begin_object(&w);
    w_str(&w, "device", s->device);
    w_str(&w, "filter", s->filter);
    w_bool(&w, "promiscuous", s->promiscuous);
    w_int(&w, "snaplen", s->snaplen);
    w_int(&w, "payload_bytes", s->payload_bytes);
    w_bool(&w, "dissect", s->dissect);
    w_bool(&w, "streams", s->streams);
    w_int(&w, "stream_kb", s->stream_kb);
    w_int(&w, "streams_mb", s->streams_mb);
    json_end_object(&w);

    json_key(&w, "notifications");
    json_begin_object(&w);
    w_alert(&w, "packets", s->notify_packets, s->packets_per_s);
    w_alert(&w, "bytes", s->notify_bytes, s->bytes_per_s);
    w_bool(&w, "favorites", s->notify_favorites);
    w_bool(&w, "blacklisted", s->notify_blacklisted);
    w_bool(&w, "sound", s->notify_sound);
    w_bool(&w, "system", s->notify_system);
    json_end_object(&w);

    json_key(&w, "hosts");
    json_begin_object(&w);
    w_bool(&w, "reverse_dns", s->reverse_dns);
    w_str(&w, "country_db", s->country_db);
    w_str(&w, "asn_db", s->asn_db);
    w_str(&w, "blacklist", s->blacklist);
    json_key(&w, "favorites");
    json_begin_array(&w);
    for (u32 i = 0; i < s->favorite_count; i++) json_write_str(&w, str_from_cstr(s->favorites[i]));
    json_end_array(&w);
    json_end_object(&w);

    json_key(&w, "chart");
    json_begin_object(&w);
    w_int(&w, "seconds", s->chart_seconds);
    w_str(&w, "unit", s->chart_packets ? "packets" : "bytes");
    json_end_object(&w);
    w_str(&w, "export_dir", s->export_dir);
    json_key(&w, "telemetry");
    json_begin_object(&w);
    w_bool(&w, "metrics", s->telemetry_metrics);
    w_bool(&w, "diagnostics", s->telemetry_diagnostics);
    w_int(&w, "hang_ms", s->hang_ms);
    json_end_object(&w);
    json_end_object(&w);
    array_push(out, (u8)'\n');
}

bool settings_equal(const Settings *a, const Settings *b) {
    ByteBuf x = {0}, y = {0};
    settings_write(a, &x);
    settings_write(b, &y);
    bool same = x.len == y.len && !memcmp(x.items, y.items, x.len);
    array_free(&x);
    array_free(&y);
    return same;
}

void settings_dir(char *out, usize cap) {
    const char *own = getenv("NEX_CONFIG_DIR");
    const char *xdg = getenv("XDG_CONFIG_HOME");
    const char *home = getenv("HOME");
    if (own && own[0])
        snprintf(out, cap, "%s", own);
    else if (xdg && xdg[0])
        snprintf(out, cap, "%s/nex", xdg);
    else
        snprintf(out, cap, "%s/.config/nex", home ? home : ".");
}

void settings_path(char *out, usize cap) {
    char dir[SETTINGS_PATH_MAX];
    settings_dir(dir, sizeof dir);
    snprintf(out, cap, "%s/settings.json", dir);
}
