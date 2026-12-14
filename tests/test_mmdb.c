#include "test.h"

#include "net/mmdb.h"

#include <stdlib.h>

static IpAddr parse(const char *s) {
    IpAddr ip = {0};
    CHECK(ip_parse(str_from_cstr(s), &ip));
    return ip;
}

static void sample(ByteBuf *out) {
    MmdbEntry e[] = {
        {parse("192.0.2.0"), 24, "US", 64500, "Example Cloud"},
        {parse("198.51.100.0"), 25, "DE", 0, NULL},
        {parse("2001:db8::"), 32, NULL, 64503, "Example Video"},
        {parse("203.0.113.53"), 32, "CH", 64502, "Example Resolvers"},
    };
    mmdb_write(out, e, ARRAY_LEN(e), "Nex-Test");
}

TEST(mmdb_finds_countries_and_asns) {
    ByteBuf b = {0};
    sample(&b);
    Arena *a = arena_new(0);
    Mmdb db;
    Str error;
    CHECK(mmdb_open(&db, b.items, b.len, &error, a));
    CHECK_STR(str_from_cstr(db.database_type), S("Nex-Test"));
    CHECK_EQ(db.record_size, 28);
    CHECK_EQ(db.ip_version, 6);
    GeoInfo g = {0};
    CHECK(mmdb_geo(&db, parse("192.0.2.77"), &g));
    CHECK_STR(str_from_cstr(g.country), S("US"));
    CHECK_EQ(g.asn, 64500);
    CHECK_STR(str_from_cstr(g.as_org), S("Example Cloud"));
    memset(&g, 0, sizeof g);
    CHECK(mmdb_geo(&db, parse("198.51.100.127"), &g));
    CHECK_STR(str_from_cstr(g.country), S("DE"));
    CHECK_EQ(g.asn, 0);
    CHECK(!mmdb_geo(&db, parse("198.51.100.128"), &g)); // outside the /25
    memset(&g, 0, sizeof g);
    CHECK(mmdb_geo(&db, parse("2001:db8:1234::1"), &g));
    CHECK_EQ(g.asn, 64503);
    CHECK_STR(str_from_cstr(g.country), S(""));
    CHECK(mmdb_geo(&db, parse("203.0.113.53"), &g));
    CHECK(!mmdb_geo(&db, parse("203.0.113.54"), &g));
    CHECK(!mmdb_geo(&db, parse("8.8.8.8"), &g));
    arena_free(a);
    array_free(&b);
}

TEST(mmdb_reads_paths_of_maps) {
    ByteBuf b = {0};
    sample(&b);
    Arena *a = arena_new(0);
    Mmdb db;
    Str error;
    CHECK(mmdb_open(&db, b.items, b.len, &error, a));
    usize at;
    CHECK(mmdb_find(&db, parse("192.0.2.1"), &at));
    static const char *const path[] = {"country", "iso_code"};
    MmdbValue v;
    CHECK(mmdb_get(&db, at, path, 2, &v));
    CHECK_EQ(v.type, MMDB_STRING);
    CHECK_STR(v.string, S("US"));
    CHECK(mmdb_get(&db, at, path, 1, &v));
    CHECK_EQ(v.type, MMDB_MAP);
    CHECK_EQ(v.size, 1);
    static const char *const missing[] = {"city", "names"};
    CHECK(!mmdb_get(&db, at, missing, 2, &v));
    arena_free(a);
    array_free(&b);
}

TEST(mmdb_refuses_what_is_not_a_database) {
    Arena *a = arena_new(0);
    Mmdb db;
    Str error;
    static const u8 junk[] = "this is not a database";
    CHECK(!mmdb_open(&db, junk, sizeof junk, &error, a));
    CHECK_STR(error, S("not a MaxMind DB file"));
    // The marker with metadata that is not a map.
    u8 bad[32] = {0};
    static const u8 marker[] = {0xab, 0xcd, 0xef, 'M', 'a', 'x', 'M',
                                'i',  'n',  'd',  '.', 'c', 'o', 'm'};
    memcpy(bad + 4, marker, sizeof marker);
    bad[18] = 0x41; // a string of one byte
    CHECK(!mmdb_open(&db, bad, sizeof bad, &error, a));
    CHECK(error.len > 0);
    // A lookup on a database never opened finds nothing.
    Mmdb none = {0};
    usize at;
    CHECK(!mmdb_find(&none, parse("192.0.2.1"), &at));
    arena_free(a);
}

TEST(mmdb_survives_a_cut_file) {
    ByteBuf b = {0};
    sample(&b);
    Arena *a = arena_new(0);
    // Every cut of the file either fails to open or answers without reading past its end
    // (ASan checks the second).
    for (usize len = 0; len < b.len; len += 7) {
        u8 *copy = malloc(len ? len : 1);
        memcpy(copy, b.items, len);
        Mmdb db;
        Str error;
        if (mmdb_open(&db, copy, len, &error, a)) {
            GeoInfo g = {0};
            mmdb_geo(&db, parse("192.0.2.1"), &g);
            mmdb_geo(&db, parse("2001:db8::1"), &g);
        }
        free(copy);
    }
    arena_free(a);
    array_free(&b);
}
