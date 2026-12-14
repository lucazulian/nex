// MaxMind DB files: opening and looking up never reads outside the file, never loops for long
// and never asserts. The input is taken as a whole database, and also as a data section
// placed into a valid one, so lookups reach the decoder.
#include "base/arena.h"
#include "net/mmdb.h"

#include <stdlib.h>

static void probe(const u8 *data, usize size) {
    Arena *a = arena_new(0);
    Mmdb db;
    Str error;
    if (mmdb_open(&db, data, size, &error, a)) {
        static const IpAddr probes[] = {
            {4, {192, 0, 2, 1}}, {4, {0, 0, 0, 0}}, {6, {0x20, 0x01, 0x0d, 0xb8}}};
        for (usize i = 0; i < ARRAY_LEN(probes); i++) {
            GeoInfo g = {0};
            mmdb_geo(&db, probes[i], &g);
        }
    }
    arena_free(a);
}

int LLVMFuzzerTestOneInput(const u8 *data, usize size);
int LLVMFuzzerTestOneInput(const u8 *data, usize size) {
    probe(data, size);
    // A one-node tree whose records point at the start of the data section, then the input as
    // that section, then valid metadata.
    ByteBuf b = {0};
    MmdbEntry e = {ip_v4(0, 0, 0, 0), 0, "US", 1, "x"};
    mmdb_write(&b, &e, 1, "Fuzz");
    Arena *a = arena_new(0);
    Mmdb db;
    Str error;
    if (mmdb_open(&db, b.items, b.len, &error, a)) {
        usize meta = db.len; // where the marker starts
        ByteBuf c = {0};
        array_append(&c, b.items, db.data_start);
        array_append(&c, data, size);
        array_append(&c, b.items + meta, b.len - meta);
        probe(c.items, c.len);
        array_free(&c);
    }
    arena_free(a);
    array_free(&b);
    return 0;
}
