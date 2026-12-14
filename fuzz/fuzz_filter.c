// Filters as a person types them: compiling refuses with a message or gives a filter whose
// canonical form compiles to the same text.
#include "base/arena.h"
#include "net/filter.h"

int LLVMFuzzerTestOneInput(const u8 *data, usize size);
int LLVMFuzzerTestOneInput(const u8 *data, usize size) {
    Arena *a = arena_new(0);
    Str error;
    Filter *f = filter_compile(a, (Str){(const char *)data, size}, &error);
    if (f) {
        Str canon = filter_format(a, f);
        Filter *g = filter_compile(a, canon, &error);
        ASSERT(g);
        ASSERT(str_eq(filter_format(a, g), canon));
        Packet p = {0};
        p.protocol = PROTO_TCP;
        p.ip_version = 4;
        p.src = ip_v4(10, 0, 0, 1), p.dst = ip_v4(192, 0, 2, 1);
        p.src_port = 50000, p.dst_port = 443;
        p.wire_len = 100;
        ASSERT(filter_match(f, &p) == filter_match(g, &p));
    } else {
        ASSERT(error.len > 0);
    }
    arena_free(a);
    return 0;
}
