// Settings files as people edit them: a file that parses gives settings that write and parse
// back to themselves; one that does not leaves the settings as they were.
#include "base/arena.h"
#include "traffic/settings.h"

int LLVMFuzzerTestOneInput(const u8 *data, usize size);
int LLVMFuzzerTestOneInput(const u8 *data, usize size) {
    Arena *a = arena_new(0);
    Settings s, before;
    settings_default(&s);
    before = s;
    Str error;
    if (settings_parse(&s, (Str){(const char *)data, size}, a, &error)) {
        ByteBuf b = {0};
        settings_write(&s, &b);
        Settings back;
        settings_default(&back);
        ASSERT(settings_parse(&back, (Str){(const char *)b.items, b.len}, a, &error));
        ASSERT(settings_equal(&s, &back));
        array_free(&b);
    } else {
        ASSERT(settings_equal(&s, &before));
    }
    arena_free(a);
    return 0;
}
