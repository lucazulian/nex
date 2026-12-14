#include "test.h"

#include "traffic/settings.h"

#include <stdlib.h>

TEST(settings_defaults) {
    Settings s;
    settings_default(&s);
    CHECK_STR(str_from_cstr(s.theme), S("system"));
    CHECK_EQ(s.chart_seconds, 60);
    CHECK(s.reverse_dns);
    CHECK(!s.promiscuous);
    CHECK_EQ(s.favorite_count, 0);
}

TEST(settings_parse_and_clamp) {
    Settings s;
    settings_default(&s);
    Arena *a = arena_new(0);
    Str error;
    Str json = S("{ // comments are allowed\n"
                 "\"theme\": \"nord-dark\", \"font_size\": 99, \"unknown\": 1,\n"
                 "\"capture\": {\"device\": \"en0\", \"filter\": \"tcp\", \"snaplen\": 1},\n"
                 "\"notifications\": {\"packets\": {\"enabled\": true, \"threshold\": 0}},\n"
                 "\"hosts\": {\"favorites\": [\"192.0.2.1\", \"bad\", 3, \"2001:DB8::1\"]},\n"
                 "\"chart\": {\"seconds\": 100000, \"unit\": \"packets\"},\n}");
    CHECK(settings_parse(&s, json, a, &error));
    CHECK_STR(str_from_cstr(s.theme), S("nord-dark"));
    CHECK(s.font_size == 24);
    CHECK_STR(str_from_cstr(s.device), S("en0"));
    CHECK_STR(str_from_cstr(s.filter), S("tcp"));
    CHECK_EQ(s.snaplen, 64);
    CHECK(s.notify_packets);
    CHECK_EQ(s.packets_per_s, 1);
    CHECK_EQ(s.favorite_count, 2);
    CHECK_STR(str_from_cstr(s.favorites[1]), S("2001:db8::1"));
    CHECK_EQ(s.chart_seconds, 3600);
    CHECK(s.chart_packets);
    arena_free(a);
}

TEST(settings_that_do_not_parse_change_nothing) {
    Settings s, before;
    settings_default(&s);
    before = s;
    Arena *a = arena_new(0);
    Str error;
    CHECK(!settings_parse(&s, S("{\"theme\": \"nord-dark\""), a, &error));
    CHECK(error.len > 0);
    CHECK(settings_equal(&s, &before));
    CHECK(!settings_parse(&s, S("[1, 2]"), a, &error));
    CHECK(settings_equal(&s, &before));
    arena_free(a);
}

TEST(settings_write_and_read_back) {
    Settings s, back;
    settings_default(&s);
    snprintf(s.theme, sizeof s.theme, "gruvbox-light");
    snprintf(s.filter, sizeof s.filter, "host \"x\" \\ y");
    s.notify_bytes = true;
    s.bytes_per_s = 123456789;
    s.favorite_count = 1;
    snprintf(s.favorites[0], IP_TEXT_MAX, "192.0.2.7");
    s.font_size = 15.5f;
    ByteBuf b = {0};
    settings_write(&s, &b);
    settings_default(&back);
    Arena *a = arena_new(0);
    Str error;
    CHECK(settings_parse(&back, (Str){(const char *)b.items, b.len}, a, &error));
    CHECK(settings_equal(&s, &back));
    CHECK_STR(str_from_cstr(back.filter), str_from_cstr(s.filter));
    arena_free(a);
    array_free(&b);
}

TEST(settings_folder_follows_the_environment) {
    char *old = getenv("NEX_CONFIG_DIR") ? strdup(getenv("NEX_CONFIG_DIR")) : NULL;
    setenv("NEX_CONFIG_DIR", "/tmp/nex-config", 1);
    char path[600];
    settings_path(path, sizeof path);
    CHECK_STR(str_from_cstr(path), S("/tmp/nex-config/settings.json"));
    if (old) {
        setenv("NEX_CONFIG_DIR", old, 1);
        free(old);
    } else {
        unsetenv("NEX_CONFIG_DIR");
    }
}

TEST(settings_telemetry) {
    Settings s;
    settings_default(&s);
    CHECK(s.telemetry_metrics && s.telemetry_diagnostics);
    CHECK_EQ(s.hang_ms, 2000);
    Arena *a = arena_new(0);
    Str error;
    CHECK(settings_parse(&s, S("{\"telemetry\": false}"), a, &error));
    CHECK(!s.telemetry_metrics && !s.telemetry_diagnostics);
    CHECK(settings_parse(&s, S("{\"telemetry\": {\"metrics\": true, \"hang_ms\": 5}}"), a, &error));
    CHECK(s.telemetry_metrics && !s.telemetry_diagnostics);
    CHECK_EQ(s.hang_ms, 100);
    CHECK(settings_parse(&s, S("{\"telemetry\": {\"hang_ms\": -1}}"), a, &error));
    CHECK_EQ(s.hang_ms, 0);
    arena_free(a);
}

TEST(settings_what_packets_carry) {
    Settings s;
    settings_default(&s);
    CHECK_EQ(s.payload_bytes, 256);
    CHECK(s.dissect && s.streams);
    Arena *a = arena_new(0);
    Str error;
    CHECK(settings_parse(&s,
                         S("{\"capture\": {\"payload_bytes\": 5000, \"streams\": false, "
                           "\"stream_kb\": 1, \"streams_mb\": 99999}}"),
                         a, &error));
    CHECK_EQ(s.payload_bytes, 1024);
    CHECK(!s.streams);
    CHECK_EQ(s.stream_kb, 16);
    CHECK_EQ(s.streams_mb, 2048);
    arena_free(a);
}
