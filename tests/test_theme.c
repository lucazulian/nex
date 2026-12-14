#include "test.h"

#include "look/theme.h"

TEST(theme_builtins_have_every_color) {
    u32 n = theme_builtin_count();
    CHECK(n >= 20);
    CHECK_STR(str_from_cstr(theme_builtin_name(0)), S("nex-dark"));
    CHECK_STR(str_from_cstr(theme_builtin_name(1)), S("nex-light"));
    CHECK(theme_builtin_name(n) == NULL);
    for (u32 i = 0; i < n; i++) {
        ThemeSpec t;
        CHECK(theme_builtin(&t, str_from_cstr(theme_builtin_name(i))));
        CHECK_STR(str_from_cstr(t.name), str_from_cstr(theme_builtin_name(i)));
        for (u32 c = 0; c < THEME_COLOR_COUNT; c++)
            if (!(t.colors[c] & 0xff))
                test_fail(__FILE__, __LINE__, "%s: %s is invisible", t.name, theme_color_name(c));
    }
    ThemeSpec t;
    CHECK(!theme_builtin(&t, S("no-such-theme")));
}

TEST(theme_light_ones_say_so) {
    ThemeSpec t;
    CHECK(theme_builtin(&t, S("nex-light")));
    CHECK(t.light);
    CHECK(theme_builtin(&t, S("catppuccin-mocha")));
    CHECK(!t.light);
    CHECK_STR(str_from_cstr(theme_color_name(THEME_chart_in)), S("chart_in"));
    CHECK(theme_color_name(THEME_COLOR_COUNT) == NULL);
}
