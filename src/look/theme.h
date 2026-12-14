// look/theme: the colors Nex is drawn in. The built-in themes are Wye's: nex-dark and
// nex-light (Wye's own two) and the palettes Wye ships (Catppuccin, Gruvbox, Nord, Solarized,
// Tokyo Night, GitHub, Ayu, Everforest...), each mapped onto the same named colors. Headless:
// a theme is numbers, which src/app turns into what the renderer takes.
#ifndef NEX_THEME_H
#define NEX_THEME_H

#include "base/base.h"
#include "base/str.h"

// clang-format off
#define THEME_COLORS(X) \
    X(background)        /* the content behind everything */ \
    X(text)              \
    X(dim)               /* secondary text */ \
    X(faint)             /* tertiary text, hints */ \
    X(panel)             /* raised surfaces: cards, popups */ \
    X(panel_border)      \
    X(sidebar)           \
    X(sidebar_border)    \
    X(tab_bar)           \
    X(tab_active)        \
    X(tab_active_text)   \
    X(tab_inactive_text) \
    X(tab_indicator)     \
    X(tab_border)        \
    X(status_bar)        \
    X(status_bar_border) \
    X(status_bar_text)   \
    X(accent)            \
    X(accent_text)       /* text on the accent */ \
    X(good)              \
    X(warn)              \
    X(bad)               \
    X(selection)         /* the chosen row */ \
    X(hover)             /* the row under the pointer */ \
    X(control)           /* buttons, fields */ \
    X(control_border)    \
    X(scrollbar)         \
    X(chart_in)          /* incoming traffic */ \
    X(chart_out)         /* outgoing traffic */ \
    X(chart_grid)        \
    X(chart_background)  \
    X(favorite)          \
    X(series0) X(series1) X(series2) X(series3) X(series4) X(series5) \
    X(meter)             /* the frame meter */
// clang-format on

enum {
#define X(name) THEME_##name,
    THEME_COLORS(X)
#undef X
        THEME_COLOR_COUNT
};

typedef struct ThemeSpec {
    char name[64];
    bool light;
    u32 colors[THEME_COLOR_COUNT]; // 0xRRGGBBAA
} ThemeSpec;

// False for an unknown name.
bool theme_builtin(ThemeSpec *t, Str name);
// The name of the index-th built-in theme, nex-dark first; NULL past the last.
const char *theme_builtin_name(u32 index);
u32 theme_builtin_count(void);
// The name of a color ("chart_in"), for tests and the documentation.
const char *theme_color_name(u32 index);

#endif
