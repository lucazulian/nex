#include "look/theme.h"

#include <stdio.h>

// Colors are 0xRRGGBB; the mapping adds the opacity. The table is Wye's (theme_palettes.c),
// with Wye's own two themes in front.
typedef struct Palette {
    const char *name;
    bool light;
    u32 bg;          // the content
    u32 surface;     // side panels, status bar, inactive tabs, popups
    u32 highlight;   // thin lines between bars
    u32 border;      // borders of panels and popups
    u32 fg;          // text
    u32 dim;         // secondary text
    u32 comment;     // tertiary text
    u32 accent;      // focus, selection, links of the interface
    u32 cursor;      // a second accent
    u32 cursor_line; // the band behind the row under the pointer
    u32 search;      // unused here; kept so the table reads as Wye's
    u32 red, orange, yellow, green, cyan, blue, magenta;
} Palette;

// clang-format off
static const Palette k_own[] = {
    {"nex-dark", false, 0x282c33, 0x2f343e, 0x363c46, 0x464b57, 0xacb2be, 0x878a98, 0x5d636f,
     0x74ade8, 0xe8af74, 0x2f343e, 0x74ade8,
     0xd07277, 0xbf956a, 0xdec184, 0xa1c181, 0x6eb4bf, 0x74ade8, 0xb477cf},
    {"nex-light", true, 0xfafafa, 0xf0f1f3, 0xe3e5e8, 0xd0d3d8, 0x24292e, 0x6a737d, 0x8a929b,
     0x1d6fe0, 0xb7791f, 0xeceef1, 0x1d6fe0,
     0xd03a3a, 0xc0601a, 0xb7791f, 0x2a9d4a, 0x1098ad, 0x1d6fe0, 0x7048e8},
};

static const Palette k_palettes[] = {
    {"tuicr-dark", false, 0x18181c, 0x1e1e1e, 0x2e2e33, 0x464646, 0xd2d2d2, 0xa0a0a0, 0x8c8c8c,
     0x5ac8ff, 0xffd25a, 0x28282d, 0x69592e,
     0xf05a5a, 0xf99157, 0xffd25a, 0x50dc78, 0x5adcf0, 0x5aaaff, 0xff8cdc},
    {"tuicr-light", true, 0xf5f3e8, 0xe6e4da, 0xd2d2dc, 0xc8c8dc, 0x1e1e1e, 0x505050, 0x646464,
     0x003c8c, 0x8c5000, 0xe1e1eb, 0xf5e08d,
     0xa00000, 0xa84a00, 0x8c5000, 0x006400, 0x006478, 0x003c8c, 0x640064},
    {"ayu-light", true, 0xfafafa, 0xf3f4f5, 0xebedf0, 0xd9d8d7, 0x5c6773, 0x828c99, 0xabb0b6,
     0x36a3d9, 0xff6a00, 0xebedf0, 0xf7e6a0,
     0xf07178, 0xfa8d3e, 0xe7c547, 0x86b300, 0x4cbf99, 0x36a3d9, 0xa37acc},
    {"ayu-mirage", false, 0x1f2430, 0x1a1f29, 0x293040, 0x3f4654, 0xcccac2, 0x707a8c, 0x6e7c8f,
     0xffa659, 0xffa659, 0x282e3b, 0x6d5f43,
     0xf27983, 0xffa659, 0xffcd66, 0x87d96c, 0x95e6cb, 0x73d0ff, 0xdfbfff},
    {"onedark", false, 0x282c34, 0x21252b, 0x3e4452, 0x3e4452, 0xabb2bf, 0x7f848e, 0x5c6370,
     0x61afef, 0xe5c07b, 0x2c313a, 0x6a604d,
     0xe06c75, 0xd19a66, 0xe5c07b, 0x98c379, 0x56b6c2, 0x61afef, 0xc678dd},
    {"github-light", true, 0xffffff, 0xf6f8fa, 0xd8dee4, 0xd0d7de, 0x1f2328, 0x6e7781, 0x6e7781,
     0x0969da, 0x9a6700, 0xddf4ff, 0xfff8c5,
     0xcf222e, 0xbc4c00, 0x9a6700, 0x1a7f37, 0x148282, 0x0969da, 0x8250df},
    {"github-dark", false, 0x0d1117, 0x161b22, 0x21262d, 0x30363d, 0xe6edf3, 0x8b949e, 0x8b949e,
     0x58a6ff, 0xd29922, 0x161b22, 0x4b3a0f,
     0xf85149, 0xffa657, 0xd29922, 0x3fb950, 0x56d4dd, 0x58a6ff, 0xa371f7},
    // Added and removed in blue and orange, as GitHub's colorblind theme does.
    {"github-dark-colorblind", false, 0x0d1117, 0x010409, 0x1e2630, 0x2a313c, 0xf0f6fc, 0x9198a1,
     0x656c76, 0x4493f8, 0xd29922, 0x151b23, 0x4b3a0f,
     0xf0883e, 0xffa657, 0xd29922, 0x58a6ff, 0x56d4dd, 0x79c0ff, 0xab7df8},
    {"catppuccin-latte", true, 0xeff1f5, 0xe6e9ef, 0xccd0da, 0xacb0be, 0x4c4f69, 0x8c8fa1, 0x9ca0b0,
     0x1e66f5, 0xfe640b, 0xccd0da, 0xead3b4,
     0xd20f39, 0xfe640b, 0xdf8e1d, 0x40a02b, 0x179299, 0x1e66f5, 0x8839ef},
    {"catppuccin-frappe", false, 0x303446, 0x292c3c, 0x414559, 0x626880, 0xc6d0f5, 0x838ba7,
     0x737994, 0x8caaee, 0xef9f76, 0x414559, 0x66605c,
     0xe78284, 0xef9f76, 0xe5c890, 0xa6d189, 0x81c8be, 0x8caaee, 0xca9ee6},
    {"catppuccin-macchiato", false, 0x24273a, 0x1e2030, 0x363a4f, 0x5b6078, 0xcad3f5, 0x8087a2,
     0x6e738d, 0x8aadf4, 0xf5a97f, 0x363a4f, 0x605a58,
     0xed8796, 0xf5a97f, 0xeed49f, 0xa6da95, 0x8bd5ca, 0x8aadf4, 0xc6a0f6},
    {"catppuccin-mocha", false, 0x1e1e2e, 0x181825, 0x313244, 0x585b70, 0xcdd6f4, 0x7f849c,
     0x6c7086, 0x89b4fa, 0xfab387, 0x313244, 0x5f5854,
     0xf38ba8, 0xfab387, 0xf9e2af, 0xa6e3a1, 0x94e2d5, 0x89b4fa, 0xcba6f7},
    {"gruvbox-dark", false, 0x1d2021, 0x282828, 0x3c3836, 0x504945, 0xd4be98, 0x928374, 0x7c6f64,
     0x8ec07c, 0xfe8019, 0x3c3836, 0x5f4f25,
     0xfb4934, 0xfe8019, 0xfabd2f, 0xb8bb26, 0x8ec07c, 0x83a598, 0xd3869b},
    {"gruvbox-light", true, 0xf9f5d7, 0xf5edca, 0xebdbb2, 0xddc7a1, 0x654735, 0x928374, 0xa89984,
     0x427b58, 0xaf3a03, 0xebdbb2, 0xe4ce9c,
     0x9d0006, 0xaf3a03, 0xb57614, 0x79740e, 0x427b58, 0x076678, 0x8f3f71},
    {"nord-dark", false, 0x2e3440, 0x3b4252, 0x434c5e, 0x4c566a, 0xd8dee9, 0x7b88a1, 0x616e88,
     0x88c0d0, 0x81a1c1, 0x3b4252, 0x666156,
     0xbf616a, 0xd08770, 0xebcb8b, 0xa3be8c, 0x8fbcbb, 0x81a1c1, 0xb48ead},
    // Nord's hues are pastels made for a dark background; on a light one they are darkened so
    // that text in them stays readable.
    {"nord-light", true, 0xeceff4, 0xe5e9f0, 0xd8dee9, 0xc5cdd9, 0x2e3440, 0x4c566a, 0x7b88a1,
     0x5e81ac, 0x5e81ac, 0xe5e9f0, 0xebe4d4,
     0xbf616a, 0xb85f3e, 0x9a7a2c, 0x5f7f45, 0x4b8584, 0x5e81ac, 0x9a6b92},
    {"nord-dark-high-contrast", false, 0x2e3440, 0x3b4252, 0x434c5e, 0x4c566a, 0xeceff4, 0x8f9bb3,
     0x7b88a1, 0x88c0d0, 0x81a1c1, 0x3b4252, 0x666156,
     0xbf616a, 0xd08770, 0xebcb8b, 0xa3be8c, 0x8fbcbb, 0x81a1c1, 0xb48ead},
    {"nord-light-high-contrast", true, 0xeceff4, 0xe5e9f0, 0xd8dee9, 0xb8c2d2, 0x2e3440, 0x434c5e,
     0x616e88, 0x5e81ac, 0x5e81ac, 0xe5e9f0, 0xebe4d4,
     0xa5434c, 0xa2502f, 0x86681f, 0x4d6d36, 0x3a7372, 0x4c6f9a, 0x86577e},
    {"solarized-light", true, 0xfdf6e3, 0xeee8d5, 0xeee8d5, 0x93a1a1, 0x586e75, 0x93a1a1, 0x93a1a1,
     0x268bd2, 0xcb4b16, 0xeee8d5, 0xe4d094,
     0xdc322f, 0xcb4b16, 0xb58900, 0x859900, 0x2aa198, 0x268bd2, 0x6c71c4},
    {"solarized-dark", false, 0x002b36, 0x073642, 0x073642, 0x586e75, 0x839496, 0x657b83,
     0x586e75, 0x268bd2, 0xcb4b16, 0x0f3c4b, 0x3f4c23,
     0xdc322f, 0xcb4b16, 0xb58900, 0x859900, 0x2aa198, 0x268bd2, 0x6c71c4},
    {"tokyo-night-storm", false, 0x24283b, 0x1f2335, 0x292e42, 0x414868, 0xc0caf5, 0x737aa2,
     0x565f89, 0x7aa2f7, 0xff9e64, 0x292e42, 0x3d59a1,
     0xf7768e, 0xff9e64, 0xe0af68, 0x9ece6a, 0x7dcfff, 0x7aa2f7, 0xbb9af7},
    {"tokyo-night-day", true, 0xe1e2e7, 0xd0d5e3, 0xc4c8da, 0xa8aecb, 0x3760bf, 0x6172b0, 0x848cb5,
     0x2e7de9, 0xb15c00, 0xd0d5e3, 0x7890dd,
     0xf52a65, 0xb15c00, 0x8c6c3e, 0x587539, 0x007197, 0x2e7de9, 0x7847bd},
    {"everforest-dark", false, 0x2d353b, 0x343f44, 0x3d484d, 0x56635f, 0xd3c6aa, 0x859289,
     0x7a8478, 0x83c092, 0xe69875, 0x343f44, 0x615d4f,
     0xe67e80, 0xe69875, 0xdbbc7f, 0xa7c080, 0x83c092, 0x7fbbb3, 0xd699b6},
    {"everforest-light", true, 0xfdf6e3, 0xf4f0d9, 0xe6e2cc, 0xbdc3af, 0x5c6a72, 0x829181,
     0xa6b0a0, 0x35a77c, 0xf57d26, 0xf4f0d9, 0xf4dc9e,
     0xf85552, 0xf57d26, 0xdfa000, 0x8da101, 0x35a77c, 0x3a94c5, 0xdf69ba},
};
// clang-format on

static const char *const k_color_names[THEME_COLOR_COUNT] = {
#define X(name) #name,
    THEME_COLORS(X)
#undef X
};

const char *theme_color_name(u32 index) {
    return index < THEME_COLOR_COUNT ? k_color_names[index] : NULL;
}

u32 theme_builtin_count(void) {
    return (u32)(ARRAY_LEN(k_own) + ARRAY_LEN(k_palettes));
}

static const Palette *palette_at(u32 index) {
    if (index < ARRAY_LEN(k_own)) return &k_own[index];
    index -= (u32)ARRAY_LEN(k_own);
    return index < ARRAY_LEN(k_palettes) ? &k_palettes[index] : NULL;
}

const char *theme_builtin_name(u32 index) {
    const Palette *p = palette_at(index);
    return p ? p->name : NULL;
}

static u32 opaque(u32 rgb) {
    return (rgb << 8) | 0xff;
}
static u32 alpha(u32 rgb, u32 a) {
    return (rgb << 8) | a;
}

bool theme_builtin(ThemeSpec *t, Str name) {
    const Palette *p = NULL;
    for (u32 i = 0; (p = palette_at(i)); i++)
        if (str_eq(name, str_from_cstr(p->name))) break;
    if (!p) return false;
    memset(t, 0, sizeof *t);
    snprintf(t->name, sizeof t->name, "%s", p->name);
    t->light = p->light;
    u32 *c = t->colors;
    bool light = p->light;
    c[THEME_background] = opaque(p->bg);
    c[THEME_text] = opaque(p->fg);
    c[THEME_dim] = opaque(p->dim);
    c[THEME_faint] = opaque(p->comment);
    c[THEME_panel] = opaque(p->surface);
    c[THEME_panel_border] = opaque(p->border);
    c[THEME_sidebar] = opaque(p->surface);
    c[THEME_sidebar_border] = opaque(p->border);
    c[THEME_tab_bar] = opaque(p->surface);
    c[THEME_tab_active] = opaque(p->bg);
    c[THEME_tab_active_text] = opaque(p->fg);
    c[THEME_tab_inactive_text] = opaque(p->dim);
    c[THEME_tab_indicator] = opaque(p->accent);
    c[THEME_tab_border] = opaque(p->highlight);
    c[THEME_status_bar] = opaque(p->surface);
    c[THEME_status_bar_border] = opaque(p->highlight);
    c[THEME_status_bar_text] = opaque(p->dim);
    c[THEME_accent] = opaque(p->accent);
    c[THEME_accent_text] = light ? 0xffffffff : opaque(p->bg);
    c[THEME_good] = opaque(p->green);
    c[THEME_warn] = opaque(p->yellow);
    c[THEME_bad] = opaque(p->red);
    c[THEME_selection] = alpha(p->accent, light ? 0x2e : 0x33);
    c[THEME_hover] = alpha(p->cursor_line, light ? 0xb3 : 0xbf);
    c[THEME_control] = alpha(p->dim, light ? 0x1f : 0x40);
    c[THEME_control_border] = opaque(p->border);
    c[THEME_scrollbar] = alpha(p->dim, light ? 0x59 : 0x4c);
    c[THEME_chart_in] = opaque(p->blue);
    c[THEME_chart_out] = opaque(p->orange);
    c[THEME_chart_grid] = alpha(p->dim, 0x30);
    c[THEME_chart_background] = alpha(p->surface, 0x99);
    c[THEME_favorite] = opaque(p->yellow);
    c[THEME_series0] = opaque(p->blue);
    c[THEME_series1] = opaque(p->green);
    c[THEME_series2] = opaque(p->orange);
    c[THEME_series3] = opaque(p->magenta);
    c[THEME_series4] = opaque(p->cyan);
    c[THEME_series5] = opaque(p->red);
    c[THEME_meter] = opaque(p->yellow);
    return true;
}
