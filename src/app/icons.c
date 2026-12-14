// The interface's icons: icons/*.svg, Wye's drawings and a few of Nex's own, embedded at build
// time and drawn once per size into the atlas.
#include "app/app.h"

#include "base/svg.h"

#include <math.h>
#include <stdlib.h>

// CMake embeds every icon and lists them as X(name).
#include "icon_files.h"

#define X(name) extern const char k_icon_##name[];
UI_ICON_FILES(X)
#undef X
static const struct {
    const char *name;
    const char *svg;
} k_files[] = {
#define X(name) {#name, k_icon_##name},
    UI_ICON_FILES(X)
#undef X
};

// In the order of UiIcon.
static const char *const k_ui_icons[ICON_COUNT] = {
    "ui_sidebar", "ui_search", "ui_bolt",     "ui_error", "ui_warning", "ui_check",   "ui_bug",
    "ui_people",  "ui_spark",  "ui_database", "ui_zen",   "settings",   "server",     "lock",
    "key",        "terminal",  "archive",     "file",     "fit",        "ui_adapter", "ui_star",
    "ui_record",  "ui_bell",   "ui_chart",    "ui_list",  "ui_close"};

static Str icon_svg(UiIcon icon) {
    const char *name = (u32)icon < ICON_COUNT ? k_ui_icons[icon] : "file";
    for (usize i = 0; i < ARRAY_LEN(k_files); i++)
        if (!strcmp(k_files[i].name, name)) return str_from_cstr(k_files[i].svg);
    return S("");
}

// Drawings already in the atlas, by icon and size; emptied when the atlas starts again.
#define CACHE_SLOTS 128
static struct {
    u32 icon;
    int size;
    AtlasGlyph glyph;
} g_cache[CACHE_SLOTS];
static u32 g_cache_len, g_cache_atlas;

static AtlasGlyph drawing(App *app, UiIcon icon, int size) {
    u32 atlas = fontset_atlas_generation(app->fonts);
    if (atlas != g_cache_atlas) {
        g_cache_len = 0;
        g_cache_atlas = atlas;
    }
    for (u32 i = 0; i < g_cache_len; i++)
        if (g_cache[i].icon == (u32)icon && g_cache[i].size == size) return g_cache[i].glyph;
    if (g_cache_len == CACHE_SLOTS) g_cache_len = 0;
    usize n = (usize)size * (usize)size;
    u8 *alpha = malloc(n), *rgba = malloc(n * 4);
    ASSERT(alpha && rgba);
    svg_render(icon_svg(icon), size, alpha);
    for (usize i = 0; i < n; i++) memset(rgba + i * 4, alpha[i], 4);
    AtlasGlyph g = fontset_add_image(app->fonts, rgba, size, size);
    free(alpha);
    free(rgba);
    g_cache[g_cache_len].icon = (u32)icon;
    g_cache[g_cache_len].size = size;
    g_cache[g_cache_len].glyph = g;
    g_cache_len++;
    return g;
}

void icon_draw_size(App *app, UiIcon icon, f32 x, f32 y, f32 size, Color color) {
    int want = (int)CLAMP(roundf(size), 4, 256);
    AtlasGlyph g = drawing(app, icon, want);
    if (g.w) gfx_glyph(app->renderer, roundf(x), roundf(y), g.w, g.h, g.x, g.y, color, false);
}

// Centred in the box, at the size of the interface's text.
void icon_draw(App *app, UiIcon icon, RectF box, Color color) {
    f32 size = roundf(app->settings.font_size * app->scale * 1.12f);
    icon_draw_size(app, icon, box.x + (box.w - size) * 0.5f, box.y + (box.h - size) * 0.5f, size,
                   color);
}
