// The theme, text, and the widgets the views are drawn with: buttons, switches, fields,
// cards, scroll bars. Drawn as Wye draws its own: rounded boxes from gfx_rect_styled, the
// interface's font, the accent for what is chosen.
#include "app/app.h"

#include "base/utf8.h"

#include <math.h>
#include <stdarg.h>
#include <stdio.h>

Theme g_theme;

static Color color_from_rgba(u32 v) {
    return (Color){(f32)(v >> 24) / 255.0f, (f32)((v >> 16) & 0xFF) / 255.0f,
                   (f32)((v >> 8) & 0xFF) / 255.0f, (f32)(v & 0xFF) / 255.0f};
}

void theme_apply(App *app) {
    const char *name = app->settings.theme;
    if (!strcmp(name, "system")) name = app->system_dark ? "nex-dark" : "nex-light";
    if (!theme_builtin(&app->theme, str_from_cstr(name))) theme_builtin(&app->theme, S("nex-dark"));
    Color *colors = (Color *)&g_theme;
    for (u32 i = 0; i < THEME_COLOR_COUNT; i++) colors[i] = color_from_rgba(app->theme.colors[i]);
    app->dirty = true;
}

Color color_mix(Color a, Color b, f32 t) {
    return (Color){a.r + (b.r - a.r) * t, a.g + (b.g - a.g) * t, a.b + (b.b - a.b) * t,
                   a.a + (b.a - a.a) * t};
}

f32 px(const App *app, f32 points) {
    return roundf(points * app->scale);
}

f32 text_width(FontSet *fonts, Str text) {
    return text.len ? fontset_shape(fonts, text)->width : 0;
}

static f32 draw_styled(App *app, FontSet *fonts, Str text, f32 x, f32 baseline, Color color,
                       f32 clip_left, f32 clip_right, u32 style) {
    if (!text.len) return x;
    const ShapedLine *line = fontset_shape_styled(fonts, text, style);
    for (u32 i = 0; i < line->count; i++) {
        const ShapedGlyph *g = &line->glyphs[i];
        f32 gx = x + g->x;
        if (gx > clip_right) break;
        if (gx + g->advance < clip_left) continue;
        // Subpixel positioning: a quarter of a pixel, and the glyph drawn at that offset.
        f32 whole = floorf(gx);
        u32 bin = (u32)((gx - whole) * FONT_SUBPIXEL_BINS + 0.5f);
        if (bin >= FONT_SUBPIXEL_BINS) {
            bin = 0;
            whole += 1;
        }
        AtlasGlyph ag = fontset_glyph(fonts, g->font, g->glyph_id, bin);
        if (ag.w == 0) continue;
        gfx_glyph(app->renderer, whole + (f32)ag.left, roundf(baseline + g->y) - (f32)ag.top,
                  (f32)ag.w, (f32)ag.h, (f32)ag.x, (f32)ag.y, color, ag.color);
    }
    return x + line->width;
}

f32 draw_text(App *app, FontSet *fonts, Str text, f32 x, f32 baseline, Color color, f32 clip_left,
              f32 clip_right) {
    return draw_styled(app, fonts, text, x, baseline, color, clip_left, clip_right, FONT_REGULAR);
}

f32 draw_text_bold(App *app, FontSet *fonts, Str text, f32 x, f32 baseline, Color color,
                   f32 clip_left, f32 clip_right) {
    return draw_styled(app, fonts, text, x, baseline, color, clip_left, clip_right, FONT_BOLD);
}

f32 digit_width_of(FontSet *fonts) {
    return text_width(fonts, S("0"));
}

Str text_fit(Arena *arena, FontSet *fonts, Str text, f32 room) {
    if (text_width(fonts, text) <= room) return text;
    Str dots = S("\xe2\x80\xa6");
    room -= text_width(fonts, dots);
    if (room <= 0) return S("");
    usize lo = 0, hi = text.len;
    while (lo < hi) {
        usize mid = lo + (hi - lo + 1) / 2;
        if (text_width(fonts, str_sub(text, 0, mid)) <= room)
            lo = mid;
        else
            hi = mid - 1;
    }
    while (lo > 0 && (text.ptr[lo] & 0xc0) == 0x80) lo--;
    while (lo > 0 && text.ptr[lo - 1] == ' ') lo--;
    return str_concat(arena, str_sub(text, 0, lo), dots);
}

void draw_label(App *app, FontSet *fonts, Str text, RectF box, int align, Color color) {
    ArenaMark scratch = scratch_begin(NULL);
    Str fit = text_fit(scratch.arena, fonts, text, box.w);
    FontMetrics m = fontset_metrics(fonts);
    f32 w = text_width(fonts, fit);
    f32 x = align == 1 ? box.x + (box.w - w) * 0.5f : align == 2 ? box.x + box.w - w : box.x;
    f32 baseline = roundf(box.y + (box.h - m.line_height) * 0.5f + m.baseline);
    draw_text(app, fonts, fit, roundf(x), baseline, color, box.x, box.x + box.w);
    scratch_end(scratch);
}

void draw_labelf(App *app, FontSet *fonts, RectF box, int align, Color color, const char *fmt,
                 ...) {
    char buf[512];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof buf, fmt, ap);
    va_end(ap);
    draw_label(app, fonts, str_from_cstr(buf), box, align, color);
}

bool hovered(const App *app, RectF rect) {
    return rect_contains(rect, app->mouse_x, app->mouse_y) && !app->about_open;
}

bool hit_add(App *app, RectF rect, const char *action, i64 arg, const char *tip) {
    Hit h = {.rect = rect, .action = action, .arg = arg, .tip = tip};
    array_push(&app->hits, h);
    return hovered(app, rect);
}

f32 button_width(App *app, Str text, bool icon) {
    f32 w = text_width(app->fonts, text) + px(app, 20);
    if (icon) w += px(app, text.len ? 22 : 10);
    return ceilf(w);
}

void button(App *app, RectF box, Str text, UiIcon icon, bool on, const char *action, i64 arg,
            const char *tip) {
    bool over = action ? hit_add(app, box, action, arg, tip) : false;
    Color fill = on ? g_theme.accent : over ? g_theme.hover : g_theme.control;
    if (over && on) fill = color_mix(g_theme.accent, g_theme.text, 0.12f);
    gfx_rect_styled(app->renderer, box, fill, px(app, 5), 0, fill);
    Color ink = on ? g_theme.accent_text : action ? g_theme.text : g_theme.dim;
    f32 x = box.x + px(app, 10);
    bool has_icon = icon != ICON_COUNT;
    if (has_icon) {
        f32 iw = text.len ? px(app, 18) : box.w - px(app, 20);
        icon_draw(app, icon, (RectF){text.len ? x : box.x, box.y, text.len ? iw : box.w, box.h},
                  ink);
        x += px(app, 22);
    }
    if (text.len) {
        RectF label = {x, box.y, box.x + box.w - x - px(app, 10), box.h};
        draw_label(app, app->fonts, text, label, has_icon ? 0 : 1, ink);
    }
}

void toggle(App *app, RectF row, Str label, bool on, const char *action, i64 arg) {
    bool over = hit_add(app, row, action, arg, NULL);
    if (over) gfx_rect_styled(app->renderer, row, g_theme.hover, px(app, 5), 0, g_theme.hover);
    f32 sw = px(app, 30), sh = px(app, 17);
    RectF track = {row.x + row.w - sw - px(app, 8), row.y + roundf((row.h - sh) * 0.5f), sw, sh};
    Color fill = on ? g_theme.accent : g_theme.control;
    gfx_rect_styled(app->renderer, track, fill, sh * 0.5f, MAX(1, px(app, 1)),
                    on ? g_theme.accent : g_theme.control_border);
    f32 knob = sh - px(app, 4);
    f32 kx = on ? track.x + track.w - knob - px(app, 2) : track.x + px(app, 2);
    gfx_rect_styled(app->renderer, (RectF){kx, track.y + px(app, 2), knob, knob},
                    on ? g_theme.accent_text : g_theme.dim, knob * 0.5f, 0, g_theme.dim);
    draw_label(app, app->fonts, label,
               (RectF){row.x + px(app, 8), row.y, track.x - row.x - px(app, 16), row.h}, 0,
               g_theme.text);
}

void field_set(Field *f, Str text) {
    usize n = MIN(text.len, sizeof f->text - 1);
    while (n > 0 && n < text.len && (text.ptr[n] & 0xc0) == 0x80) n--;
    memcpy(f->text, text.ptr, n);
    f->text[n] = 0;
    f->len = (u32)n;
    f->cursor = f->len;
}

Str field_str(const Field *f) {
    return (Str){f->text, f->len};
}

void focus_field(App *app, Field *f) {
    app->focus = f;
    app->caret_ns = app->now_ns;
    if (f) f->cursor = f->len;
    app->dirty = true;
}

void field_draw(App *app, RectF box, Field *f, Str placeholder, bool error) {
    bool focused = app->focus == f;
    hit_add(app, box, "focus-field", (i64)(uintptr_t)f, NULL);
    Color border = error ? g_theme.bad : focused ? g_theme.accent : g_theme.control_border;
    gfx_rect_styled(app->renderer, box, g_theme.background, px(app, 5), MAX(1, px(app, 1)), border);
    FontMetrics m = fontset_metrics(app->fonts);
    f32 pad = px(app, 8);
    RectF inner = {box.x + pad, box.y, box.w - 2 * pad, box.h};
    f32 baseline = roundf(box.y + (box.h - m.line_height) * 0.5f + m.baseline);
    // The text scrolls so the caret stays in view.
    Str text = field_str(f);
    f32 caret_x = text_width(app->fonts, str_sub(text, 0, f->cursor));
    f32 shift = focused ? MAX(0, caret_x - inner.w + px(app, 2)) : 0;
    gfx_clip(app->renderer, &inner);
    if (!f->len && !focused)
        draw_text(app, app->fonts, placeholder, inner.x, baseline, g_theme.faint, inner.x,
                  inner.x + inner.w);
    else
        draw_text(app, app->fonts, text, inner.x - shift, baseline, g_theme.text, inner.x,
                  inner.x + inner.w);
    if (focused) {
        // Steady while typing, then blinking.
        u64 since = app->now_ns - app->caret_ns;
        bool show = since < 500000000u || (since / 530000000u) % 2 == 0;
        if (show)
            gfx_rect(app->renderer,
                     (RectF){roundf(inner.x + caret_x - shift), box.y + px(app, 5),
                             MAX(1, px(app, 1.5f)), box.h - px(app, 10)},
                     g_theme.accent);
    }
    gfx_clip(app->renderer, NULL);
}

static u32 prev_char(const Field *f, u32 at) {
    while (at > 0 && (f->text[at - 1] & 0xc0) == 0x80) at--;
    return at > 0 ? at - 1 : 0;
}

static u32 next_char(const Field *f, u32 at) {
    if (at >= f->len) return f->len;
    at++;
    while (at < f->len && (f->text[at] & 0xc0) == 0x80) at++;
    return at;
}

static void field_insert(Field *f, Str s) {
    usize room = sizeof f->text - 1 - f->len;
    usize n = MIN(s.len, room);
    while (n > 0 && n < s.len && (s.ptr[n] & 0xc0) == 0x80) n--;
    memmove(f->text + f->cursor + n, f->text + f->cursor, f->len - f->cursor);
    memcpy(f->text + f->cursor, s.ptr, n);
    f->len += (u32)n;
    f->cursor += (u32)n;
    f->text[f->len] = 0;
}

static void field_delete(Field *f, u32 from, u32 to) {
    if (from >= to) return;
    memmove(f->text + from, f->text + to, f->len - to);
    f->len -= to - from;
    f->cursor = from;
    f->text[f->len] = 0;
}

bool field_event(App *app, Field *f, const Event *ev) {
    bool cmd = (ev->mods & (MOD_SUPER | MOD_CTRL)) != 0;
    if (ev->kind == EV_TEXT) {
        if (cmd) return false;
        // One line: control characters are left out.
        char clean[1024];
        usize n = 0;
        for (const char *p = ev->text; *p && n + 1 < sizeof clean; p++)
            if ((u8)*p >= 0x20 && *p != 0x7f) clean[n++] = *p;
        field_insert(f, (Str){clean, n});
    } else if (ev->kind == EV_KEY_DOWN) {
        switch (ev->key) {
        case KEY_BACKSPACE:
            field_delete(f, cmd ? 0 : prev_char(f, f->cursor), f->cursor);
            break;
        case KEY_DELETE:
            field_delete(f, f->cursor, next_char(f, f->cursor));
            break;
        case KEY_LEFT:
            f->cursor = cmd ? 0 : prev_char(f, f->cursor);
            break;
        case KEY_RIGHT:
            f->cursor = cmd ? f->len : next_char(f, f->cursor);
            break;
        case KEY_HOME:
            f->cursor = 0;
            break;
        case KEY_END:
            f->cursor = f->len;
            break;
        case 'a':
            if (!cmd) return false;
            f->cursor = f->len; // no selection: the caret goes to the end
            break;
        case 'v': {
            if (!cmd) return false;
            ArenaMark scratch = scratch_begin(NULL);
            Str clip = clipboard_get(scratch.arena);
            usize nl = str_find_char(clip, '\n');
            field_insert(f, str_sub(clip, 0, nl));
            scratch_end(scratch);
            break;
        }
        case 'c':
            if (!cmd) return false;
            clipboard_set(field_str(f));
            app_set_status(app, "copied");
            break;
        default:
            return false;
        }
    } else {
        return false;
    }
    app->caret_ns = app->now_ns;
    app->dirty = true;
    return true;
}

f32 section_title(App *app, f32 x, f32 y, f32 w, const char *title) {
    FontMetrics m = fontset_metrics(app->small);
    draw_text_bold(app, app->small, str_from_cstr(title), x, y + m.baseline, g_theme.dim, x, x + w);
    return y + m.line_height + px(app, 6);
}

void card(App *app, RectF box) {
    gfx_rect_styled(app->renderer, box, g_theme.panel, px(app, 8), MAX(1, px(app, 1)),
                    g_theme.panel_border);
}

f32 clamp_scroll(f32 scroll, f32 content, f32 view) {
    return CLAMP(scroll, 0, MAX(0, content - view));
}

void scrollbar(App *app, RectF view, f32 content, f32 scroll) {
    if (content <= view.h) return;
    f32 w = px(app, 4), h = MAX(px(app, 24), view.h * view.h / content);
    f32 y = view.y + (view.h - h) * (scroll / (content - view.h));
    gfx_rect_styled(app->renderer, (RectF){view.x + view.w - w - px(app, 2), y, w, h},
                    g_theme.scrollbar, w * 0.5f, 0, g_theme.scrollbar);
}

void app_set_status(App *app, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(app->status, sizeof app->status, fmt, ap);
    va_end(ap);
    app->status_until_ns = app->now_ns + 6000000000ull;
    app->dirty = true;
}
