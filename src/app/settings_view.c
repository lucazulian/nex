// The Settings tab: the theme, the alerts, the hosts' names and places, the capture, the chart
// and where exports go. Every change is kept in settings.json at once, and takes effect at once.
#include "app/app.h"

#include <math.h>
#include <stdio.h>

static const u32 k_ranges[] = {30, 60, 300, 900, 3600};
static const char *const k_range_names[] = {"30 s", "1 min", "5 min", "15 min", "1 h"};

static f32 group(App *app, f32 x, f32 y, f32 w, const char *title) {
    return section_title(app, x, y, w, title);
}

// A labelled field with a button after it.
static f32 path_row(App *app, f32 x, f32 y, f32 w, const char *label, Field *f,
                    const char *placeholder, const char *action, const char *tip) {
    f32 rh = px(app, 30), lw = px(app, 170);
    draw_label(app, app->fonts, str_from_cstr(label), (RectF){x + px(app, 8), y, lw, rh}, 0,
               g_theme.text);
    Str apply = S("Apply");
    f32 bw = button_width(app, apply, false);
    field_draw(app, (RectF){x + lw, y, w - lw - bw - px(app, 8), rh}, f, str_from_cstr(placeholder),
               false);
    button(app, (RectF){x + w - bw, y, bw, rh}, apply, ICON_COUNT, false, action, 0, tip);
    return y + rh + px(app, 8);
}

// A threshold: a switch, then the number.
static f32 alert_row(App *app, f32 x, f32 y, f32 w, const char *label, bool on, Field *f,
                     const char *toggle_action, const char *apply_action, const char *unit) {
    f32 rh = px(app, 30), tw = w * 0.5f;
    toggle(app, (RectF){x, y, tw - px(app, 12), rh}, str_from_cstr(label), on, toggle_action, 0);
    Str apply = S("Apply");
    f32 bw = button_width(app, apply, false), uw = text_width(app->small, str_from_cstr(unit));
    f32 fw = w - tw - bw - uw - px(app, 24);
    field_draw(app, (RectF){x + tw, y, fw, rh}, f, S("a number"), false);
    draw_label(app, app->small, str_from_cstr(unit),
               (RectF){x + tw + fw + px(app, 8), y, uw + 2, rh}, 0, g_theme.dim);
    button(app, (RectF){x + w - bw, y, bw, rh}, apply, ICON_COUNT, false, apply_action, 0, NULL);
    return y + rh + px(app, 6);
}

void settings_draw(App *app, RectF box) {
    Renderer *r = app->renderer;
    Settings *s = &app->settings;
    f32 pad = px(app, 20);
    f32 w = MIN(box.w - 2 * pad, px(app, 760));
    f32 x = roundf(box.x + (box.w - w) * 0.5f);
    RectF view = {box.x, box.y, box.w, box.h};
    f32 y0 = box.y + pad - app->settings_scroll, y = y0;
    FontMetrics tm = fontset_metrics(app->title);
    draw_text_bold(app, app->title, S("Settings"), x, y + tm.baseline, g_theme.text, x, x + w);
    char path[600], line[700];
    settings_path(path, sizeof path);
    snprintf(line, sizeof line, "Kept in %s", path);
    draw_label(app, app->small, str_from_cstr(line), (RectF){x, y + tm.line_height, w, px(app, 18)},
               0, g_theme.dim);
    y += tm.line_height + px(app, 30);

    // Appearance: the themes as a grid of swatches.
    y = group(app, x, y, w, "APPEARANCE");
    u32 count = theme_builtin_count() + 1;
    f32 cols = MAX(1, floorf(w / px(app, 182))), cw = (w - (cols - 1) * px(app, 8)) / cols;
    f32 ch = px(app, 34);
    for (u32 i = 0; i < count; i++) {
        const char *name = i == 0 ? "system" : theme_builtin_name(i - 1);
        f32 cx = x + (f32)(i % (u32)cols) * (cw + px(app, 8));
        f32 cy = y + (f32)(i / (u32)cols) * (ch + px(app, 6));
        RectF cell = {cx, cy, cw, ch};
        bool on = !strcmp(s->theme, name);
        bool over = hit_add(app, cell, "theme", (i64)i, NULL);
        gfx_rect_styled(r, cell,
                        on     ? g_theme.selection
                        : over ? g_theme.hover
                               : g_theme.panel,
                        px(app, 6), MAX(1, px(app, on ? 2 : 1)),
                        on ? g_theme.accent : g_theme.panel_border);
        // Its colors: the background, the panel, and the accent and the two directions.
        ThemeSpec t;
        if (i == 0 || !theme_builtin(&t, str_from_cstr(name)))
            theme_builtin(&t, str_from_cstr(app->system_dark ? "nex-dark" : "nex-light"));
        static const u32 swatch[] = {THEME_background, THEME_panel, THEME_accent, THEME_chart_in,
                                     THEME_chart_out};
        f32 sx = cell.x + px(app, 8), sz = px(app, 12);
        for (usize k = 0; k < ARRAY_LEN(swatch); k++) {
            u32 v = t.colors[swatch[k]];
            Color c = {(f32)(v >> 24) / 255.0f, (f32)((v >> 16) & 0xff) / 255.0f,
                       (f32)((v >> 8) & 0xff) / 255.0f, 1};
            gfx_rect_styled(
                r, (RectF){sx + (f32)k * (sz - px(app, 3)), cell.y + (ch - sz) * 0.5f, sz, sz}, c,
                sz * 0.5f, MAX(1, px(app, 1)), g_theme.panel_border);
        }
        draw_label(app, app->small, str_from_cstr(name),
                   (RectF){sx + px(app, 56), cell.y, cell.w - px(app, 70), ch}, 0, g_theme.text);
    }
    y += ceilf((f32)count / cols) * (ch + px(app, 6)) + px(app, 8);
    f32 rh = px(app, 30);
    draw_labelf(app, app->fonts, (RectF){x + px(app, 8), y, px(app, 200), rh}, 0, g_theme.text,
                "Text size  %.0f pt", (double)s->font_size);
    button(app, (RectF){x + px(app, 210), y, px(app, 30), rh}, S("−"), ICON_COUNT, false,
           "font-smaller", 0, "Smaller (⌘−)");
    button(app, (RectF){x + px(app, 246), y, px(app, 30), rh}, S("+"), ICON_COUNT, false,
           "font-larger", 0, "Larger (⌘+)");
    y += rh + px(app, 6);
    toggle(app, (RectF){x, y, w, rh}, S("Performance meters in the status bar"), s->frame_meter,
           "toggle-frame-meter", 0);
    y += rh + px(app, 20);

    y = group(app, x, y, w, "NOTIFICATIONS");
    y = alert_row(app, x, y, w, "Packets per second over", s->notify_packets, &app->packets_field,
                  "toggle-alert-packets", "apply-packets-threshold", "packets/s");
    y = alert_row(app, x, y, w, "Bytes per second over", s->notify_bytes, &app->bytes_field,
                  "toggle-alert-bytes", "apply-bytes-threshold", "bytes/s");
    toggle(app, (RectF){x, y, w, rh}, S("A favorite host exchanges data"), s->notify_favorites,
           "toggle-alert-favorites", 0);
    y += rh + px(app, 6);
    toggle(app, (RectF){x, y, w, rh}, S("A host on the blacklist is seen"), s->notify_blacklisted,
           "toggle-alert-blacklisted", 0);
    y += rh + px(app, 6);
    toggle(app, (RectF){x, y, w, rh}, S("With a sound"), s->notify_sound, "toggle-alert-sound", 0);
    y += rh + px(app, 6);
    toggle(app, (RectF){x, y, w, rh},
           S("As a notification of the system, when Nex is not in front"), s->notify_system,
           "toggle-alert-system", 0);
    y += rh + px(app, 20);

    y = group(app, x, y, w, "HOSTS");
    toggle(app, (RectF){x, y, w, rh}, S("Look up their names (reverse DNS)"), s->reverse_dns,
           "toggle-reverse-dns", 0);
    y += rh + px(app, 6);
    y = path_row(app, x, y, w, "Country database", &app->country_field,
                 "a .mmdb file: DB-IP's or GeoLite2's country database", "apply-geo",
                 "Read the databases again");
    y = path_row(app, x, y, w, "ASN database", &app->asn_field,
                 "a .mmdb file: DB-IP's or GeoLite2's ASN database", "apply-geo",
                 "Read the databases again");
    if (app->geo_error[0]) {
        draw_label(app, app->small, str_from_cstr(app->geo_error),
                   (RectF){x + px(app, 170), y - px(app, 4), w - px(app, 170), px(app, 18)}, 0,
                   g_theme.bad);
        y += px(app, 18);
    }
    y = path_row(app, x, y, w, "Blacklist", &app->blacklist_field,
                 "a file of addresses and prefixes, one a line", "apply-blacklist",
                 "Read the blacklist again");
    if (s->blacklist[0]) {
        snprintf(line, sizeof line, "%u addresses and prefixes", app->blacklist_count);
        draw_label(app, app->small, str_from_cstr(line),
                   (RectF){x + px(app, 170), y - px(app, 4), w, px(app, 18)}, 0, g_theme.dim);
        y += px(app, 18);
    }
    y += px(app, 14);

    y = group(app, x, y, w, "CAPTURE");
    toggle(app, (RectF){x, y, w, rh}, S("Promiscuous mode: frames meant for other machines too"),
           s->promiscuous, "toggle-promiscuous", 0);
    y += rh + px(app, 6);
    y = path_row(app, x, y, w, "Exports go to", &app->export_field, "the Downloads folder",
                 "apply-export-dir", "Where reports and recordings go");
    y += px(app, 14);

    y = group(app, x, y, w, "WHAT PACKETS CARRY");
    toggle(app, (RectF){x, y, w, rh},
           S("Read DNS, HTTP, TLS and QUIC: names asked for, requests, server names"), s->dissect,
           "toggle-dissect", 0);
    y += rh + px(app, 6);
    toggle(app, (RectF){x, y, w, rh}, S("Put conversations back together (TCP and UDP)"),
           s->streams, "toggle-streams", 0);
    y += rh + px(app, 6);
    // Choices as buttons, as the chart's range: what each costs is the note after them.
    static const u32 payloads[] = {0, 64, 256, 1024};
    static const u32 streams[] = {64, 256, 1024, 4096};
    for (int row = 0; row < 2; row++) {
        f32 cx = x + px(app, 8);
        draw_label(app, app->fonts, row ? S("Of each conversation") : S("Bytes of each packet"),
                   (RectF){cx, y, px(app, 170), rh}, 0, g_theme.text);
        cx += px(app, 174);
        for (int i = 0; i < 4; i++) {
            char label[24];
            u32 v = row ? streams[i] : payloads[i];
            if (row)
                snprintf(label, sizeof label, v >= 1024 ? "%u MB" : "%u KB",
                         v >= 1024 ? v / 1024 : v);
            else
                snprintf(label, sizeof label, v ? "%u" : "none", v);
            Str t = str_from_cstr(label);
            f32 bw = button_width(app, t, false);
            bool on = row ? s->stream_kb == v : s->payload_bytes == v;
            button(app, (RectF){cx, y, bw, rh}, t, ICON_COUNT, on,
                   row ? "stream-kb" : "payload-bytes", v, NULL);
            cx += bw + px(app, 6);
        }
        char note[96];
        if (row)
            snprintf(note, sizeof note, "each direction; %u MB at most in all", s->streams_mb);
        else
            snprintf(note, sizeof note, "about %u MB for the 200,000 packets of the log",
                     (u32)((u64)s->payload_bytes * TRAFFIC_PACKET_LOG >> 20));
        draw_label(app, app->small, str_from_cstr(note),
                   (RectF){cx + px(app, 6), y, x + w - cx - px(app, 6), rh}, 0, g_theme.dim);
        y += rh + px(app, 6);
    }
    draw_label(app, app->small,
               S("Kept in memory while the capture is open, never written but by a recording. "
                 "Changes apply to the next capture."),
               (RectF){x + px(app, 8), y, w, px(app, 18)}, 0, g_theme.faint);
    y += px(app, 32);

    y = group(app, x, y, w, "CHART");
    f32 bx = x + px(app, 8);
    draw_label(app, app->fonts, S("Shows the last"), (RectF){bx, y, px(app, 120), rh}, 0,
               g_theme.text);
    bx += px(app, 124);
    for (usize i = 0; i < ARRAY_LEN(k_ranges); i++) {
        Str t = str_from_cstr(k_range_names[i]);
        f32 bw = button_width(app, t, false);
        button(app, (RectF){bx, y, bw, rh}, t, ICON_COUNT, s->chart_seconds == k_ranges[i],
               "chart-range", k_ranges[i], NULL);
        bx += bw + px(app, 6);
    }
    y += rh + px(app, 6);
    bx = x + px(app, 8);
    draw_label(app, app->fonts, S("Counts"), (RectF){bx, y, px(app, 120), rh}, 0, g_theme.text);
    bx += px(app, 124);
    for (int i = 0; i < 2; i++) {
        Str t = i ? S("packets") : S("bytes");
        f32 bw = button_width(app, t, false);
        button(app, (RectF){bx, y, bw, rh}, t, ICON_COUNT, s->chart_packets == (i == 1),
               "chart-unit", i, NULL);
        bx += bw + px(app, 6);
    }
    y += rh + pad;
    f32 content = y - y0 + 2 * pad;
    app->settings_scroll = clamp_scroll(app->settings_scroll, content, view.h);
    scrollbar(app, view, content, app->settings_scroll);
}
