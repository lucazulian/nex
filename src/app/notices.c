// The Notifications tab: what the alerts raised, newest first. The alerts themselves are set
// in the Settings tab; a notice is also a sound and a notification of the system when they ask
// for it (session.c).
#include "app/app.h"

#include <math.h>
#include <stdio.h>

void notice_text(App *app, const Notice *n, char *out, usize cap) {
    Traffic *t = &app->session.traffic;
    char a[32], b[32], name[160] = "";
    if ((n->kind == NOTICE_FAVORITE || n->kind == NOTICE_BLACKLISTED) && n->host < t->hosts.len)
        host_label(&t->hosts.items[n->host], name, sizeof name);
    switch (n->kind) {
    case NOTICE_PACKETS:
        format_count(n->value, a, sizeof a);
        format_count(n->threshold, b, sizeof b);
        snprintf(out, cap, "%s packets in a second, over the threshold of %s", a, b);
        break;
    case NOTICE_BYTES:
        format_bytes(n->value, a, sizeof a);
        format_bytes(n->threshold, b, sizeof b);
        snprintf(out, cap, "%s in a second, over the threshold of %s", a, b);
        break;
    case NOTICE_FAVORITE:
        snprintf(out, cap, "Favorite %s is exchanging data", name);
        break;
    case NOTICE_BLACKLISTED:
        snprintf(out, cap, "%s, on the blacklist, was seen", name);
        break;
    default:
        snprintf(out, cap, "?");
        break;
    }
}

void notices_draw(App *app, RectF box) {
    Session *s = &app->session;
    Traffic *t = &s->traffic;
    Renderer *r = app->renderer;
    // Looking at the tab is reading them.
    s->notices_seen = t->notices_total;
    f32 pad = px(app, 20);
    f32 x = box.x + pad, w = box.w - 2 * pad, y = box.y + pad;
    FontMetrics tm = fontset_metrics(app->title);
    draw_text_bold(app, app->title, S("Notifications"), x, y + tm.baseline, g_theme.text, x, x + w);
    Str clear = S("Clear");
    f32 cw = button_width(app, clear, false);
    button(app, (RectF){x + w - cw, y, cw, px(app, 28)}, clear, ICON_COUNT, false,
           t->notices.len ? "clear-notices" : NULL, 0, NULL);
    Str setup = S("Alerts…");
    f32 aw = button_width(app, setup, false);
    button(app, (RectF){x + w - cw - aw - px(app, 8), y, aw, px(app, 28)}, setup, ICON_COUNT, false,
           "tab", TAB_SETTINGS, "What raises a notice");
    y += tm.line_height + px(app, 6);
    // What is watched, in one line.
    char watch[300];
    usize n = 0;
    char a[32];
    watch[0] = 0;
    if (app->settings.notify_packets) {
        format_count(app->settings.packets_per_s, a, sizeof a);
        n += (usize)snprintf(watch + n, sizeof watch - n, "over %s packets/s", a);
    }
    if (app->settings.notify_bytes) {
        format_bytes(app->settings.bytes_per_s, a, sizeof a);
        n += (usize)snprintf(watch + n, sizeof watch - n, "%sover %s/s", n ? ", " : "", a);
    }
    if (app->settings.notify_favorites)
        n += (usize)snprintf(watch + n, sizeof watch - n, "%sfavorites", n ? ", " : "");
    if (app->settings.notify_blacklisted)
        n += (usize)snprintf(watch + n, sizeof watch - n, "%sthe blacklist", n ? ", " : "");
    char line[360];
    snprintf(line, sizeof line, n ? "Watching: %s." : "No alert is on: turn some on in Settings.",
             watch);
    draw_label(app, app->small, str_from_cstr(line), (RectF){x, y, w, px(app, 20)}, 0, g_theme.dim);
    y += px(app, 30);

    RectF view = {x, y, w, box.y + box.h - y - pad};
    f32 rh = px(app, 34);
    f32 content = (f32)t->notices.len * rh;
    app->notices_scroll = clamp_scroll(app->notices_scroll, content, view.h);
    if (!t->notices.len) {
        icon_draw_size(app, ICON_BELL, x + (w - px(app, 40)) * 0.5f, y + px(app, 40), px(app, 40),
                       g_theme.faint);
        draw_label(app, app->fonts, S("Nothing to tell yet."),
                   (RectF){x, y + px(app, 90), w, px(app, 24)}, 1, g_theme.faint);
        return;
    }
    gfx_clip(r, &view);
    for (usize i = 0; i < t->notices.len; i++) {
        f32 ry = view.y + (f32)i * rh - app->notices_scroll;
        if (ry + rh < view.y) continue;
        if (ry > view.y + view.h) break;
        const Notice *no = &t->notices.items[t->notices.len - 1 - i];
        RectF row = {x, ry + px(app, 2), w, rh - px(app, 4)};
        bool has_host = no->kind == NOTICE_FAVORITE || no->kind == NOTICE_BLACKLISTED;
        bool over = has_host && hit_add(app, row, "inspect-host", no->host, "Its connections");
        gfx_rect_styled(r, row, over ? g_theme.hover : g_theme.panel, px(app, 6),
                        MAX(1, px(app, 1)), g_theme.panel_border);
        UiIcon icon = no->kind == NOTICE_FAVORITE      ? ICON_STAR
                      : no->kind == NOTICE_BLACKLISTED ? ICON_WARNING
                                                       : ICON_BOLT;
        Color color = no->kind == NOTICE_FAVORITE      ? g_theme.favorite
                      : no->kind == NOTICE_BLACKLISTED ? g_theme.bad
                                                       : g_theme.warn;
        icon_draw(app, icon, (RectF){row.x + px(app, 8), row.y, px(app, 22), row.h}, color);
        char when[32], text[300];
        format_clock(no->ts_ns, when, sizeof when);
        draw_label(app, app->mono, str_from_cstr(when),
                   (RectF){row.x + px(app, 38), row.y, px(app, 80), row.h}, 0, g_theme.dim);
        notice_text(app, no, text, sizeof text);
        draw_label(app, app->fonts, str_from_cstr(text),
                   (RectF){row.x + px(app, 124), row.y, row.w - px(app, 136), row.h}, 0,
                   g_theme.text);
    }
    gfx_clip(r, NULL);
    scrollbar(app, view, content, app->notices_scroll);
}
