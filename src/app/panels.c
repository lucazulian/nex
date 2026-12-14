// The window's frame, as Wye's: the sidebar on the left with its sections, the tab bar over
// the content, the status bar at the bottom with its buttons on the left and the rates and
// the frame meter on the right. And the thumbnail mode, where the window is the chart alone.
#include "app/app.h"

#include <math.h>
#include <stdio.h>

const char *tab_name(TabId tab) {
    static const char *const names[TAB_COUNT] = {"Overview", "Inspect", "Notifications",
                                                 "Settings"};
    return (u32)tab < TAB_COUNT ? names[tab] : "?";
}

Frame panels_layout(App *app) {
    Frame f = {0};
    f32 w = (f32)app->fb_w, h = (f32)app->fb_h;
    f32 status = app->thumbnail ? 0 : px(app, 28);
    f32 side = app->settings.sidebar && !app->thumbnail ? px(app, 250) : 0;
    f32 title = px(app, window_titlebar_height(app->window, NULL));
    f32 tabs = app->thumbnail ? 0 : MAX(px(app, 38), title);
    f.status = (RectF){0, h - status, w, status};
    f.sidebar = (RectF){0, 0, side, h - status};
    f.tabs = (RectF){side, 0, w - side, tabs};
    f.content = (RectF){side, tabs, w - side, h - status - tabs};
    return f;
}

static void row_text(App *app, RectF row, Str text, Str note, UiIcon icon, Color icon_color,
                     bool on) {
    if (on)
        gfx_rect_styled(app->renderer, row, g_theme.selection, px(app, 5), 0, g_theme.selection);
    else if (hovered(app, row))
        gfx_rect_styled(app->renderer, row, g_theme.hover, px(app, 5), 0, g_theme.hover);
    f32 x = row.x + px(app, 8);
    if (icon != ICON_COUNT) {
        icon_draw(app, icon, (RectF){x, row.y, px(app, 18), row.h}, icon_color);
        x += px(app, 26);
    }
    f32 tw = MIN(text_width(app->fonts, text), row.x + row.w - x - px(app, 8));
    draw_label(app, app->fonts, text, (RectF){x, row.y, tw + 1, row.h}, 0, g_theme.text);
    if (note.len) {
        f32 nx = x + tw + px(app, 8);
        draw_label(app, app->small, note,
                   (RectF){nx, row.y, row.x + row.w - nx - px(app, 8), row.h}, 2, g_theme.dim);
    }
}

static void sidebar_capture(App *app, RectF *at) {
    Session *s = &app->session;
    f32 x = at->x, w = at->w;
    f32 y = section_title(app, x + px(app, 8), at->y, w, "CAPTURE");
    f32 rh = px(app, 26);
    bool running = session_running(app);
    Color dot = running                            ? g_theme.good
                : s->status.state == ENGINE_FAILED ? g_theme.bad
                                                   : g_theme.dim;
    RectF row = {x, y, w, rh};
    hit_add(app, row, "tab", TAB_OVERVIEW, NULL);
    const char *state = running                              ? "capturing"
                        : s->status.state == ENGINE_FINISHED ? "read"
                        : s->status.state == ENGINE_FAILED   ? "failed"
                                                             : "stopped";
    row_text(app, row, str_from_cstr(s->title), str_from_cstr(state),
             s->options.kind == SOURCE_FILE   ? ICON_FILE
             : s->options.kind == SOURCE_DEMO ? ICON_SPARK
                                              : ICON_ADAPTER,
             dot, app->page == PAGE_CAPTURE);
    y += rh;
    char line[160], a[32], b[32];
    format_count(counts_packets(s->traffic.total), a, sizeof a);
    format_bytes(counts_bytes(s->traffic.total), b, sizeof b);
    snprintf(line, sizeof line, "%s packets, %s", a, b);
    draw_label(app, app->small, str_from_cstr(line),
               (RectF){x + px(app, 34), y, w - px(app, 42), px(app, 18)}, 0, g_theme.dim);
    y += px(app, 20);
    if (s->options.filter[0]) {
        snprintf(line, sizeof line, "filter: %s", s->options.filter);
        draw_label(app, app->small, str_from_cstr(line),
                   (RectF){x + px(app, 34), y, w - px(app, 42), px(app, 18)}, 0, g_theme.dim);
        y += px(app, 20);
    }
    if (s->record_path[0] && running) {
        icon_draw_size(app, ICON_RECORD, x + px(app, 34), y + px(app, 3), px(app, 12), g_theme.bad);
        draw_label(app, app->small, S("recording"), (RectF){x + px(app, 50), y, w, px(app, 18)}, 0,
                   g_theme.bad);
        y += px(app, 20);
    }
    f32 bw = (w - px(app, 24)) * 0.5f, bh = px(app, 26);
    y += px(app, 4);
    if (running)
        button(app, (RectF){x + px(app, 8), y, bw, bh}, S("Stop"), ICON_COUNT, false,
               "stop-capture", 0, "Stop capturing (⌘.)");
    else
        button(app, (RectF){x + px(app, 8), y, bw, bh}, S("Close"), ICON_COUNT, false,
               "close-capture", 0, "Forget this capture");
    button(app, (RectF){x + px(app, 16) + bw, y, bw, bh}, S("New"), ICON_COUNT, false,
           "new-capture", 0, "Choose another source");
    at->y = y + bh + px(app, 18);
}

static void sidebar_draw(App *app, RectF box) {
    if (box.w <= 0) return;
    Renderer *r = app->renderer;
    gfx_rect(r, box, g_theme.sidebar);
    gfx_rect(r, (RectF){box.x + box.w - MAX(1, px(app, 1)), box.y, MAX(1, px(app, 1)), box.h},
             g_theme.sidebar_border);
    gfx_clip(r, &box);
    // The band at the top, as high as the tab bar, holds the window's buttons on macOS.
    f32 buttons_end = 0;
    f32 band = MAX(px(app, 38), px(app, window_titlebar_height(app->window, &buttons_end)));
    f32 x0 = MAX(px(app, 16), px(app, buttons_end) + px(app, 8));
    FontMetrics m = fontset_metrics(app->fonts);
    draw_text_bold(app, app->fonts, S("Nex"), x0,
                   roundf((band - m.line_height) * 0.5f + m.baseline), g_theme.text, x0, box.w);
    RectF at = {box.x + px(app, 8), band + px(app, 6), box.w - px(app, 16), 0};
    if (app->session.active) sidebar_capture(app, &at);

    f32 y = section_title(app, at.x + px(app, 8), at.y, at.w, "SOURCES");
    f32 rh = px(app, 28);
    RectF demo = {at.x, y, at.w, rh};
    hit_add(app, demo, "start-demo", 0, "Made-up traffic, to try Nex without capturing");
    row_text(app, demo, S("Demo traffic"), S(""), ICON_SPARK, g_theme.accent, false);
    y += rh;
    RectF file = {at.x, y, at.w, rh};
    hit_add(app, file, "open-file", 0, "Read a pcap or pcapng file (⌘O)");
    row_text(app, file, S("Open capture file…"), S(""), ICON_FILE, g_theme.dim, false);
    y += rh;
    // The adapters that can carry traffic now: up, with an address. The others are on the
    // start page.
    u32 hidden = 0;
    for (u32 i = 0; i < app->device_count; i++) {
        const CaptureDevice *d = &app->devices[i];
        if (!d->up || !d->addr_count) {
            hidden++;
            continue;
        }
        RectF row = {at.x, y, at.w, rh};
        if (row.y > box.h) break;
        hit_add(app, row, "select-device", i, "Choose this adapter");
        char addr[IP_TEXT_MAX] = "";
        for (u32 k = 0; k < d->addr_count && !addr[0]; k++)
            if (d->addrs[k].family == 4) {
                IpAddr ip = {.family = 4};
                memcpy(ip.bytes, d->addrs[k].bytes, 4);
                ip_format(ip, addr, sizeof addr);
            }
        bool chosen = app->page == PAGE_START && app->device_sel == (i32)i;
        row_text(app, row, str_from_cstr(d->name), str_from_cstr(addr), ICON_ADAPTER, g_theme.good,
                 chosen);
        y += rh;
    }
    if (hidden) {
        RectF more = {at.x, y, at.w, rh};
        hit_add(app, more, "new-capture", 0, "Every adapter, on the start page");
        char text[64];
        snprintf(text, sizeof text, "%u more adapters…", hidden);
        row_text(app, more, str_from_cstr(text), S(""), ICON_ADAPTER, g_theme.faint, false);
        y += rh;
    }
    y += px(app, 18);

    if (app->settings.favorite_count) {
        y = section_title(app, at.x + px(app, 8), y, at.w, "FAVORITES");
        for (u32 i = 0; i < app->settings.favorite_count; i++) {
            RectF row = {at.x, y, at.w, rh};
            if (row.y > box.h) break;
            hit_add(app, row, "show-favorite", i, "Its connections");
            char name[160];
            snprintf(name, sizeof name, "%s", app->settings.favorites[i]);
            IpAddr ip;
            if (app->session.active && ip_parse(str_from_cstr(name), &ip)) {
                u32 h = traffic_find_host(&app->session.traffic, ip);
                if (h != UINT32_MAX)
                    host_label(&app->session.traffic.hosts.items[h], name, sizeof name);
            }
            row_text(app, row, str_from_cstr(name), S(""), ICON_STAR, g_theme.favorite, false);
            y += rh;
        }
    }
    gfx_clip(r, NULL);
}

static void tabs_draw(App *app, RectF bar) {
    Renderer *r = app->renderer;
    gfx_rect(r, bar, g_theme.tab_bar);
    gfx_rect(r, (RectF){bar.x, bar.y + bar.h - MAX(1, px(app, 1)), bar.w, MAX(1, px(app, 1))},
             g_theme.tab_border);
    f32 x = bar.x;
    if (bar.x == 0) {
        f32 buttons_end = 0;
        window_titlebar_height(app->window, &buttons_end);
        x = MAX(x, px(app, buttons_end));
    }
    f32 pad = px(app, 16), iw = px(app, 22);
    static const UiIcon icons[TAB_COUNT] = {ICON_CHART, ICON_LIST, ICON_BELL, ICON_SETTINGS};
    // The capture's tabs when there is one, Settings always, and "New capture" while a source
    // is being chosen.
    for (int i = 0; i <= TAB_COUNT; i++) {
        bool start = i == TAB_COUNT;
        if (start && app->page != PAGE_START) break;
        if (!start && i != TAB_SETTINGS && !app->session.active) continue;
        Str label = str_from_cstr(start ? "New capture" : tab_name((TabId)i));
        char badge[16] = "";
        u64 unseen = app->session.traffic.notices_total - app->session.notices_seen;
        if (i == TAB_NOTICES && unseen && app->tab != TAB_NOTICES)
            snprintf(badge, sizeof badge, "%llu", (unsigned long long)MIN(unseen, 999u));
        f32 bw = badge[0] ? text_width(app->small, str_from_cstr(badge)) + px(app, 12) : 0;
        f32 w = text_width(app->fonts, label) + 2 * pad + iw + (bw ? bw + px(app, 6) : 0);
        if (start) w -= iw;
        RectF t = {x, bar.y, w, bar.h};
        bool on = start || (app->page != PAGE_START && app->tab == (TabId)i);
        bool over = hit_add(app, t, start ? "new-capture" : "tab", i, NULL);
        if (on) {
            gfx_rect(r, t, g_theme.tab_active);
            gfx_rect(r, (RectF){t.x, t.y, t.w, MAX(2, px(app, 2))}, g_theme.tab_indicator);
        } else if (over) {
            gfx_rect(r, t, color_mix(g_theme.tab_bar, g_theme.tab_active, 0.5f));
        }
        gfx_rect(r, (RectF){t.x + t.w - MAX(1, px(app, 1)), t.y, MAX(1, px(app, 1)), t.h},
                 g_theme.tab_border);
        Color ink = on ? g_theme.tab_active_text : g_theme.tab_inactive_text;
        f32 lx = t.x + pad;
        if (!start) {
            icon_draw(app, icons[i], (RectF){t.x + pad - px(app, 4), t.y, iw, t.h}, ink);
            lx += iw;
        }
        draw_label(app, app->fonts, label, (RectF){lx, t.y, text_width(app->fonts, label) + 2, t.h},
                   0, ink);
        if (badge[0]) {
            f32 bh = px(app, 17);
            RectF b = {lx + text_width(app->fonts, label) + px(app, 6), t.y + (t.h - bh) * 0.5f, bw,
                       bh};
            gfx_rect_styled(r, b, g_theme.bad, bh * 0.5f, 0, g_theme.bad);
            draw_label(app, app->small, str_from_cstr(badge), b, 1, g_theme.accent_text);
        }
        x += w;
    }
}

// Text that ends at `right`; returns where it starts.
static f32 status_text(App *app, f32 right, Str text, Color color, const char *action,
                       const char *tip) {
    f32 pad = px(app, 6), w = ceilf(text_width(app->small, text)) + 2 * pad, x = right - w;
    RectF box = {x, app->fb_h - px(app, 28), w, px(app, 28)};
    if (action && hit_add(app, box, action, 0, tip))
        gfx_rect_styled(app->renderer, (RectF){x, box.y + px(app, 3), w, box.h - px(app, 6)},
                        g_theme.hover, px(app, 4), 0, g_theme.hover);
    draw_label(app, app->small, text, (RectF){x + pad, box.y, w - 2 * pad + 1, box.h}, 0, color);
    return x;
}

static f32 status_icon(App *app, f32 x, UiIcon icon, Color color, const char *action,
                       const char *tip) {
    f32 w = px(app, 26);
    RectF box = {x, app->fb_h - px(app, 28), w, px(app, 28)};
    if (hit_add(app, box, action, 0, tip))
        gfx_rect_styled(app->renderer, (RectF){x, box.y + px(app, 3), w, box.h - px(app, 6)},
                        g_theme.hover, px(app, 4), 0, g_theme.hover);
    icon_draw(app, icon, box, color);
    return x + w + px(app, 2);
}

static void status_draw(App *app, RectF s) {
    if (s.h <= 0) return;
    Renderer *r = app->renderer;
    gfx_rect(r, s, g_theme.status_bar);
    gfx_rect(r, (RectF){s.x, s.y, s.w, MAX(1, px(app, 1))}, g_theme.status_bar_border);
    Color plain = g_theme.status_bar_text, on = g_theme.accent;
    f32 x = s.x + px(app, 6);
    x = status_icon(app, x, ICON_SIDEBAR, app->settings.sidebar ? on : plain, "toggle-sidebar",
                    "Toggle Sidebar (⌘B)");
    bool capturing = app->page == PAGE_CAPTURE;
    x = status_icon(app, x, ICON_CHART, capturing && app->tab == TAB_OVERVIEW ? on : plain, "tab",
                    "Overview (⌘1)");
    x = status_icon(app, x, ICON_LIST, capturing && app->tab == TAB_INSPECT ? on : plain,
                    "tab-inspect", "Inspect (⌘2)");
    Session *ses = &app->session;
    u64 unseen = ses->traffic.notices_total - ses->notices_seen;
    x = status_icon(app, x, ICON_BELL, unseen ? g_theme.warn : plain, "tab-notices",
                    "Notifications (⌘3)");
    bool recording = ses->record_path[0] && session_running(app);
    x = status_icon(app, x, ICON_RECORD, recording ? g_theme.bad : plain, "toggle-record",
                    recording ? "Stop recording to a pcap file (⌘R)"
                              : "Record to a pcap file (⌘R)");

    // Right: the frame meter, the rates, the time.
    f32 right = s.x + s.w - px(app, 6) - px(app, 26);
    status_icon(app, right, ICON_FIT, app->thumbnail ? on : plain, "toggle-thumbnail",
                "Thumbnail (⌘T)");
    right -= px(app, 2);
    char buf[128], a[32], b[32];
    // The meters: input to frame, CPU and RAM, frame times (perf.c).
    if (app->settings.frame_meter)
        right = perf_status_draw(app, right - px(app, 4), s.y + px(app, 3), s.h - px(app, 6)) -
                px(app, 4);
    if (ses->active) {
        Counts last = traffic_last_second(&ses->traffic);
        format_bytes(last.bytes[DIR_IN], a, sizeof a);
        format_bytes(last.bytes[DIR_OUT], b, sizeof b);
        snprintf(buf, sizeof buf, "↓ %s/s  ↑ %s/s", a, b);
        right = status_text(app, right, str_from_cstr(buf), plain, "toggle-chart-unit",
                            "Traffic in the last second, in and out");
        u64 end = ses->ended_ns ? ses->ended_ns : session_wall_ns(app);
        u64 secs = end > ses->started_ns ? (end - ses->started_ns) / 1000000000u : 0;
        if (ses->options.kind == SOURCE_FILE && ses->traffic.last_ns > ses->traffic.first_ns)
            secs = (ses->traffic.last_ns - ses->traffic.first_ns) / 1000000000u;
        snprintf(buf, sizeof buf, "%llu:%02llu:%02llu", (unsigned long long)(secs / 3600),
                 (unsigned long long)(secs / 60 % 60), (unsigned long long)(secs % 60));
        right = status_text(app, right, str_from_cstr(buf), plain, NULL, NULL);
    }
    // Left, after the icons: what there is to say.
    char line[320];
    if (app->status[0] && app->now_ns < app->status_until_ns) {
        snprintf(line, sizeof line, "%s", app->status);
    } else if (ses->active) {
        EngineStatus st = ses->status;
        if (st.state == ENGINE_FAILED)
            snprintf(line, sizeof line, "%s: %s", ses->title, st.error);
        else if (ses->options.kind == SOURCE_FILE && st.state == ENGINE_RUNNING && st.file_size)
            snprintf(line, sizeof line, "reading %s: %.0f%%", ses->title,
                     100.0 * (double)st.file_read / (double)st.file_size);
        else if (st.system_dropped || st.queue_dropped)
            snprintf(line, sizeof line, "%s: %llu frames dropped", ses->title,
                     (unsigned long long)(st.system_dropped + st.queue_dropped));
        else
            snprintf(line, sizeof line, "%s · %s", ses->title, link_name(st.link));
    } else {
        snprintf(line, sizeof line, "choose an adapter, a capture file or the demo");
    }
    draw_label(app, app->small, str_from_cstr(line),
               (RectF){x + px(app, 8), s.y, right - x - px(app, 16), s.h}, 0, plain);
}

static void tooltip_draw(App *app) {
    if (app->hover < 0 || (usize)app->hover >= app->hits.len) return;
    const Hit *h = &app->hits.items[app->hover];
    if (!h->tip || app->now_ns - app->hover_since_ns < 600000000u || app->mouse_down) return;
    Str tip = str_from_cstr(h->tip);
    f32 pad = px(app, 8), w = text_width(app->small, tip) + 2 * pad, hgt = px(app, 24);
    f32 x = CLAMP(app->mouse_x - w * 0.5f, px(app, 4), (f32)app->fb_w - w - px(app, 4));
    f32 y = h->rect.y + h->rect.h + px(app, 4);
    if (y + hgt > (f32)app->fb_h) y = h->rect.y - hgt - px(app, 4);
    RectF box = {roundf(x), roundf(y), ceilf(w), hgt};
    gfx_rect_styled(app->renderer, box, g_theme.panel, px(app, 5), MAX(1, px(app, 1)),
                    g_theme.panel_border);
    draw_label(app, app->small, tip, (RectF){box.x + pad, box.y, w - 2 * pad + 1, hgt}, 0,
               g_theme.text);
}

static void thumbnail_draw(App *app) {
    RectF all = {0, 0, (f32)app->fb_w, (f32)app->fb_h};
    gfx_rect(app->renderer, all, g_theme.background);
    hit_add(app, all, "toggle-thumbnail", 0, "Back to the whole window (⌘T)");
    if (!app->session.active) {
        draw_label(app, app->fonts, S("No capture"), all, 1, g_theme.dim);
        return;
    }
    f32 pad = px(app, 10);
    chart_draw(app, (RectF){pad, pad, all.w - 2 * pad, all.h - 2 * pad}, true);
}

void panels_draw(App *app) {
    array_clear(&app->hits);
    if (app->thumbnail) {
        thumbnail_draw(app);
        tooltip_draw(app);
        return;
    }
    Frame f = panels_layout(app);
    gfx_rect(app->renderer, f.content, g_theme.background);
    gfx_clip(app->renderer, &f.content);
    if (app->page == PAGE_START) {
        start_draw(app, f.content);
    } else if (app->tab == TAB_SETTINGS) {
        settings_draw(app, f.content);
    } else if (!app->session.active) {
        start_draw(app, f.content);
    } else if (app->tab == TAB_INSPECT) {
        inspect_draw(app, f.content);
    } else if (app->tab == TAB_NOTICES) {
        notices_draw(app, f.content);
    } else {
        overview_draw(app, f.content);
    }
    gfx_clip(app->renderer, NULL);
    tabs_draw(app, f.tabs);
    sidebar_draw(app, f.sidebar);
    status_draw(app, f.status);
    perf_panel_draw(app);
    telemetry_draw(app);
    tooltip_draw(app);
}
