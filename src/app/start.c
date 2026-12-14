// The start page: which traffic to look at. An adapter of this machine (live, which needs the
// privilege to capture), a capture file, or the demo; the filter that decides which packets
// count; whether the capture is recorded, and whether the adapter listens to frames for other
// machines too.
#include "app/app.h"

#include "net/filter.h"

#include <math.h>
#include <stdio.h>

static const char *const k_examples[] = {"tcp",        "udp port 53", "not arp",
                                         "port https", "ip6",         "net 192.168.0.0/16"};

const char *filter_example(u32 index) {
    return index < ARRAY_LEN(k_examples) ? k_examples[index] : NULL;
}

// The filter's text checked as it is typed, so a mistake shows before Start.
static void check_filter(App *app) {
    ArenaMark scratch = scratch_begin(NULL);
    Str error;
    app->filter_error[0] = 0;
    if (!filter_compile(scratch.arena, field_str(&app->filter), &error))
        snprintf(app->filter_error, sizeof app->filter_error, "%.*s", STR_ARG(error));
    scratch_end(scratch);
}

void start_draw(App *app, RectF box) {
    check_filter(app);
    Renderer *r = app->renderer;
    f32 w = MIN(box.w - px(app, 48), px(app, 680));
    f32 x = roundf(box.x + (box.w - w) * 0.5f), y = box.y + px(app, 28);
    // The logo and a line on what to do.
    f32 logo = px(app, 52);
    icon_draw_size(app, ICON_ADAPTER, x, y + px(app, 4), px(app, 30), g_theme.accent);
    FontMetrics tm = fontset_metrics(app->title);
    draw_text_bold(app, app->title, S("Start a capture"), x + px(app, 42),
                   y + px(app, 4) + tm.baseline, g_theme.text, x, x + w);
    draw_label(
        app, app->fonts,
        S("Choose an adapter of this machine, open a capture file, or try the demo."),
        (RectF){x + px(app, 42), y + px(app, 4) + tm.line_height, w - px(app, 42), px(app, 22)}, 0,
        g_theme.dim);
    y += logo + px(app, 16);

    // Adapters.
    f32 rh = px(app, 34);
    u32 shown = app->device_count;
    f32 room = box.y + box.h - y - px(app, 330);
    if (room < (f32)shown * rh) shown = (u32)MAX(2, floorf(room / rh));
    shown = MIN(shown, app->device_count);
    f32 list_h = MAX(1u, shown) * rh;
    RectF adapters = {x, y, w, list_h + px(app, 46)};
    card(app, adapters);
    f32 cy = section_title(app, x + px(app, 14), y + px(app, 12), w, "ADAPTER");
    button(app, (RectF){x + w - px(app, 90), y + px(app, 6), px(app, 80), px(app, 24)},
           S("Refresh"), ICON_COUNT, false, "refresh-devices", 0, "Look for adapters again");
    if (!app->device_count)
        draw_label(app, app->fonts, S("No adapters were found."),
                   (RectF){x + px(app, 14), cy, w, rh}, 0, g_theme.dim);
    for (u32 i = 0; i < shown; i++) {
        const CaptureDevice *d = &app->devices[i];
        RectF row = {x + px(app, 6), cy + (f32)i * rh, w - px(app, 12), rh};
        bool on = app->device_sel == (i32)i;
        bool over = hit_add(app, row, "select-device", i, NULL);
        if (on || over)
            gfx_rect_styled(r, row, on ? g_theme.selection : g_theme.hover, px(app, 5), 0,
                            g_theme.hover);
        // A radio button.
        f32 d0 = px(app, 14);
        RectF dot = {row.x + px(app, 10), row.y + (rh - d0) * 0.5f, d0, d0};
        gfx_rect_styled(r, dot, on ? g_theme.accent : g_theme.background, d0 * 0.5f,
                        MAX(1, px(app, 1.5f)), on ? g_theme.accent : g_theme.control_border);
        if (on)
            gfx_rect_styled(r, (RectF){dot.x + d0 * 0.3f, dot.y + d0 * 0.3f, d0 * 0.4f, d0 * 0.4f},
                            g_theme.accent_text, d0 * 0.2f, 0, g_theme.accent_text);
        f32 nx = row.x + px(app, 34);
        draw_label(app, app->fonts, str_from_cstr(d->name), (RectF){nx, row.y, px(app, 90), rh}, 0,
                   g_theme.text);
        char addrs[256] = "";
        usize n = 0;
        for (u32 k = 0; k < d->addr_count && n + IP_TEXT_MAX + 3 < sizeof addrs; k++) {
            IpAddr ip = {.family = d->addrs[k].family};
            memcpy(ip.bytes, d->addrs[k].bytes, 16);
            if (n) n += (usize)snprintf(addrs + n, sizeof addrs - n, "  ");
            n += ip_format(ip, addrs + n, sizeof addrs - n);
        }
        if (!n) snprintf(addrs, sizeof addrs, "no address");
        f32 ax = nx + px(app, 96);
        draw_label(app, app->mono, str_from_cstr(addrs),
                   (RectF){ax, row.y, row.x + row.w - ax - px(app, 70), rh}, 0, g_theme.dim);
        const char *state = !d->up ? "down" : d->loopback ? "loopback" : "up";
        draw_label(app, app->small, str_from_cstr(state),
                   (RectF){row.x + row.w - px(app, 64), row.y, px(app, 56), rh}, 2,
                   d->up ? g_theme.good : g_theme.faint);
    }
    y += adapters.h + px(app, 14);

    // The filter.
    RectF fc = {x, y, w, px(app, 118)};
    card(app, fc);
    cy = section_title(app, x + px(app, 14), y + px(app, 12), w, "FILTER");
    RectF field = {x + px(app, 14), cy, w - px(app, 28), px(app, 30)};
    field_draw(app, field, &app->filter,
               S("everything: or tcp, port 443, not arp, host 192.0.2.1…"),
               app->filter_error[0] != 0);
    cy += px(app, 36);
    if (app->filter_error[0]) {
        draw_label(app, app->small, str_from_cstr(app->filter_error),
                   (RectF){field.x, cy, field.w, px(app, 20)}, 0, g_theme.bad);
    } else {
        // Examples: a click puts one in the field.
        f32 ex = field.x;
        draw_label(app, app->small, S("for example"), (RectF){ex, cy, px(app, 80), px(app, 22)}, 0,
                   g_theme.faint);
        ex += px(app, 80);
        for (usize i = 0; i < ARRAY_LEN(k_examples); i++) {
            Str t = str_from_cstr(k_examples[i]);
            f32 bw = text_width(app->small, t) + px(app, 16);
            if (ex + bw > field.x + field.w) break;
            RectF chip = {ex, cy, bw, px(app, 22)};
            bool over = hit_add(app, chip, "filter-example", (i64)i, NULL);
            gfx_rect_styled(r, chip, over ? g_theme.hover : g_theme.control, px(app, 11), 0,
                            g_theme.control);
            draw_label(app, app->small, t, chip, 1, g_theme.text);
            ex += bw + px(app, 6);
        }
    }
    cy += px(app, 26);
    draw_label(app, app->small,
               S("pcap's language, in part: tcp udp icmp icmp6 arp ip ip6, src/dst host, net, "
                 "port, portrange, less, greater, and, or, not"),
               (RectF){field.x, cy, field.w, px(app, 18)}, 0, g_theme.faint);
    y += fc.h + px(app, 14);

    // Options and the buttons.
    f32 half = (w - px(app, 12)) * 0.5f;
    toggle(app, (RectF){x, y, half, px(app, 30)}, S("Record to a pcap file"), app->record_next,
           "toggle-record-next", 0);
    toggle(app, (RectF){x + half + px(app, 12), y, half, px(app, 30)},
           S("Promiscuous mode (other machines' frames)"), app->settings.promiscuous,
           "toggle-promiscuous", 0);
    y += px(app, 44);
    f32 bh = px(app, 34);
    Str start = S("Start capture");
    f32 sw = button_width(app, start, true);
    bool can = app->device_sel >= 0 && !app->filter_error[0];
    button(app, (RectF){x, y, sw, bh}, start, ICON_BOLT, can, can ? "start-capture" : NULL, 0,
           "Capture on the chosen adapter (⌘↩)");
    f32 bx = x + sw + px(app, 10);
    Str open = S("Open capture file…");
    f32 ow = button_width(app, open, true);
    button(app, (RectF){bx, y, ow, bh}, open, ICON_FILE, false, "open-file", 0,
           "A pcap or pcapng file (⌘O)");
    bx += ow + px(app, 10);
    Str demo = S("Try the demo");
    button(app, (RectF){bx, y, button_width(app, demo, true), bh}, demo, ICON_SPARK, false,
           "start-demo", 0, "Made-up traffic, to try Nex without capturing");
    y += bh + px(app, 16);
    if (app->start_error[0]) {
        RectF err = {x, y, w, px(app, 52)};
        gfx_rect_styled(r, err, color_alpha(g_theme.bad, 0.12f), px(app, 6), MAX(1, px(app, 1)),
                        color_alpha(g_theme.bad, 0.5f));
        icon_draw(app, ICON_ERROR, (RectF){err.x + px(app, 8), err.y, px(app, 20), err.h},
                  g_theme.bad);
        draw_label(app, app->small, str_from_cstr(app->start_error),
                   (RectF){err.x + px(app, 34), err.y, err.w - px(app, 44), err.h}, 0,
                   g_theme.text);
    }
}
