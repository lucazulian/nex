// The Overview tab: four cards with the totals, the chart of the traffic in and out (in above
// the axis, out below it), and the busiest hosts and services, each a
// click away from its connections in Inspect.
#include "app/app.h"

#include <math.h>
#include <stdio.h>

static const u32 k_ranges[] = {30, 60, 300, 900, 3600};
static const char *const k_range_names[] = {"30 s", "1 min", "5 min", "15 min", "1 h"};

static u64 value_of(const App *app, Counts c, Dir d) {
    return app->settings.chart_packets ? c.packets[d] : c.bytes[d];
}

static void format_rate(const App *app, u64 v, char *out, usize cap) {
    char buf[32];
    if (app->settings.chart_packets) {
        format_count(v, buf, sizeof buf);
        snprintf(out, cap, "%s pkt/s", buf);
    } else {
        format_bytes(v, buf, sizeof buf);
        snprintf(out, cap, "%s/s", buf);
    }
}

// A scale's top: 1, 2 or 5 times a power of ten, at least v.
static u64 nice_top(u64 v) {
    u64 p = 1;
    while (p * 10 <= v && p < 1000000000000000000ull) p *= 10;
    if (v <= p) return p;
    if (v <= 2 * p) return 2 * p;
    if (v <= 5 * p) return 5 * p;
    return 10 * p;
}

void bars_draw(App *app, RectF plot, const u64 *in, const u64 *out, u32 n, bool packets) {
    Renderer *r = app->renderer;
    FontMetrics sm = fontset_metrics(app->small);
    gfx_rect_styled(r, plot, g_theme.chart_background, px(app, 6), MAX(1, px(app, 1)),
                    g_theme.panel_border);
    f32 inner_x = plot.x + px(app, 6), inner_w = plot.w - px(app, 12);
    f32 mid = roundf(plot.y + plot.h * 0.5f), half = plot.h * 0.5f - px(app, 8);
    if (!n || half <= 0) return;
    // Columns of whole pixels: a column covers one slot or more.
    u32 columns = (u32)MAX(1, MIN((f32)n, inner_w / MAX(1, px(app, 1))));
    f32 col_w = inner_w / (f32)columns;
    u64 peak = 0;
    for (u32 i = 0; i < n; i++) peak = MAX(peak, MAX(in[i], out[i]));
    u64 top = nice_top(MAX(peak, packets ? 10u : 1000u));
    // Grid: the axis, and lines at half and full scale on both sides.
    gfx_rect(r, (RectF){inner_x, mid, inner_w, MAX(1, px(app, 1))}, g_theme.chart_grid);
    for (int k = 1; k <= 2; k++) {
        f32 dy = roundf(half * (f32)k / 2);
        gfx_rect(r, (RectF){inner_x, mid - dy, inner_w, MAX(1, px(app, 1))},
                 color_alpha(g_theme.chart_grid, 0.6f));
        gfx_rect(r, (RectF){inner_x, mid + dy, inner_w, MAX(1, px(app, 1))},
                 color_alpha(g_theme.chart_grid, 0.6f));
    }
    for (u32 c = 0; c < columns; c++) {
        u32 from = (u32)((u64)c * n / columns), to = (u32)((u64)(c + 1) * n / columns);
        u64 sum[2] = {0, 0};
        u32 count = 0;
        for (u32 k = from; k < MAX(to, from + 1) && k < n; k++) {
            sum[0] += in[k];
            sum[1] += out[k];
            count++;
        }
        if (!count) continue;
        f32 x0 = floorf(inner_x + (f32)c * col_w), x1 = floorf(inner_x + (f32)(c + 1) * col_w);
        f32 bw = MAX(1, x1 - x0 - (col_w >= px(app, 4) ? MAX(1, px(app, 1)) : 0));
        for (int d = 0; d < 2; d++) {
            f32 v = (f32)sum[d] / (f32)count;
            f32 h = roundf(half * CLAMP(v / (f32)top, 0, 1));
            if (sum[d] && h < 1) h = 1;
            if (h <= 0) continue;
            RectF bar = d == DIR_IN ? (RectF){x0, mid - h, bw, h} : (RectF){x0, mid + 1, bw, h};
            gfx_rect(r, bar, d == DIR_IN ? g_theme.chart_in : g_theme.chart_out);
        }
    }
    // The scale's labels, inside the plot at the left.
    char label[48], value[32];
    if (packets) {
        format_count(top, value, sizeof value);
        snprintf(label, sizeof label, "%s pkt/s", value);
    } else {
        format_bytes(top, value, sizeof value);
        snprintf(label, sizeof label, "%s/s", value);
    }
    draw_text(app, app->small, str_from_cstr(label), inner_x + px(app, 4),
              mid - half + sm.baseline - px(app, 2), g_theme.dim, plot.x, plot.x + plot.w);
    draw_text(app, app->small, str_from_cstr(label), inner_x + px(app, 4),
              mid + half - sm.line_height + sm.baseline + px(app, 2), g_theme.dim, plot.x,
              plot.x + plot.w);
}

void chart_draw(App *app, RectF box, bool compact) {
    Renderer *r = app->renderer;
    Session *s = &app->session;
    u32 want = app->settings.chart_seconds;
    static Counts series[TRAFFIC_HISTORY];
    u32 n = traffic_series(&s->traffic, want, series);
    // While a capture runs, its current second is not over: it is left out of the chart.
    if (session_running(app) && n > 1) n--;
    FontMetrics sm = fontset_metrics(app->small);
    // The legend: the last second's rates in and out.
    Counts last = n ? series[n - 1] : (Counts){0};
    char in[48], out[48];
    format_rate(app, value_of(app, last, DIR_IN), in, sizeof in);
    format_rate(app, value_of(app, last, DIR_OUT), out, sizeof out);
    f32 lx = box.x, ly = box.y, sq = px(app, 9);
    gfx_rect_styled(r, (RectF){lx, ly + (sm.line_height - sq) * 0.5f, sq, sq}, g_theme.chart_in,
                    px(app, 2), 0, g_theme.chart_in);
    lx = draw_text(app, app->small, S("in "), lx + sq + px(app, 6), ly + sm.baseline, g_theme.dim,
                   box.x, box.x + box.w);
    lx = draw_text(app, app->small, str_from_cstr(in), lx, ly + sm.baseline, g_theme.text, box.x,
                   box.x + box.w);
    lx += px(app, 16);
    gfx_rect_styled(r, (RectF){lx, ly + (sm.line_height - sq) * 0.5f, sq, sq}, g_theme.chart_out,
                    px(app, 2), 0, g_theme.chart_out);
    lx = draw_text(app, app->small, S("out "), lx + sq + px(app, 6), ly + sm.baseline, g_theme.dim,
                   box.x, box.x + box.w);
    draw_text(app, app->small, str_from_cstr(out), lx, ly + sm.baseline, g_theme.text, box.x,
              box.x + box.w);
    if (!compact) {
        // The unit and the range, as buttons at the right.
        f32 bx = box.x + box.w, bh = px(app, 22);
        for (int i = (int)ARRAY_LEN(k_ranges) - 1; i >= 0; i--) {
            Str t = str_from_cstr(k_range_names[i]);
            f32 bw = text_width(app->small, t) + px(app, 14);
            bx -= bw + px(app, 4);
            RectF b = {bx, box.y - px(app, 3), bw, bh};
            bool on = app->settings.chart_seconds == k_ranges[i];
            bool over = hit_add(app, b, "chart-range", k_ranges[i], NULL);
            gfx_rect_styled(r, b,
                            on     ? g_theme.selection
                            : over ? g_theme.hover
                                   : g_theme.control,
                            px(app, 4), 0, g_theme.control);
            draw_label(app, app->small, t, b, 1, on ? g_theme.text : g_theme.dim);
        }
        bx -= px(app, 12);
        for (int i = 1; i >= 0; i--) {
            Str t = i ? S("packets") : S("bytes");
            f32 bw = text_width(app->small, t) + px(app, 14);
            bx -= bw + px(app, 4);
            RectF b = {bx, box.y - px(app, 3), bw, bh};
            bool on = app->settings.chart_packets == (i == 1);
            bool over = hit_add(app, b, "chart-unit", i, NULL);
            gfx_rect_styled(r, b,
                            on     ? g_theme.selection
                            : over ? g_theme.hover
                                   : g_theme.control,
                            px(app, 4), 0, g_theme.control);
            draw_label(app, app->small, t, b, 1, on ? g_theme.text : g_theme.dim);
        }
    }
    RectF plot = {box.x, box.y + sm.line_height + px(app, 10), box.w,
                  box.h - sm.line_height - px(app, 10) -
                      (compact ? 0 : sm.line_height + px(app, 4))};
    if (plot.h < px(app, 20)) return;
    // The seconds as two arrays, newest last, zero where the capture is younger than the chart.
    static u64 in_v[TRAFFIC_HISTORY], out_v[TRAFFIC_HISTORY];
    for (u32 i = 0; i < want; i++) {
        u32 back = want - 1 - i;
        in_v[i] = back < n ? value_of(app, series[n - 1 - back], DIR_IN) : 0;
        out_v[i] = back < n ? value_of(app, series[n - 1 - back], DIR_OUT) : 0;
    }
    bars_draw(app, plot, in_v, out_v, want, app->settings.chart_packets);
    f32 inner_x = plot.x + px(app, 6), inner_w = plot.w - px(app, 12);
    if (compact) return;
    // The time under it.
    f32 ty = plot.y + plot.h + px(app, 4) + sm.baseline;
    char ago[32];
    if (want >= 120)
        snprintf(ago, sizeof ago, "%u min ago", want / 60);
    else
        snprintf(ago, sizeof ago, "%u s ago", want);
    draw_text(app, app->small, str_from_cstr(ago), inner_x, ty, g_theme.faint, plot.x,
              plot.x + plot.w);
    Str now = session_running(app) ? S("now") : S("end");
    draw_text(app, app->small, now, inner_x + inner_w - text_width(app->small, now), ty,
              g_theme.faint, plot.x, plot.x + plot.w);
}

static void stat_card(App *app, RectF box, const char *title, const char *value, const char *note,
                      Color accent) {
    card(app, box);
    gfx_rect_styled(app->renderer,
                    (RectF){box.x, box.y + px(app, 10), px(app, 3), box.h - px(app, 20)}, accent,
                    px(app, 1.5f), 0, accent);
    f32 x = box.x + px(app, 16), w = box.w - px(app, 24);
    f32 y = section_title(app, x, box.y + px(app, 12), w, title);
    FontMetrics bm = fontset_metrics(app->big);
    draw_label(app, app->big, str_from_cstr(value), (RectF){x, y, w, bm.line_height}, 0,
               g_theme.text);
    y += bm.line_height + px(app, 2);
    draw_label(app, app->small, str_from_cstr(note), (RectF){x, y, w, px(app, 18)}, 0, g_theme.dim);
}

// A row of a top list: a label, a bar split in and out, the value.
static void top_row(App *app, RectF row, Str label, Str badge, bool favorite, Counts c, u64 max,
                    const char *action, i64 arg) {
    Renderer *r = app->renderer;
    bool over = hit_add(app, row, action, arg, "Its connections in Inspect");
    if (over) gfx_rect_styled(r, row, g_theme.hover, px(app, 5), 0, g_theme.hover);
    bool by_packets = app->settings.chart_packets;
    u64 total = by_packets ? counts_packets(c) : counts_bytes(c);
    f32 x = row.x + px(app, 8);
    if (favorite)
        icon_draw_size(app, ICON_STAR, x, row.y + px(app, 6), px(app, 13), g_theme.favorite);
    x += px(app, 18);
    f32 value_w = px(app, 80);
    f32 label_w = MIN(row.w * 0.45f, row.w - value_w - px(app, 40));
    draw_label(app, app->fonts, label, (RectF){x, row.y, label_w - px(app, 34), px(app, 24)}, 0,
               g_theme.text);
    if (badge.len)
        draw_label(app, app->small, badge,
                   (RectF){x + label_w - px(app, 30), row.y, px(app, 26), px(app, 24)}, 2,
                   g_theme.dim);
    // The bar, its length the share of the largest, split by direction.
    f32 bx = x + label_w, bw = row.x + row.w - bx - value_w - px(app, 8);
    f32 by = row.y + px(app, 9), bh = px(app, 7);
    gfx_rect_styled(r, (RectF){bx, by, bw, bh}, g_theme.control, bh * 0.5f, 0, g_theme.control);
    if (max && total) {
        f32 full = bw * (f32)((f64)total / (f64)max);
        u64 in = by_packets ? c.packets[DIR_IN] : c.bytes[DIR_IN];
        f32 in_w = full * (f32)((f64)in / (f64)total);
        if (in_w >= 1)
            gfx_rect_styled(r, (RectF){bx, by, in_w, bh}, g_theme.chart_in, bh * 0.5f, 0,
                            g_theme.chart_in);
        if (full - in_w >= 1)
            gfx_rect_styled(r, (RectF){bx + in_w, by, full - in_w, bh}, g_theme.chart_out,
                            bh * 0.5f, 0, g_theme.chart_out);
    }
    char value[32];
    if (by_packets)
        format_count(total, value, sizeof value);
    else
        format_bytes(total, value, sizeof value);
    draw_label(app, app->small, str_from_cstr(value),
               (RectF){row.x + row.w - value_w, row.y, value_w - px(app, 8), px(app, 24)}, 2,
               g_theme.dim);
}

void overview_draw(App *app, RectF box) {
    Session *s = &app->session;
    Traffic *t = &s->traffic;
    f32 pad = px(app, 20), gap = px(app, 12);
    f32 x = box.x + pad, w = box.w - 2 * pad, y = box.y + pad;
    // Cards.
    f32 ch = px(app, 92), cw = (w - 3 * gap) / 4;
    char value[64], note[128], a[32], b[32];
    format_bytes(t->total.bytes[DIR_IN], value, sizeof value);
    format_count(t->total.packets[DIR_IN], a, sizeof a);
    snprintf(note, sizeof note, "%s packets in", a);
    stat_card(app, (RectF){x, y, cw, ch}, "RECEIVED", value, note, g_theme.chart_in);
    format_bytes(t->total.bytes[DIR_OUT], value, sizeof value);
    format_count(t->total.packets[DIR_OUT], a, sizeof a);
    snprintf(note, sizeof note, "%s packets out", a);
    stat_card(app, (RectF){x + cw + gap, y, cw, ch}, "SENT", value, note, g_theme.chart_out);
    format_count((u64)t->hosts.len, value, sizeof value);
    format_count((u64)t->conns.len, a, sizeof a);
    snprintf(note, sizeof note, "%s connections", a);
    stat_card(app, (RectF){x + 2 * (cw + gap), y, cw, ch}, "HOSTS", value, note, g_theme.series3);
    u64 kept = counts_packets(t->total), out = t->seen_packets - MIN(kept, t->seen_packets);
    u64 dropped = s->status.system_dropped + s->status.queue_dropped;
    if (s->options.filter[0]) {
        format_count(out, value, sizeof value);
        snprintf(note, sizeof note, "%.1f%% of the packets left out",
                 t->seen_packets ? 100.0 * (double)out / (double)t->seen_packets : 0.0);
        stat_card(app, (RectF){x + 3 * (cw + gap), y, cw, ch}, "FILTERED OUT", value, note,
                  g_theme.series4);
    } else {
        format_count(dropped, value, sizeof value);
        format_count(t->undecoded, b, sizeof b);
        snprintf(note, sizeof note, "%s frames not IP nor ARP", b);
        stat_card(app, (RectF){x + 3 * (cw + gap), y, cw, ch}, "DROPPED", value, note,
                  dropped ? g_theme.bad : g_theme.good);
    }
    y += ch + gap;
    // The chart.
    f32 lists_h = MAX(px(app, 190), (box.y + box.h - y) * 0.42f);
    f32 chart_h = box.y + box.h - y - lists_h - gap - pad;
    if (chart_h > px(app, 80)) {
        RectF cc = {x, y, w, chart_h};
        card(app, cc);
        chart_draw(
            app, (RectF){x + px(app, 14), y + px(app, 14), w - px(app, 28), chart_h - px(app, 26)},
            false);
        y += chart_h + gap;
    }
    // The top lists.
    f32 lw = (w - gap) / 2, lh = box.y + box.h - y - pad;
    if (lh < px(app, 60)) return;
    bool by_bytes = !app->settings.chart_packets;
    for (int list = 0; list < 2; list++) {
        RectF lc = {x + (f32)list * (lw + gap), y, lw, lh};
        card(app, lc);
        f32 ry = section_title(app, lc.x + px(app, 14), lc.y + px(app, 12), lc.w,
                               list ? "SERVICES" : "HOSTS");
        f32 rh = px(app, 26);
        u32 rows = (u32)MAX(0, floorf((lc.y + lc.h - ry - px(app, 8)) / rh));
        U32Array *top = list ? &app->top_services : &app->top_hosts;
        if (list)
            traffic_top_services(t, rows, by_bytes, top);
        else
            traffic_top_hosts(t, rows, by_bytes, top);
        if (!top->len)
            draw_label(app, app->fonts, S("Nothing yet."),
                       (RectF){lc.x + px(app, 14), ry, lc.w, rh}, 0, g_theme.faint);
        u64 max = 0;
        for (usize i = 0; i < top->len; i++) {
            Counts c = list ? t->services.items[top->items[i]].counts
                            : t->hosts.items[top->items[i]].counts;
            max = MAX(max, by_bytes ? counts_bytes(c) : counts_packets(c));
        }
        for (usize i = 0; i < top->len; i++) {
            RectF row = {lc.x + px(app, 6), ry + (f32)i * rh, lc.w - px(app, 12), rh};
            if (list) {
                const ServiceStat *sv = &t->services.items[top->items[i]];
                top_row(app, row, str_from_cstr(sv->name), S(""), false, sv->counts, max,
                        "inspect-service", top->items[i]);
            } else {
                const Host *h = &t->hosts.items[top->items[i]];
                char name[160];
                host_label(h, name, sizeof name);
                top_row(app, row, str_from_cstr(name), str_from_cstr(h->geo.country), h->favorite,
                        h->counts, max, "inspect-host", top->items[i]);
            }
        }
    }
}
