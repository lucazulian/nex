// What Nex measures about itself, shown to the person who runs it: the Input button of the
// status bar and a panel above it with three pages, the metrics with a chart of the one chosen,
// the event log, and the crash and hang reports. Nothing is sent anywhere; recording lives in
// src/telemetry, this file starts it, feeds it what the main loop sees, and reads it.
#include "app/app.h"

#include "platform/os.h"

#include <math.h>
#include <stdio.h>
#include <string.h>
#include <sys/utsname.h>
#include <time.h>

typedef enum TelPage {
    TEL_PAGE_METRICS,
    TEL_PAGE_EVENTS,
    TEL_PAGE_REPORTS,
    TEL_PAGE_COUNT
} TelPage;

#define REFRESH_NS 500000000ull // the panel and the button follow the numbers twice a second
#define SLOW_FRAME_MS 250.0

static void diagnostics_dir(char *out, usize cap) {
    char dir[SETTINGS_PATH_MAX];
    settings_dir(dir, sizeof dir);
    snprintf(out, cap, "%s/diagnostics", dir);
}

// --- configuration --------------------------------------------------------------------------

static void start_diagnostics(App *app, u32 hang_ms) {
    Telemetry *t = &app->tel;
    char dir[SETTINGS_PATH_MAX + 16], version[160], header[512];
    diagnostics_dir(dir, sizeof dir);
    about_version(version, sizeof version);
    struct utsname u;
    if (uname(&u) != 0) memset(&u, 0, sizeof u);
    snprintf(header, sizeof header, "Nex %s\nsystem: %s %s %s\n\n", version, u.sysname, u.release,
             u.machine);
    TelReport previous[ARRAY_LEN(t->previous)];
    u32 n = 0;
    if (!tel_diag_start(dir, header, hang_ms, previous, ARRAY_LEN(previous), &n)) {
        app_set_status(app, "telemetry: cannot write diagnostics to %s", dir);
        return;
    }
    // Kept for the Reports page: the next start of diagnostics finds none.
    if (n) {
        memcpy(t->previous, previous, n * sizeof *previous);
        t->previous_count = n;
        app_set_status(app, "the last session did not end cleanly: Telemetry > Reports");
        for (u32 i = 0; i < n; i++)
            tel_event(TEL_WARN, TEL_APP, "the session of process %d ended %s", previous[i].pid,
                      previous[i].kind == TEL_REPORT_CRASH ? "in a crash"
                                                           : "without closing (no report)");
    }
    tel_event(TEL_INFO, TEL_APP, "diagnostics on; hang reports %s", hang_ms ? "on" : "off");
}

void telemetry_configure(App *app) {
    const Settings *s = &app->settings;
    Telemetry *t = &app->tel;
    bool was_on = tel_metrics_on() || tel_diagnostics_on();
    tel_configure(s->telemetry_metrics, s->telemetry_diagnostics);
    if (s->telemetry_diagnostics && !tel_diag_running())
        start_diagnostics(app, s->hang_ms);
    else if (!s->telemetry_diagnostics && tel_diag_running())
        tel_diag_stop();
    else if (s->telemetry_diagnostics && s->hang_ms != t->hang_ms)
        tel_diag_set_hang_ms(s->hang_ms);
    t->hang_ms = s->hang_ms;
    if (!was_on && (s->telemetry_metrics || s->telemetry_diagnostics)) {
        char version[160];
        about_version(version, sizeof version);
        tel_event(TEL_INFO, TEL_APP, "telemetry on in Nex %s", version);
    }
    app->dirty = true;
}

void telemetry_shutdown(App *app) {
    UNUSED(app);
    tel_diag_stop(); // a clean end: the session's lock goes with it
}

// --- what the main loop reports -------------------------------------------------------------

void telemetry_input(App *app) {
    if (!app->tel.input_ns) app->tel.input_ns = tel_now();
}

void telemetry_frame(App *app, f32 work_ms) {
    if (!tel_metrics_on()) {
        app->tel.input_ns = 0;
        return;
    }
    tel_record_ms(TEL_APP, "frame", work_ms);
    if (work_ms > FRAME_BUDGET_MS) tel_count(TEL_APP, "frames over budget", 1);
    if (work_ms > SLOW_FRAME_MS)
        tel_event(TEL_WARN, TEL_APP, "a frame took %.0f ms", (double)work_ms);
    if (app->tel.input_ns) {
        tel_record_since(TEL_APP, "input to frame", app->tel.input_ns);
        app->tel.input_ns = 0;
    }
}

static const TelSeries *find_series(const TelSnapshot *snap, u8 group, const char *name) {
    for (u32 i = 0; i < snap->series_count; i++)
        if (snap->series[i].group == group && !strcmp(snap->series[i].name, name))
            return &snap->series[i];
    return NULL;
}

void telemetry_tick(App *app) {
    Telemetry *t = &app->tel;
    if (!tel_metrics_on() && !tel_diagnostics_on()) {
        t->input_ns = 0;
        return;
    }
    // The meters of the status bar, as gauges, each time they take a sample.
    const Perf *p = &app->perf;
    if (p->usage_count && p->usage_ns != t->usage_ns) {
        t->usage_ns = p->usage_ns;
        u32 last = (p->usage_head + USAGE_HISTORY - 1) % USAGE_HISTORY;
        tel_gauge(TEL_SYSTEM, "cpu %", p->cpu[last]);
        tel_gauge(TEL_SYSTEM, "memory MB", p->memory[last]);
    }
    u64 generation = tel_generation();
    if (generation == t->checked_generation || app->now_ns - t->checked_ns < REFRESH_NS) return;
    t->checked_generation = generation;
    t->checked_ns = app->now_ns;
    ArenaMark scratch = scratch_begin(NULL);
    TelSnapshot *snap = tel_snapshot(scratch.arena);
    u32 unseen = 0;
    for (u32 i = 0; i < snap->event_count; i++) {
        const TelEvent *e = &snap->events[i];
        if (e->level < TEL_WARN) continue;
        t->problem_uptime = MAX(t->problem_uptime, e->uptime);
        if (e->uptime > t->seen_uptime) unseen++;
    }
    const TelSeries *input = find_series(snap, TEL_APP, "input to frame");
    f64 p95 = input ? tel_percentile(input, 0.95) : 0;
    scratch_end(scratch);
    // A redraw only for what can be seen: the panel, or the button's numbers changing.
    char before[32], after[32];
    snprintf(before, sizeof before, "%.1f", t->input_p95);
    snprintf(after, sizeof after, "%.1f", p95);
    if (t->open || unseen != t->unseen || strcmp(before, after) != 0) app->dirty = true;
    t->unseen = unseen;
    t->input_p95 = p95;
    if (t->open) t->seen_uptime = t->problem_uptime, t->unseen = 0;
}

// --- formatting -----------------------------------------------------------------------------

static void format_ms(char *out, usize cap, f64 ms) {
    if (ms < 10)
        snprintf(out, cap, "%.2f ms", ms);
    else if (ms < 100)
        snprintf(out, cap, "%.1f ms", ms);
    else if (ms < 10000)
        snprintf(out, cap, "%.0f ms", ms);
    else
        snprintf(out, cap, "%.1f s", ms / 1000);
}

static void format_value(char *out, usize cap, const TelSeries *s, f64 v) {
    if (s->kind == TEL_LATENCY)
        format_ms(out, cap, v);
    else if (v == floor(v) && fabs(v) < 1e15)
        snprintf(out, cap, "%.0f", v);
    else
        snprintf(out, cap, "%.2f", v);
}

static void format_when(char *out, usize cap, i64 when, bool date) {
    time_t tt = (time_t)when;
    struct tm tm;
    localtime_r(&tt, &tm);
    strftime(out, cap, date ? "%Y-%m-%d %H:%M:%S" : "%H:%M:%S", &tm);
}

static Color level_color(u8 level) {
    return level == TEL_ERROR ? g_theme.bad : level == TEL_WARN ? g_theme.warn : g_theme.dim;
}

// --- the status bar button ------------------------------------------------------------------

f32 telemetry_status_item(App *app, f32 right, f32 top, f32 h) {
    if (!tel_metrics_on() && !tel_diagnostics_on()) return right;
    Telemetry *t = &app->tel;
    FontSet *fonts = app->small;
    FontMetrics m = fontset_metrics(fonts);
    char label[48];
    Color color = g_theme.text;
    if (tel_metrics_on() && t->input_p95 > 0) {
        char ms[24];
        format_ms(ms, sizeof ms, t->input_p95);
        snprintf(label, sizeof label, "Input %s", ms);
        if (t->input_p95 > 50)
            color = g_theme.bad;
        else if (t->input_p95 > 2 * FRAME_BUDGET_MS)
            color = g_theme.warn;
    } else {
        snprintf(label, sizeof label, "Telemetry");
    }
    char count[16] = "";
    if (t->unseen) snprintf(count, sizeof count, "%u", MIN(t->unseen, 999u));
    f32 pad = px(app, 6), icon = t->unseen ? px(app, 18) : 0;
    // As wide as the widest usual reading, so the button stays still while the number changes.
    f32 label_w =
        MAX(text_width(fonts, str_from_cstr(label)),
            MAX(text_width(fonts, S("Input 88.88 ms")), text_width(fonts, S("Input 888 ms"))));
    f32 w = ceilf(label_w) + 2 * pad;
    if (t->unseen) w += icon + ceilf(text_width(fonts, str_from_cstr(count))) + pad / 2;
    RectF box = {right - w, top, w, h};
    gfx_rect_styled(app->renderer, box, g_theme.panel, px(app, 5), MAX(1, px(app, 1)),
                    g_theme.panel_border);
    bool hot =
        hit_add(app, box, "toggle-telemetry", 0,
                tel_metrics_on() ? "Telemetry: input to frame, 95th percentile" : "Telemetry");
    if (hot || t->open)
        gfx_rect_styled(app->renderer, box, color_alpha(g_theme.panel, 0), px(app, 5),
                        MAX(1, px(app, 1)), g_theme.accent);
    f32 baseline = roundf(top + (h - m.line_height) / 2 + m.baseline);
    f32 x =
        draw_text(app, fonts, str_from_cstr(label), box.x + pad, baseline, color, box.x, box.x + w);
    if (t->unseen) {
        icon_draw(app, ICON_WARNING, (RectF){x + pad / 2, top, icon, h}, g_theme.warn);
        draw_text(app, fonts, str_from_cstr(count), x + pad / 2 + icon, baseline, g_theme.warn,
                  box.x, box.x + w);
    }
    return box.x;
}

// --- the panel ------------------------------------------------------------------------------

static void text_at(App *app, Str s, f32 x, f32 y, Color c, f32 clip_r) {
    FontMetrics m = fontset_metrics(app->small);
    draw_text(app, app->small, s, x, y + m.baseline, c, x, clip_r);
}

static void text_right(App *app, const char *s, f32 right, f32 y, Color c) {
    Str str = str_from_cstr(s);
    text_at(app, str, right - ceilf(text_width(app->small, str)), y, c, right + 1);
}

// A small button in the header; returns its left edge.
static f32 header_button(App *app, const char *label, f32 right, f32 y, const char *action) {
    FontMetrics m = fontset_metrics(app->small);
    Str s = str_from_cstr(label);
    f32 pad = px(app, 8), w = ceilf(text_width(app->small, s)) + 2 * pad;
    RectF box = {right - w, y - px(app, 3), w, m.line_height + px(app, 6)};
    bool hot = hit_add(app, box, action, 0, NULL);
    gfx_rect_styled(app->renderer, box, hot ? g_theme.hover : color_alpha(g_theme.panel, 0),
                    px(app, 4), MAX(1, px(app, 1)), g_theme.panel_border);
    text_at(app, s, box.x + pad, y, g_theme.text, box.x + w);
    return box.x;
}

// The chosen series, or else the first that says the most: input to frame, the frame, any
// latency, anything.
static const TelSeries *chosen_series(App *app, const TelSnapshot *snap) {
    Telemetry *t = &app->tel;
    const TelSeries *s = t->sel_name[0] ? find_series(snap, t->sel_group, t->sel_name) : NULL;
    if (!s) s = find_series(snap, TEL_APP, "input to frame");
    if (!s) s = find_series(snap, TEL_APP, "frame");
    for (u32 i = 0; !s && i < snap->series_count; i++)
        if (snap->series[i].kind == TEL_LATENCY) s = &snap->series[i];
    if (!s && snap->series_count) s = &snap->series[0];
    return s;
}

static void draw_chart(App *app, const TelSeries *s, RectF box) {
    Renderer *r = app->renderer;
    FontMetrics m = fontset_metrics(app->small);
    char title[160], stats[200], a[24], b[24], c[24], d[24];
    snprintf(title, sizeof title, "%s · %s", tel_group_name((TelGroup)s->group), s->name);
    if (s->kind == TEL_LATENCY) {
        format_ms(a, sizeof a, s->count ? s->sum / (f64)s->count : 0);
        format_ms(b, sizeof b, tel_percentile(s, 0.5));
        format_ms(c, sizeof c, tel_percentile(s, 0.95));
        format_ms(d, sizeof d, s->max);
        snprintf(stats, sizeof stats, "%llu samples   average %s   median %s   p95 %s   max %s",
                 (unsigned long long)s->count, a, b, c, d);
    } else if (s->kind == TEL_COUNTER) {
        format_value(a, sizeof a, s, s->sum);
        snprintf(stats, sizeof stats, "total %s in %llu changes", a, (unsigned long long)s->count);
    } else {
        format_value(a, sizeof a, s, s->last);
        format_value(b, sizeof b, s, s->min);
        format_value(c, sizeof c, s, s->max);
        snprintf(stats, sizeof stats, "now %s   min %s   max %s   %llu samples", a, b, c,
                 (unsigned long long)s->count);
    }
    text_at(app, str_from_cstr(title), box.x, box.y, g_theme.text, box.x + box.w * 0.45f);
    text_right(app, stats, box.x + box.w, box.y, g_theme.dim);

    // The last samples on the left; for a latency, how they spread on the right.
    f32 top = box.y + m.line_height + px(app, 6), h = box.h - (top - box.y);
    bool histogram = s->kind == TEL_LATENCY;
    f32 gap = px(app, 10), plot_w = histogram ? floorf((box.w - gap) * 0.62f) : box.w;
    RectF plot = {box.x, top, plot_w, h};
    gfx_rect_styled(r, plot, color_alpha(g_theme.background, 0.6f), px(app, 4), MAX(1, px(app, 1)),
                    g_theme.panel_border);
    f32 peak = 0;
    for (u32 i = 0; i < s->recent_count; i++) peak = MAX(peak, s->recent[i]);
    f32 full = peak > 0 ? peak * 1.1f : 1;
    f32 inner = plot.h - px(app, 8), base = plot.y + plot.h - px(app, 4);
    f32 bar_w = (plot.w - px(app, 8)) / (f32)TEL_RECENT;
    f32 x0 = plot.x + px(app, 4) + (f32)(TEL_RECENT - s->recent_count) * bar_w;
    f32 p95 = histogram ? (f32)tel_percentile(s, 0.95) : 0;
    for (u32 i = 0; i < s->recent_count; i++) {
        f32 bx = floorf(x0 + (f32)i * bar_w), bw = MAX(1, floorf(x0 + (f32)(i + 1) * bar_w) - bx);
        f32 bh = MAX(1, roundf(inner * CLAMP(s->recent[i] / full, 0, 1)));
        Color col = histogram && s->recent[i] > p95 ? g_theme.warn : g_theme.accent;
        gfx_rect(r, (RectF){bx, base - bh, bw, bh}, col);
    }
    char label[48];
    format_value(label, sizeof label, s, full);
    text_at(app, str_from_cstr(label), plot.x + px(app, 6), plot.y + px(app, 3), g_theme.dim,
            plot.x + plot.w);
    snprintf(label, sizeof label, "last %u", s->recent_count);
    text_right(app, label, plot.x + plot.w - px(app, 6), plot.y + px(app, 3), g_theme.dim);
    if (!histogram) return;

    RectF hist = {plot.x + plot.w + gap, top, box.w - plot_w - gap, h};
    gfx_rect_styled(r, hist, color_alpha(g_theme.background, 0.6f), px(app, 4), MAX(1, px(app, 1)),
                    g_theme.panel_border);
    u32 lo = TEL_BUCKETS, hi = 0, most = 0;
    for (u32 i = 0; i < TEL_BUCKETS; i++) {
        if (!s->buckets[i]) continue;
        lo = MIN(lo, i), hi = MAX(hi, i), most = MAX(most, s->buckets[i]);
    }
    if (!most) return;
    f32 label_h = m.line_height + px(app, 2);
    f32 hb = hist.y + hist.h - px(app, 4) - label_h, hh = hb - hist.y - px(app, 6);
    u32 n = hi - lo + 1;
    f32 w = (hist.w - px(app, 8)) / (f32)n;
    for (u32 i = 0; i < n; i++) {
        u32 v = s->buckets[lo + i];
        if (!v) continue;
        f32 bx = floorf(hist.x + px(app, 4) + (f32)i * w);
        f32 bw = MAX(1, floorf(hist.x + px(app, 4) + (f32)(i + 1) * w) - bx - (w > 3 ? 1 : 0));
        f32 bh = MAX(1, roundf(hh * (f32)v / (f32)most));
        gfx_rect(r, (RectF){bx, hb - bh, bw, bh}, color_alpha(g_theme.series4, 0.9f));
    }
    format_ms(a, sizeof a, s->min);
    format_ms(b, sizeof b, s->max);
    text_at(app, str_from_cstr(a), hist.x + px(app, 6), hb + px(app, 2), g_theme.dim,
            hist.x + hist.w / 2);
    text_right(app, b, hist.x + hist.w - px(app, 6), hb + px(app, 2), g_theme.dim);
}

// Scrolls the list so that `scroll` stays inside it; returns the first row to draw.
static u32 list_first(Telemetry *t, u32 rows, u32 visible) {
    f32 most = rows > visible ? (f32)(rows - visible) : 0;
    t->scroll = CLAMP(t->scroll, 0, most);
    return (u32)t->scroll;
}

static void draw_off(App *app, RectF body, const char *what, const char *key) {
    FontMetrics m = fontset_metrics(app->small);
    char line[200];
    snprintf(line, sizeof line, "%s are off.", what);
    text_at(app, str_from_cstr(line), body.x, body.y, g_theme.text, body.x + body.w);
    snprintf(line, sizeof line, "Turn them on in settings.json:  \"telemetry\": { \"%s\": true }",
             key);
    text_at(app, str_from_cstr(line), body.x, body.y + m.line_height * 1.5f, g_theme.dim,
            body.x + body.w);
    text_at(app, S("Nothing is sent anywhere: it stays in memory, and on disk for reports."),
            body.x, body.y + m.line_height * 2.7f, g_theme.dim, body.x + body.w);
}

static void draw_metrics(App *app, const TelSnapshot *snap, RectF body) {
    Telemetry *t = &app->tel;
    Renderer *r = app->renderer;
    FontMetrics m = fontset_metrics(app->small);
    if (!snap->metrics) {
        draw_off(app, body, "Metrics", "metrics");
        return;
    }
    if (!snap->series_count) {
        text_at(app, S("Nothing measured yet."), body.x, body.y, g_theme.dim, body.x + body.w);
        return;
    }
    const TelSeries *chosen = chosen_series(app, snap);
    f32 chart_h = MIN(px(app, 170), body.h * 0.45f);
    if (chosen) draw_chart(app, chosen, (RectF){body.x, body.y, body.w, chart_h});

    // The table: a header, then one row per series under the name of its group.
    f32 y = body.y + chart_h + px(app, 12), row_h = m.line_height + px(app, 4);
    f32 cols[6] = {body.w * 0.40f, body.w * 0.49f, body.w * 0.60f,
                   body.w * 0.71f, body.w * 0.82f, body.w * 0.93f};
    static const char *const heads[] = {"count", "average", "median", "p95", "max"};
    text_at(app, S("series"), body.x, y, g_theme.dim, body.x + cols[0]);
    for (u32 i = 0; i < ARRAY_LEN(heads); i++)
        text_right(app, heads[i], body.x + cols[i + 1], y, g_theme.dim);
    y += row_h;
    gfx_rect(r, (RectF){body.x, y - px(app, 2), body.w, MAX(1, px(app, 1))}, g_theme.panel_border);
    RectF list = {body.x, y, body.w, body.y + body.h - y};
    t->list = list;
    t->row_h = row_h;

    // Rows: a group header is the series' index with the top bit set.
    u32 rows = 0;
    ArenaMark scratch = scratch_begin(NULL);
    u32 *row = arena_push(scratch.arena, sizeof(u32) * 2 * (snap->series_count + 1), 4);
    for (u32 i = 0; i < snap->series_count; i++) {
        if (i == 0 || snap->series[i].group != snap->series[i - 1].group)
            row[rows++] = 0x80000000u | i;
        row[rows++] = i;
    }
    u32 visible = (u32)MAX(1, floorf(list.h / row_h));
    u32 first = list_first(t, rows, visible);
    gfx_clip(r, &list);
    for (u32 k = first; k < rows && k < first + visible + 1; k++) {
        f32 ry = list.y + (f32)(k - first) * row_h;
        u32 i = row[k] & 0x7fffffffu;
        const TelSeries *s = &snap->series[i];
        if (row[k] & 0x80000000u) {
            text_at(app, str_from_cstr(tel_group_name((TelGroup)s->group)), list.x, ry + px(app, 2),
                    g_theme.accent, list.x + cols[0]);
            continue;
        }
        RectF hit = {list.x, ry, list.w, row_h};
        bool on = s == chosen;
        bool hot = hit_add(app, hit, "telemetry-series", (i64)i, NULL);
        if (on || hot)
            gfx_rect_styled(r, hit, on ? g_theme.selection : g_theme.hover, px(app, 3), 0,
                            g_theme.selection);
        f32 ty = ry + px(app, 2);
        text_at(app, str_from_cstr(s->name), list.x + px(app, 12), ty, g_theme.text,
                list.x + cols[0]);
        char v[5][24];
        snprintf(v[0], sizeof v[0], "%llu", (unsigned long long)s->count);
        if (s->kind == TEL_LATENCY) {
            format_ms(v[1], sizeof v[1], s->count ? s->sum / (f64)s->count : 0);
            format_ms(v[2], sizeof v[2], tel_percentile(s, 0.5));
            format_ms(v[3], sizeof v[3], tel_percentile(s, 0.95));
            format_ms(v[4], sizeof v[4], s->max);
        } else {
            // A counter's total and a gauge's latest value, where a latency has its average.
            format_value(v[1], sizeof v[1], s, s->kind == TEL_COUNTER ? s->sum : s->last);
            v[2][0] = v[3][0] = 0;
            format_value(v[4], sizeof v[4], s, s->max);
        }
        for (u32 c = 0; c < 5; c++) text_right(app, v[c], list.x + cols[c + 1], ty, g_theme.text);
        // Its recent samples, in a line of small bars.
        f32 sx = list.x + cols[5] + px(app, 6), sw = list.w - cols[5] - px(app, 6);
        u32 n = MIN(s->recent_count, 40u);
        f32 peak = 0;
        for (u32 j = s->recent_count - n; j < s->recent_count; j++) peak = MAX(peak, s->recent[j]);
        f32 bw = sw / 40, base = ry + row_h - px(app, 3), bh_full = row_h - px(app, 6);
        for (u32 j = 0; j < n && peak > 0; j++) {
            f32 val = s->recent[s->recent_count - n + j];
            f32 bh = MAX(1, roundf(bh_full * val / peak));
            gfx_rect(
                r, (RectF){floorf(sx + (f32)(40 - n + j) * bw), base - bh, MAX(1, floorf(bw)), bh},
                color_alpha(g_theme.accent, 0.8f));
        }
    }
    gfx_clip(r, NULL);
    scratch_end(scratch);
}

static void draw_events(App *app, const TelSnapshot *snap, RectF body) {
    Telemetry *t = &app->tel;
    Renderer *r = app->renderer;
    FontMetrics m = fontset_metrics(app->small);
    if (!snap->diagnostics && !snap->event_count) {
        draw_off(app, body, "Diagnostics", "diagnostics");
        return;
    }
    f32 row_h = m.line_height + px(app, 4);
    RectF list = body;
    if (snap->events_dropped) {
        char note[96];
        snprintf(note, sizeof note, "%llu older events were pushed out of the log",
                 (unsigned long long)snap->events_dropped);
        text_at(app, str_from_cstr(note), body.x, body.y, g_theme.dim, body.x + body.w);
        list.y += row_h;
        list.h -= row_h;
    }
    if (!snap->event_count) {
        text_at(app, S("Nothing logged yet."), list.x, list.y, g_theme.dim, list.x + list.w);
        return;
    }
    t->list = list;
    t->row_h = row_h;
    u32 visible = (u32)MAX(1, floorf(list.h / row_h));
    u32 first = list_first(t, snap->event_count, visible);
    f32 time_w = ceilf(text_width(app->small, S("00:00:00"))) + px(app, 12);
    f32 level_w = ceilf(text_width(app->small, S("error"))) + px(app, 12);
    f32 group_w = ceilf(text_width(app->small, S("capture"))) + px(app, 12);
    gfx_clip(r, &list);
    // Newest first.
    for (u32 k = first; k < snap->event_count && k < first + visible + 1; k++) {
        const TelEvent *e = &snap->events[snap->event_count - 1 - k];
        f32 y = list.y + (f32)(k - first) * row_h + px(app, 2), x = list.x;
        char clock[16];
        format_when(clock, sizeof clock, e->time, false);
        text_at(app, str_from_cstr(clock), x, y, g_theme.dim, x + time_w);
        x += time_w;
        text_at(app, str_from_cstr(tel_level_name((TelLevel)e->level)), x, y, level_color(e->level),
                x + level_w);
        x += level_w;
        text_at(app, str_from_cstr(tel_group_name((TelGroup)e->group)), x, y, g_theme.dim,
                x + group_w);
        x += group_w;
        text_at(app, str_from_cstr(e->text), x, y,
                e->level == TEL_INFO ? g_theme.text : level_color(e->level), list.x + list.w);
    }
    gfx_clip(r, NULL);
}

static void draw_reports(App *app, const TelSnapshot *snap, RectF body) {
    Telemetry *t = &app->tel;
    Renderer *r = app->renderer;
    FontMetrics m = fontset_metrics(app->small);
    if (!snap->diagnostics) {
        draw_off(app, body, "Diagnostics", "diagnostics");
        return;
    }
    char dir[SETTINGS_PATH_MAX + 16];
    diagnostics_dir(dir, sizeof dir);
    f32 row_h = m.line_height + px(app, 4), y = body.y;
    char line[700];
    snprintf(line, sizeof line, "In %s; the newest %d are kept. A click shows one in the Finder.",
             dir, TEL_KEEP_REPORTS);
    text_at(app, str_from_cstr(line), body.x, y, g_theme.dim, body.x + body.w);
    y += row_h * 1.4f;
    for (u32 i = 0; i < t->previous_count; i++) {
        const TelReport *p = &t->previous[i];
        char when[32];
        format_when(when, sizeof when, p->time, true);
        snprintf(line, sizeof line, "The session of %s (process %d) did not end cleanly%s.", when,
                 p->pid, p->kind == TEL_REPORT_CRASH ? ": it crashed" : "");
        text_at(app, str_from_cstr(line), body.x, y, g_theme.warn, body.x + body.w);
        y += row_h;
    }
    if (t->previous_count) y += row_h * 0.4f;
    TelReport reports[TEL_KEEP_REPORTS];
    u32 n = tel_diag_reports(dir, reports, ARRAY_LEN(reports));
    if (!n) {
        text_at(app, S("No crash or hang reports."), body.x, y, g_theme.dim, body.x + body.w);
        return;
    }
    RectF list = {body.x, y, body.w, body.y + body.h - y};
    t->list = list;
    t->row_h = row_h;
    u32 visible = (u32)MAX(1, floorf(list.h / row_h));
    u32 first = list_first(t, n, visible);
    gfx_clip(r, &list);
    for (u32 k = first; k < n && k < first + visible + 1; k++) {
        const TelReport *rep = &reports[k];
        RectF hit = {list.x, list.y + (f32)(k - first) * row_h, list.w, row_h};
        if (hit_add(app, hit, "telemetry-report", (i64)k, "Show it in the Finder"))
            gfx_rect_styled(r, hit, g_theme.hover, px(app, 3), 0, g_theme.hover);
        char when[32];
        format_when(when, sizeof when, rep->time, true);
        f32 ty = hit.y + px(app, 2);
        bool crash = rep->kind == TEL_REPORT_CRASH;
        text_at(app, crash ? S("crash") : S("hang"), list.x + px(app, 4), ty,
                crash ? g_theme.bad : g_theme.warn, list.x + px(app, 60));
        text_at(app, str_from_cstr(when), list.x + px(app, 64), ty, g_theme.text,
                list.x + px(app, 220));
        const char *name = strrchr(rep->path, '/');
        text_at(app, str_from_cstr(name ? name + 1 : rep->path), list.x + px(app, 224), ty,
                g_theme.dim, list.x + list.w);
    }
    gfx_clip(r, NULL);
}

void telemetry_draw(App *app) {
    Telemetry *t = &app->tel;
    if (!t->open || app->thumbnail) {
        t->rect = (RectF){0};
        return;
    }
    Renderer *r = app->renderer;
    FontMetrics m = fontset_metrics(app->small);
    ArenaMark scratch = scratch_begin(NULL);
    TelSnapshot *snap = tel_snapshot(scratch.arena);
    f32 pad = px(app, 12), status_h = px(app, 28);
    f32 w = MIN(px(app, 820), (f32)app->fb_w - px(app, 16));
    f32 h = MIN(px(app, 600), (f32)app->fb_h - status_h - px(app, 16));
    f32 x = (f32)app->fb_w - px(app, 8) - w;
    f32 y = (f32)app->fb_h - status_h - px(app, 6) - h;
    t->rect = (RectF){x, y, w, h};
    Color fill = g_theme.panel;
    fill.a = 1;
    Color shadow = color_alpha(color_rgb(0), 0.25f);
    gfx_rect_styled(r, (RectF){x + px(app, 2), y + px(app, 4), w, h}, shadow, px(app, 8), 0,
                    shadow);
    gfx_rect_styled(r, t->rect, fill, px(app, 8), MAX(1, px(app, 1)), g_theme.panel_border);
    // The panel takes the clicks under it.
    hit_add(app, t->rect, NULL, 0, NULL);

    // Title, what is on, and the two buttons.
    f32 cy = y + pad, right = x + w - pad;
    FontMetrics tm = fontset_metrics(app->fonts);
    draw_text_bold(app, app->fonts, S("Telemetry"), x + pad, cy + tm.baseline - px(app, 2),
                   g_theme.text, x, x + w);
    right = header_button(app, "Clear", right, cy, "telemetry-clear") - px(app, 6);
    right = header_button(app, "Export", right, cy, "telemetry-export") - px(app, 10);
    char state[160], since[16];
    format_when(since, sizeof since, snap->started, false);
    snprintf(state, sizeof state, "metrics %s · diagnostics %s · since %s · stays on this machine",
             snap->metrics ? "on" : "off", snap->diagnostics ? "on" : "off", since);
    text_right(app, state, right, cy, g_theme.dim);
    cy += m.line_height + px(app, 12);

    // The pages, as tabs.
    u32 counts[TEL_PAGE_COUNT] = {snap->series_count, snap->event_count, 0};
    if (snap->diagnostics) {
        char dir[SETTINGS_PATH_MAX + 16];
        diagnostics_dir(dir, sizeof dir);
        TelReport reports[TEL_KEEP_REPORTS];
        counts[TEL_PAGE_REPORTS] = tel_diag_reports(dir, reports, ARRAY_LEN(reports));
    }
    static const char *const names[TEL_PAGE_COUNT] = {"Metrics", "Events", "Reports"};
    f32 tx = x + pad;
    for (u32 i = 0; i < TEL_PAGE_COUNT; i++) {
        char label[48];
        snprintf(label, sizeof label, "%s %u", names[i], counts[i]);
        Str s = str_from_cstr(label);
        f32 tw = ceilf(text_width(app->small, s)) + px(app, 16);
        RectF tab = {tx, cy - px(app, 4), tw, m.line_height + px(app, 10)};
        bool on = t->page == i;
        hit_add(app, tab, "telemetry-page", i, NULL);
        text_at(app, s, tx + px(app, 8), cy, on ? g_theme.text : g_theme.dim, tx + tw);
        if (on)
            gfx_rect(r, (RectF){tab.x, tab.y + tab.h - px(app, 2), tab.w, px(app, 2)},
                     g_theme.accent);
        tx += tw + px(app, 4);
    }
    cy += m.line_height + px(app, 6);
    gfx_rect(r, (RectF){x + pad, cy, w - 2 * pad, MAX(1, px(app, 1))}, g_theme.panel_border);
    cy += px(app, 10);

    RectF body = {x + pad, cy, w - 2 * pad, y + h - pad - cy};
    t->list = (RectF){0};
    if (t->page == TEL_PAGE_METRICS)
        draw_metrics(app, snap, body);
    else if (t->page == TEL_PAGE_EVENTS)
        draw_events(app, snap, body);
    else
        draw_reports(app, snap, body);
    t->checked_generation = tel_generation();
    scratch_end(scratch);
}

bool telemetry_scroll(App *app, f32 x, f32 y, f32 dy) {
    Telemetry *t = &app->tel;
    if (!t->open || !rect_contains(t->rect, x, y)) return false;
    if (t->row_h > 0) t->scroll += dy / t->row_h; // clamped when drawn
    app->dirty = true;
    return true;
}

// --- actions --------------------------------------------------------------------------------

void telemetry_set_open(App *app, bool open) {
    Telemetry *t = &app->tel;
    t->open = open;
    if (open) {
        app->perf.open = false; // the two panels take the same place
        t->seen_uptime = t->problem_uptime;
        t->unseen = 0;
        t->checked_ns = 0;
    }
    app->dirty = true;
}

void telemetry_page(App *app, i64 page) {
    app->tel.page = (u8)CLAMP(page, 0, TEL_PAGE_COUNT - 1);
    app->tel.scroll = 0;
    telemetry_set_open(app, true);
}

void telemetry_choose(App *app, i64 index) {
    ArenaMark scratch = scratch_begin(NULL);
    TelSnapshot *snap = tel_snapshot(scratch.arena);
    if (index >= 0 && (u64)index < snap->series_count) {
        app->tel.sel_group = snap->series[index].group;
        memcpy(app->tel.sel_name, snap->series[index].name, sizeof app->tel.sel_name);
    }
    scratch_end(scratch);
    app->dirty = true;
}

void telemetry_reveal_report(App *app, i64 index) {
    char dir[SETTINGS_PATH_MAX + 16];
    diagnostics_dir(dir, sizeof dir);
    TelReport reports[TEL_KEEP_REPORTS];
    u32 n = tel_diag_reports(dir, reports, ARRAY_LEN(reports));
    if (index < 0 || (u64)index >= n) return;
    window_reveal(app->window, reports[index].path);
    app_set_status(app, "%s", reports[index].path);
}

void telemetry_export(App *app) {
    ArenaMark scratch = scratch_begin(NULL);
    TelSnapshot *snap = tel_snapshot(scratch.arena);
    Str json = tel_snapshot_encode(scratch.arena, snap);
    char path[700];
    export_path(app, "telemetry", "json", path, sizeof path);
    if (!os_write_file(path, json)) {
        app_set_status(app, "telemetry: cannot write %s", path);
    } else {
        window_reveal(app->window, path);
        app_set_status(app, "telemetry written to %s", path);
    }
    scratch_end(scratch);
}

void telemetry_clear(App *app) {
    Telemetry *t = &app->tel;
    tel_reset();
    t->sel_name[0] = 0;
    t->scroll = 0;
    t->seen_uptime = t->problem_uptime = 0;
    t->unseen = 0;
    t->input_p95 = 0;
    app_set_status(app, "telemetry cleared");
}
