// The meters at the right of the status bar: the processor and the memory the process uses with
// their last half minute, and each frame's time with the frames a second. A click on either
// opens the performance panel, with the last two minutes of each. Left of them, the telemetry's
// Input button (telemetry.c).
#include "app/app.h"

#include "platform/os.h"

#include <math.h>
#include <stdio.h>
#include <stdlib.h>

void perf_input(App *app) {
    if (!app->perf.input_ns) app->perf.input_ns = os_now_ns();
}

static int cmp_f32(const void *a, const void *b) {
    f32 x = *(const f32 *)a, y = *(const f32 *)b;
    return x < y ? -1 : x > y;
}

void perf_frame(App *app, f32 work_ms) {
    Perf *p = &app->perf;
    p->frame_ms[p->frame_head] = work_ms;
    p->frame_head = (p->frame_head + 1) % METER_SAMPLES;
    if (p->frame_count < METER_SAMPLES) p->frame_count++;
    p->period_frames++;
    p->period_work_ms += work_ms;
    p->period_max_ms = MAX(p->period_max_ms, work_ms);
    // The input this frame shows: from its event to now.
    if (p->input_ns) {
        p->input_ms[p->input_head] = (f32)((f64)(os_now_ns() - p->input_ns) / 1e6);
        p->input_head = (p->input_head + 1) % INPUT_SAMPLES;
        if (p->input_count < INPUT_SAMPLES) p->input_count++;
        p->input_ns = 0;
        f32 sorted[INPUT_SAMPLES];
        memcpy(sorted, p->input_ms, p->input_count * sizeof *sorted);
        qsort(sorted, p->input_count, sizeof *sorted, cmp_f32);
        p->input_p95 = sorted[(u32)ceilf(0.95f * (f32)p->input_count) - 1];
    }
}

static f32 usage_at(const Perf *p, const f32 *series, u32 n, u32 i) {
    return series[(p->usage_head + USAGE_HISTORY - n + i) % USAGE_HISTORY];
}

bool perf_sample(App *app) {
    Perf *p = &app->perf;
    u64 now = os_now_ns();
    if (p->usage_ns && now - p->usage_ns < 500000000u) return false;
    OsUsage u;
    if (!os_process_usage(&u)) return false;
    if (p->usage_ns) {
        f64 wall = (f64)(now - p->usage_ns);
        f64 cpu = u.cpu_ns > p->usage_cpu_ns ? (f64)(u.cpu_ns - p->usage_cpu_ns) : 0;
        u32 i = p->usage_head;
        p->cpu[i] = (f32)(cpu / wall * 100.0);
        p->memory[i] = (f32)((f64)u.memory / (1024.0 * 1024.0));
        p->fps[i] = (f32)((f64)p->period_frames / (wall / 1e9));
        p->frame[i] = p->period_frames ? p->period_work_ms / (f32)p->period_frames : 0;
        p->input[i] = p->input_p95;
        p->usage_head = (p->usage_head + 1) % USAGE_HISTORY;
        if (p->usage_count < USAGE_HISTORY) p->usage_count++;
        // What the frame meter says, refreshed with the samples so it reads steadily.
        f32 sum = 0;
        for (u32 k = 0; k < p->frame_count; k++) sum += p->frame_ms[k];
        p->shown_ms = p->frame_count ? sum / (f32)p->frame_count : 0;
        p->shown_fps = p->fps[i];
    }
    p->period_frames = 0;
    p->period_work_ms = p->period_max_ms = 0;
    p->usage_ns = now;
    p->usage_cpu_ns = u.cpu_ns;
    return true;
}

// A box of the status bar, outlined in the accent under the pointer and while the panel is open.
static void pill(App *app, RectF box) {
    gfx_rect_styled(app->renderer, box, g_theme.panel, px(app, 5), MAX(1, px(app, 1)),
                    g_theme.panel_border);
    bool hot = hit_add(app, box, "toggle-performance", 0, "CPU, memory, frame times and input");
    if (hot || app->perf.open)
        gfx_rect_styled(app->renderer, box, color_alpha(g_theme.panel, 0), px(app, 5),
                        MAX(1, px(app, 1)), g_theme.accent);
}

// The last USAGE_SAMPLES samples, one bar each, oldest on the left, scaled to `full`.
static void sparkline(App *app, const f32 *values, f32 full, f32 x, f32 base, f32 h, f32 bar_w,
                      Color c) {
    const Perf *p = &app->perf;
    u32 n = MIN(p->usage_count, USAGE_SAMPLES);
    for (u32 i = 0; i < n; i++) {
        f32 v = usage_at(p, values, n, i);
        f32 bh = MAX(1, roundf(h * CLAMP(v / full, 0.04f, 1.0f)));
        gfx_rect(app->renderer,
                 (RectF){x + (f32)(USAGE_SAMPLES - n + i) * bar_w, base - bh, bar_w, bh}, c);
    }
}

static f32 frame_meter(App *app, f32 right, f32 top, f32 h) {
    const Perf *p = &app->perf;
    FontSet *fonts = app->small;
    FontMetrics fm = fontset_metrics(fonts);
    f32 pad = px(app, 6), bar_w = MAX(1, px(app, 0.5f)), graph_w = bar_w * METER_SAMPLES;
    char label[64];
    snprintf(label, sizeof label, "%.2f ms %3.0f fps", (double)p->shown_ms, (double)p->shown_fps);
    // As wide as the widest usual reading, so the box does not move as the numbers change.
    f32 label_w = ceilf(
        MAX(text_width(fonts, str_from_cstr(label)), text_width(fonts, S("88.88 ms 888 fps"))));
    f32 w = graph_w + label_w + 3 * pad;
    RectF box = {right - w, top, w, h};
    pill(app, box);
    Color color = p->shown_ms <= FRAME_BUDGET_MS ? g_theme.good : g_theme.bad;
    draw_text(app, fonts, str_from_cstr(label), box.x + pad,
              roundf(top + (h - fm.line_height) * 0.5f + fm.baseline), color, box.x, box.x + w);
    // One bar per frame, oldest on the left; full height is twice the budget.
    f32 graph_x = box.x + 2 * pad + label_w, graph_h = h - 2 * pad, base = top + h - pad;
    for (u32 i = 0; i < p->frame_count; i++) {
        f32 ms = p->frame_ms[(p->frame_head + METER_SAMPLES - p->frame_count + i) % METER_SAMPLES];
        Color c = ms <= FRAME_BUDGET_MS * 0.5f ? g_theme.good
                  : ms <= FRAME_BUDGET_MS      ? g_theme.warn
                                               : g_theme.bad;
        f32 bh = MAX(1, roundf(graph_h * CLAMP(ms / (FRAME_BUDGET_MS * 2), 0.06f, 1.0f)));
        gfx_rect(app->renderer,
                 (RectF){graph_x + (f32)(METER_SAMPLES - p->frame_count + i) * bar_w, base - bh,
                         bar_w, bh},
                 c);
    }
    gfx_rect(app->renderer,
             (RectF){graph_x, base - roundf(graph_h * 0.5f), graph_w, MAX(1, px(app, 1))},
             g_theme.panel_border);
    return box.x;
}

static f32 usage_meter(App *app, f32 right, f32 top, f32 h) {
    const Perf *p = &app->perf;
    if (!p->usage_count) return right;
    FontSet *fonts = app->small;
    FontMetrics fm = fontset_metrics(fonts);
    f32 pad = px(app, 6), bar_w = MAX(1, px(app, 0.75f)), graph_w = bar_w * USAGE_SAMPLES;
    f32 cpu = usage_at(p, p->cpu, 1, 0), mem = usage_at(p, p->memory, 1, 0);
    char cpu_label[32], mem_label[32];
    snprintf(cpu_label, sizeof cpu_label, "CPU %.0f%%", (double)cpu);
    if (mem >= 1024)
        snprintf(mem_label, sizeof mem_label, "RAM %.2f GB", (double)mem / 1024);
    else
        snprintf(mem_label, sizeof mem_label, "RAM %.0f MB", (double)mem);
    f32 cw =
        ceilf(MAX(text_width(fonts, str_from_cstr(cpu_label)), text_width(fonts, S("CPU 888%"))));
    f32 mw =
        ceilf(MAX(text_width(fonts, str_from_cstr(mem_label)),
                  MAX(text_width(fonts, S("RAM 888 MB")), text_width(fonts, S("RAM 88.88 GB")))));
    f32 w = cw + mw + 2 * graph_w + 6 * pad;
    RectF box = {right - w, top, w, h};
    pill(app, box);
    f32 baseline = roundf(top + (h - fm.line_height) * 0.5f + fm.baseline);
    f32 base = top + h - pad, gh = h - 2 * pad;
    // CPU on a scale of one core, or of the highest sample when more were busy; memory against
    // the most it reached, so growth shows.
    f32 cpu_full = 100, mem_full = 1;
    for (u32 i = 0, n = MIN(p->usage_count, USAGE_SAMPLES); i < n; i++) {
        cpu_full = MAX(cpu_full, usage_at(p, p->cpu, n, i));
        mem_full = MAX(mem_full, usage_at(p, p->memory, n, i));
    }
    f32 x = box.x + pad;
    draw_text(app, fonts, str_from_cstr(cpu_label), x, baseline,
              cpu >= 90 ? g_theme.warn : g_theme.text, box.x, box.x + w);
    x += cw + pad;
    sparkline(app, p->cpu, cpu_full, x, base, gh, bar_w, g_theme.accent);
    x += graph_w + 2 * pad;
    draw_text(app, fonts, str_from_cstr(mem_label), x, baseline, g_theme.text, box.x, box.x + w);
    x += mw + pad;
    sparkline(app, p->memory, mem_full, x, base, gh, bar_w, color_alpha(g_theme.good, 0.9f));
    return box.x;
}

f32 perf_status_draw(App *app, f32 right, f32 top, f32 h) {
    f32 x = frame_meter(app, right, top, h);
    f32 u = usage_meter(app, x - px(app, 6), top, h);
    if (u < x - px(app, 6)) x = u;
    // Left of them, the telemetry's button: input to frame, and problems logged.
    f32 i = telemetry_status_item(app, x - px(app, 6), top, h);
    if (i < x - px(app, 6)) x = i;
    return x;
}

// --- the panel ------------------------------------------------------------------------------

typedef struct Chart {
    const char *title;
    const f32 *series;
    const char *unit;
    u32 decimals;
    Color color;
    f32 floor_full; // the scale's top is at least this
    f32 budget;     // a line, values over it in red; 0 for none
} Chart;

static void format_value(char *out, usize cap, f32 v, const Chart *c) {
    if (!strcmp(c->unit, "MB") && v >= 1024)
        snprintf(out, cap, "%.2f GB", (double)v / 1024);
    else
        snprintf(out, cap, "%.*f%s%s", (int)c->decimals, (double)v, strcmp(c->unit, "%") ? " " : "",
                 c->unit);
}

static void chart(App *app, const Chart *c, RectF box) {
    Renderer *r = app->renderer;
    const Perf *p = &app->perf;
    FontMetrics m = fontset_metrics(app->small);
    u32 n = p->usage_count;
    f32 now = n ? usage_at(p, c->series, n, n - 1) : 0, sum = 0, peak = 0;
    for (u32 i = 0; i < n; i++) {
        f32 v = usage_at(p, c->series, n, i);
        sum += v;
        peak = MAX(peak, v);
    }
    // The title and the value now; average and peak dim at the right.
    char value[48], avg[48], top[48], line[160];
    format_value(value, sizeof value, now, c);
    format_value(avg, sizeof avg, n ? sum / (f32)n : 0, c);
    format_value(top, sizeof top, peak, c);
    f32 baseline = box.y + m.baseline;
    f32 x = draw_text(app, app->small, str_from_cstr(c->title), box.x, baseline, g_theme.text,
                      box.x, box.x + box.w);
    x = draw_text(app, app->small, str_from_cstr(value), x + px(app, 10), baseline, c->color, box.x,
                  box.x + box.w);
    snprintf(line, sizeof line, "average %s   peak %s", avg, top);
    f32 lw = text_width(app->small, str_from_cstr(line));
    draw_text(app, app->small, str_from_cstr(line), box.x + box.w - lw, baseline, g_theme.dim, x,
              box.x + box.w);
    // The plot: bars over a faint ground, scaled so the peak fits.
    RectF plot = {box.x, box.y + m.line_height + px(app, 4), box.w,
                  box.h - m.line_height - px(app, 4)};
    gfx_rect_styled(r, plot, color_alpha(g_theme.background, 0.6f), px(app, 4), MAX(1, px(app, 1)),
                    g_theme.panel_border);
    f32 full = MAX(c->floor_full, peak * 1.1f);
    if (c->budget > 0) full = MAX(full, c->budget * 1.25f);
    f32 inner_h = plot.h - px(app, 8), base = plot.y + plot.h - px(app, 4);
    f32 bar_w = (plot.w - px(app, 8)) / (f32)USAGE_HISTORY;
    f32 x0 = plot.x + px(app, 4) + (f32)(USAGE_HISTORY - n) * bar_w;
    for (u32 i = 0; i < n; i++) {
        f32 v = usage_at(p, c->series, n, i);
        f32 bx = floorf(x0 + (f32)i * bar_w), bw = MAX(1, floorf(x0 + (f32)(i + 1) * bar_w) - bx);
        f32 bh = MAX(1, roundf(inner_h * CLAMP(v / full, 0, 1)));
        gfx_rect(r, (RectF){bx, base - bh, bw, bh},
                 c->budget > 0 && v > c->budget ? g_theme.bad : c->color);
    }
    if (c->budget > 0) {
        f32 y = roundf(base - inner_h * c->budget / full);
        gfx_rect(r, (RectF){plot.x + px(app, 4), y, plot.w - px(app, 8), MAX(1, px(app, 1))},
                 color_alpha(g_theme.warn, 0.8f));
        char label[48];
        format_value(label, sizeof label, c->budget, c);
        snprintf(label + strlen(label), sizeof label - strlen(label), " budget");
        draw_text(app, app->small, str_from_cstr(label), plot.x + px(app, 8),
                  y + m.baseline + px(app, 1), g_theme.warn, plot.x, plot.x + plot.w);
    }
}

void perf_panel_draw(App *app) {
    if (!app->perf.open || app->thumbnail) return;
    Perf *p = &app->perf;
    f32 w = MIN(px(app, 560), (f32)app->fb_w - px(app, 16));
    f32 h = MIN(px(app, 420), (f32)app->fb_h - px(app, 80));
    RectF box = {(f32)app->fb_w - w - px(app, 8), (f32)app->fb_h - px(app, 28) - h - px(app, 6), w,
                 h};
    gfx_rect_styled(app->renderer, box, g_theme.panel, px(app, 8), MAX(1, px(app, 1)),
                    g_theme.panel_border);
    // The panel takes clicks for itself: under it, nothing reacts.
    hit_add(app, box, NULL, 0, NULL);
    f32 pad = px(app, 14), x = box.x + pad, y = box.y + pad, cw = w - 2 * pad;
    FontMetrics tm = fontset_metrics(app->fonts);
    draw_text_bold(app, app->fonts, S("Performance"), x, y + tm.baseline, g_theme.text, x, x + cw);
    button(app, (RectF){box.x + w - px(app, 34), y - px(app, 4), px(app, 24), px(app, 24)}, S(""),
           ICON_CLOSE, false, "toggle-performance", 0, "Close");
    char note[96];
    snprintf(note, sizeof note, "the last %.0f s, a sample every half second",
             (double)p->usage_count / 2);
    draw_label(app, app->small, str_from_cstr(note),
               (RectF){x + px(app, 110), y, cw - px(app, 150), tm.line_height}, 0, g_theme.dim);
    y += tm.line_height + px(app, 10);
    const Chart charts[] = {
        {"CPU", p->cpu, "%", 0, g_theme.accent, 100, 0},
        {"Memory", p->memory, "MB", 0, color_alpha(g_theme.good, 0.9f), 64, 0},
        {"Frame time", p->frame, "ms", 2, g_theme.meter, 2, FRAME_BUDGET_MS},
        {"Input to frame (95th percentile)", p->input, "ms", 1, g_theme.series3, 4, 0},
    };
    f32 gap = px(app, 12);
    f32 ch = (box.y + h - pad - y - gap * (f32)(ARRAY_LEN(charts) - 1)) / (f32)ARRAY_LEN(charts);
    for (usize i = 0; i < ARRAY_LEN(charts); i++) {
        chart(app, &charts[i], (RectF){x, y, cw, ch});
        y += ch + gap;
    }
}
