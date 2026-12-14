// Scripted input and checks: `nex --hidden --script FILE`. One command a line; '#' starts a
// comment. The clock is the script's own: it stands still until `advance` moves it, and the demo
// and capture files are read on the main thread against it, so a script sees the same thing on
// every run (documentation/testing.md).
//
//   size W H              the window's size in points
//   action NAME[:ARG]     a named action ("start-demo", "tab:1", "start-file:/x.pcap")
//   key cmd-shift-d       a key with its modifiers (cmd is the primary modifier)
//   text abc              typed text
//   click X Y             a click at a point
//   scroll X Y DY         the wheel at a point, DY points down
//   click-on ACTION [ARG] a click on what runs that action, as last drawn
//   advance MS            the clock moves on, the capture with it
//   settle                until a capture file is read to its end
//   pick-note TEXT        in the flow of the connection chosen, the packet whose note has TEXT
//   wait MS               real time passes (a live capture, the meters); the script's clock
//                         stays where it is for the demo and files
//   expect QUERY VALUE    the query's answer is VALUE (exit 1 when not)
//   expect-match QUERY T  the answer contains T
//   expect-not QUERY V    the answer is not V
//   field ID TEXT         a field's text, as if typed into it (filter, search, export_dir...)
//   dump                  every query and its answer, to stdout
//   shot PATH             a screenshot (BMP)
//   quit
#include "app/app.h"

#include "platform/os.h"

#include <stdio.h>
#include <stdlib.h>

struct Script {
    char *text;
    usize at, len;
    u32 line;
    const char *path;
};

void app_handle_event(App *app, const Event *ev);
void app_draw_frame(App *app, const char *shot);

Script *script_open(App *app, const char *path) {
    FILE *f = fopen(path, "rb");
    if (!f) {
        fprintf(stderr, "nex: cannot read the script %s\n", path);
        return NULL;
    }
    Script *s = calloc(1, sizeof *s);
    ASSERT(s);
    fseek(f, 0, SEEK_END);
    long len = ftell(f);
    fseek(f, 0, SEEK_SET);
    s->text = malloc((usize)MAX(len, 0) + 1);
    ASSERT(s->text);
    s->len = fread(s->text, 1, (usize)MAX(len, 0), f);
    s->text[s->len] = 0;
    fclose(f);
    s->path = path;
    // The script's clock: a fixed day, so times shown are the same on every run.
    app->fixed_clock = true;
    app->clock_ns = 1765000000ull * 1000000000ull;
    return s;
}

void script_free(Script *s) {
    if (!s) return;
    free(s->text);
    free(s);
}

bool script_active(const App *app) {
    return app->script != NULL;
}

static void fail(App *app, int status, const char *fmt, const char *a, const char *b) {
    fprintf(stderr, "%s:%u: ", app->script->path, app->script->line);
    fprintf(stderr, fmt, a, b);
    fputc('\n', stderr);
    app->exit_status = status;
    app->quit = true;
}

static bool parse_key(const char *spec, u32 *mods, u32 *key) {
    *mods = 0;
    const char *p = spec;
    for (;;) {
        const char *dash = strchr(p, '-');
        if (!dash || dash == p || !dash[1]) break;
        usize n = (usize)(dash - p);
        if (n == 3 && !strncmp(p, "cmd", 3))
            *mods |= MOD_SUPER;
        else if (n == 4 && !strncmp(p, "ctrl", 4))
            *mods |= MOD_CTRL;
        else if (n == 5 && !strncmp(p, "shift", 5))
            *mods |= MOD_SHIFT;
        else if (n == 3 && !strncmp(p, "alt", 3))
            *mods |= MOD_ALT;
        else
            break;
        p = dash + 1;
    }
    *key = key_from_name(str_from_cstr(p));
    return *key != KEY_UNKNOWN;
}

static void mouse(App *app, EventKind kind, f32 x, f32 y) {
    Event ev = {.kind = kind, .x = x, .y = y, .button = 1, .clicks = 1};
    app_handle_event(app, &ev);
}

void save_screenshot(App *app, const char *path) {
    u8 *pixels = malloc((usize)app->fb_w * (usize)app->fb_h * 4);
    ASSERT(pixels);
    gfx_read_pixels(app->renderer, pixels);
    if (!window_save_bmp(path, pixels, app->fb_w, app->fb_h))
        fprintf(stderr, "nex: cannot write %s\n", path);
    free(pixels);
}

static const char *const k_queries[] = {
    "page",      "tab",          "source",        "state",        "title",       "packets",
    "bytes",     "seen",         "undecoded",     "connections",  "hosts",       "services",
    "rows",      "row0",         "selected",      "notices",      "unseen",      "theme",
    "sidebar",   "thumbnail",    "filter",        "filter_error", "start_error", "status",
    "search",    "chart_unit",   "chart_seconds", "top_host",     "top_service", "recording",
    "favorites", "font_size",    "devices",       "focus",        "detail_page", "flow",
    "flow0",     "flow_state",   "performance",   "telemetry",    "tel_series",  "tel_events",
    "app_host",  "conversation", "flow_note",
};

bool app_query(App *app, const char *name, char *out, usize cap) {
    Session *s = &app->session;
    Traffic *t = &s->traffic;
#define Q(n) if (!strcmp(name, n))
#define U(v) snprintf(out, cap, "%llu", (unsigned long long)(v))
    out[0] = 0;
    Q("page") return snprintf(out, cap, "%s", app->page == PAGE_START ? "start" : "capture"), true;
    Q("tab") return snprintf(out, cap, "%s", tab_name(app->tab)), true;
    Q("source")
    return snprintf(out, cap, "%s", s->active ? source_kind_name(s->options.kind) : ""), true;
    Q("state") {
        static const char *const states[] = {"running", "finished", "failed", "stopped"};
        snprintf(out, cap, "%s", s->active ? states[s->status.state] : "none");
        return true;
    }
    Q("title") return snprintf(out, cap, "%s", s->title), true;
    Q("packets") return U(counts_packets(t->total)), true;
    Q("bytes") return U(counts_bytes(t->total)), true;
    Q("seen") return U(t->seen_packets), true;
    Q("undecoded") return U(t->undecoded), true;
    Q("connections") return U(t->conns.len), true;
    Q("hosts") return U(t->hosts.len), true;
    Q("services") return U(t->services.len), true;
    Q("rows") {
        inspect_refresh(app);
        return U(app->rows.len), true;
    }
    Q("row0") {
        inspect_refresh(app);
        if (!app->rows.len) return true;
        const Connection *c = &t->conns.items[app->rows.items[0]];
        char a[IP_TEXT_MAX];
        ip_format(c->remote, a, sizeof a);
        snprintf(out, cap, "%s %s:%u %s", protocol_name((Protocol)c->protocol), a, c->remote_port,
                 c->service ? c->service : "-");
        return true;
    }
    Q("selected") {
        if (app->selected < 0) return snprintf(out, cap, "none"), true;
        char a[IP_TEXT_MAX];
        ip_format(t->conns.items[app->selected].remote, a, sizeof a);
        return snprintf(out, cap, "%s", a), true;
    }
    Q("notices") return U(t->notices.len), true;
    Q("unseen") return U(t->notices_total - s->notices_seen), true;
    Q("theme") return snprintf(out, cap, "%s", app->theme.name), true;
    Q("sidebar") return snprintf(out, cap, "%s", app->settings.sidebar ? "on" : "off"), true;
    Q("thumbnail") return snprintf(out, cap, "%s", app->thumbnail ? "on" : "off"), true;
    Q("filter") return snprintf(out, cap, "%.*s", STR_ARG(field_str(&app->filter))), true;
    Q("filter_error") return snprintf(out, cap, "%s", app->filter_error), true;
    Q("start_error") return snprintf(out, cap, "%s", app->start_error), true;
    Q("status") {
        if (app->now_ns < app->status_until_ns) snprintf(out, cap, "%s", app->status);
        return true;
    }
    Q("search") return snprintf(out, cap, "%.*s", STR_ARG(field_str(&app->search))), true;
    Q("chart_unit")
    return snprintf(out, cap, "%s", app->settings.chart_packets ? "packets" : "bytes"), true;
    Q("chart_seconds") return U(app->settings.chart_seconds), true;
    Q("top_host") {
        U32Array top = {0};
        traffic_top_hosts(t, 1, true, &top);
        if (top.len) host_label(&t->hosts.items[top.items[0]], out, cap);
        array_free(&top);
        return true;
    }
    Q("top_service") {
        U32Array top = {0};
        traffic_top_services(t, 1, true, &top);
        if (top.len) snprintf(out, cap, "%s", t->services.items[top.items[0]].name);
        array_free(&top);
        return true;
    }
    Q("recording") return snprintf(out, cap, "%s", s->record_path[0] ? "on" : "off"), true;
    Q("favorites") return U(app->settings.favorite_count), true;
    Q("font_size") return snprintf(out, cap, "%.0f", (double)app->settings.font_size), true;
    Q("devices") return U(app->device_count), true;
    Q("detail_page") {
        static const char *const pages[] = {"flow", "conversation", "details"};
        return snprintf(out, cap, "%s", pages[MIN(app->detail_page, 2)]), true;
    }
    Q("app_host") {
        if (app->selected >= 0) snprintf(out, cap, "%s", t->conns.items[app->selected].app_host);
        return true;
    }
    Q("conversation") {
        if (app->selected < 0 || !t->conns.items[app->selected].stream) return U(0), true;
        return U(t->conns.items[app->selected].stream->data.len), true;
    }
    Q("flow_note") {
        if (app->selected < 0) return true;
        LoggedPacket list[500];
        u64 before = app->flow_hold ? app->flow_hold : t->log_count;
        u32 n = traffic_conn_packets(t, (u32)app->selected, before, 500, list, NULL);
        // The oldest note of its flow: how the connection began.
        for (u32 i = n; i-- > 0;) {
            const PacketNote *pn = traffic_packet_note(t, &list[i]);
            if (pn) return snprintf(out, cap, "%s", pn->text), true;
        }
        return true;
    }
    Q("flow") {
        if (app->selected < 0) return true;
        static LoggedPacket list[500];
        u64 before = app->flow_hold ? app->flow_hold : t->log_count;
        return U(traffic_conn_packets(t, (u32)app->selected, before, 500, list, NULL)), true;
    }
    Q("flow0") {
        if (app->selected < 0) return true;
        LoggedPacket lp;
        u64 before = app->flow_hold ? app->flow_hold : t->log_count;
        if (traffic_conn_packets(t, (u32)app->selected, before, 1, &lp, NULL))
            snprintf(out, cap, "%s %u", lp.dir == DIR_IN ? "in" : "out", lp.wire_len);
        return true;
    }
    Q("flow_state") return snprintf(out, cap, "%s", app->flow_hold ? "held" : "live"), true;
    Q("telemetry") return snprintf(out, cap, "%s", app->tel.open ? "on" : "off"), true;
    Q("tel_series") {
        ArenaMark scratch = scratch_begin(NULL);
        TelSnapshot *snap = tel_snapshot(scratch.arena);
        U(snap->series_count);
        scratch_end(scratch);
        return true;
    }
    Q("tel_events") {
        ArenaMark scratch = scratch_begin(NULL);
        TelSnapshot *snap = tel_snapshot(scratch.arena);
        U(snap->event_count);
        scratch_end(scratch);
        return true;
    }
    Q("performance") return snprintf(out, cap, "%s", app->perf.open ? "on" : "off"), true;
    Q("focus") return snprintf(out, cap, "%s", app->focus ? app->focus->id : "none"), true;
#undef Q
#undef U
    return false;
}

// The clock moves on a tenth of a second at a time, the capture taking what is due each time.
static void advance(App *app, u64 ms) {
    for (u64 done = 0; done < ms;) {
        u64 step = MIN(ms - done, 100u);
        app->clock_ns += step * 1000000u;
        done += step;
        session_update(app);
    }
    app->dirty = true;
}

static void settle(App *app) {
    for (int i = 0; i < 100000; i++) {
        session_update(app);
        Session *s = &app->session;
        if (!s->active || !s->engine) break;
        if (s->status.state != ENGINE_RUNNING && !engine_pending(s->engine)) break;
        if (s->options.kind != SOURCE_FILE) break;
    }
    app->dirty = true;
}

static bool next_line(Script *s, char *out, usize cap) {
    while (s->at < s->len) {
        usize end = s->at;
        while (end < s->len && s->text[end] != '\n') end++;
        usize n = MIN(end - s->at, cap - 1);
        memcpy(out, s->text + s->at, n);
        out[n] = 0;
        s->at = end + 1;
        s->line++;
        // Trim, and skip blank lines and comments.
        char *p = out;
        while (*p == ' ' || *p == '\t') p++;
        usize len = strlen(p);
        while (len && (p[len - 1] == ' ' || p[len - 1] == '\r')) p[--len] = 0;
        if (!*p || *p == '#') continue;
        memmove(out, p, len + 1);
        return true;
    }
    return false;
}

bool script_step(App *app) {
    Script *s = app->script;
    if (!s || app->quit) return false;
    char line[1024];
    if (!next_line(s, line, sizeof line)) {
        fail(app, 2, "the script ended without \"quit\"%s%s", "", "");
        return false;
    }
    char *rest = strchr(line, ' ');
    if (rest) *rest++ = 0;
    const char *arg = rest ? rest : "";
    const char *cmd = line;
    if (!strcmp(cmd, "quit")) {
        app->quit = true;
        return false;
    } else if (!strcmp(cmd, "size")) {
        int w = 0, h = 0;
        if (sscanf(arg, "%d %d", &w, &h) != 2 || w < 200 || h < 150)
            return fail(app, 2, "size: expected a width and a height, not \"%s\"%s", arg, ""),
                   false;
        window_set_size(app->window, w, h);
        Event ev = {.kind = EV_RESIZE};
        app_handle_event(app, &ev);
    } else if (!strcmp(cmd, "action")) {
        if (!app_run_action(app, arg, 0)) return fail(app, 2, "no action \"%s\"%s", arg, ""), false;
    } else if (!strcmp(cmd, "key")) {
        Event ev = {.kind = EV_KEY_DOWN};
        if (!parse_key(arg, &ev.mods, &ev.key))
            return fail(app, 2, "no key \"%s\"%s", arg, ""), false;
        app_handle_event(app, &ev);
    } else if (!strcmp(cmd, "text")) {
        Event ev = {.kind = EV_TEXT};
        snprintf(ev.text, sizeof ev.text, "%s", arg);
        app_handle_event(app, &ev);
    } else if (!strcmp(cmd, "click")) {
        f32 x, y;
        if (sscanf(arg, "%f %f", &x, &y) != 2)
            return fail(app, 2, "click: expected x and y, not \"%s\"%s", arg, ""), false;
        mouse(app, EV_MOUSE_MOVE, x * app->scale, y * app->scale);
        mouse(app, EV_MOUSE_DOWN, x * app->scale, y * app->scale);
        mouse(app, EV_MOUSE_UP, x * app->scale, y * app->scale);
    } else if (!strcmp(cmd, "scroll")) {
        f32 x, y, dy;
        if (sscanf(arg, "%f %f %f", &x, &y, &dy) != 3)
            return fail(app, 2, "scroll: expected x, y and dy, not \"%s\"%s", arg, ""), false;
        mouse(app, EV_MOUSE_MOVE, x * app->scale, y * app->scale);
        Event ev = {.kind = EV_SCROLL,
                    .x = x * app->scale,
                    .y = y * app->scale,
                    .scroll_y = dy * app->scale};
        app_handle_event(app, &ev);
    } else if (!strcmp(cmd, "click-on")) {
        char action[128] = "";
        long long want = 0;
        int n = sscanf(arg, "%127s %lld", action, &want);
        app_draw_frame(app, NULL); // what is clickable is what the last frame drew
        const Hit *found = NULL;
        for (usize i = app->hits.len; i-- > 0;) {
            const Hit *h = &app->hits.items[i];
            if (h->action && !strcmp(h->action, action) && (n < 2 || h->arg == want)) {
                found = h;
                break;
            }
        }
        if (!found) return fail(app, 1, "nothing on screen runs \"%s\"%s", arg, ""), false;
        f32 x = found->rect.x + found->rect.w * 0.5f, y = found->rect.y + found->rect.h * 0.5f;
        mouse(app, EV_MOUSE_MOVE, x, y);
        mouse(app, EV_MOUSE_DOWN, x, y);
        mouse(app, EV_MOUSE_UP, x, y);
    } else if (!strcmp(cmd, "advance")) {
        advance(app, (u64)strtoull(arg, NULL, 10));
    } else if (!strcmp(cmd, "wait")) {
        // A live capture keeps the real clock: its packets carry the system's time. The demo
        // and files, read against the script's clock, keep it: only real time passes.
        if (!app->session.active || !app->session.options.synchronous) app->fixed_clock = false;
        u64 ms = strtoull(arg, NULL, 10);
        // The application goes on meanwhile: it samples its meters and draws, about sixty
        // frames a second, as it would on screen.
        for (u64 done = 0; done < ms; done += 16) {
            // Sleeping is waiting, as for input: not a hang.
            tel_main_idle();
            os_sleep_ms(16);
            tel_main_busy();
            app->now_ns = os_now_ns();
            pool_run_main(app->pool);
            session_update(app);
            perf_sample(app);
            app_draw_frame(app, NULL);
        }
    } else if (!strcmp(cmd, "pick-note")) {
        Traffic *t = &app->session.traffic;
        if (app->selected < 0)
            return fail(app, 1, "pick-note: no connection is chosen%s%s", "", ""), false;
        static LoggedPacket list[500];
        u32 n = traffic_conn_packets(t, (u32)app->selected, t->log_count, 500, list, NULL);
        bool found = false;
        for (u32 i = n; i-- > 0 && !found;) {
            const PacketNote *pn = traffic_packet_note(t, &list[i]);
            if (pn && strstr(pn->text, arg)) app->flow_pick = list[i].seq + 1, found = true;
        }
        if (!found) return fail(app, 1, "pick-note: no packet says \"%s\"%s", arg, ""), false;
    } else if (!strcmp(cmd, "settle")) {
        settle(app);
    } else if (!strcmp(cmd, "field")) {
        Field *fields[] = {&app->filter,        &app->search,          &app->country_field,
                           &app->asn_field,     &app->blacklist_field, &app->export_field,
                           &app->packets_field, &app->bytes_field};
        const char *space = strchr(arg, ' ');
        usize n = space ? (usize)(space - arg) : strlen(arg);
        Field *found = NULL;
        for (usize i = 0; i < ARRAY_LEN(fields); i++)
            if (strlen(fields[i]->id) == n && !strncmp(fields[i]->id, arg, n)) found = fields[i];
        if (!found) return fail(app, 2, "no field \"%s\"%s", arg, ""), false;
        field_set(found, str_from_cstr(space ? space + 1 : ""));
    } else if (!strcmp(cmd, "expect") || !strcmp(cmd, "expect-match") ||
               !strcmp(cmd, "expect-not")) {
        char query[64] = "";
        const char *space = strchr(arg, ' ');
        usize n = space ? (usize)(space - arg) : strlen(arg);
        snprintf(query, sizeof query, "%.*s", (int)MIN(n, sizeof query - 1), arg);
        const char *want = space ? space + 1 : "";
        char got[512];
        if (!app_query(app, query, got, sizeof got))
            return fail(app, 2, "no query \"%s\"%s", query, ""), false;
        bool ok = !strcmp(cmd, "expect")       ? !strcmp(got, want)
                  : !strcmp(cmd, "expect-not") ? strcmp(got, want) != 0
                                               : strstr(got, want) != NULL;
        if (!ok) {
            fprintf(stderr, "%s:%u: %s %s: expected \"%s\", got \"%s\"\n", s->path, s->line, cmd,
                    query, want, got);
            app->exit_status = 1;
            app->quit = true;
            return false;
        }
    } else if (!strcmp(cmd, "dump")) {
        for (usize i = 0; i < ARRAY_LEN(k_queries); i++) {
            char got[512];
            app_query(app, k_queries[i], got, sizeof got);
            printf("%s: %s\n", k_queries[i], got);
        }
    } else if (!strcmp(cmd, "shot")) {
        app_draw_frame(app, arg);
    } else {
        return fail(app, 2, "no command \"%s\"%s", cmd, ""), false;
    }
    app->dirty = true;
    return true;
}
