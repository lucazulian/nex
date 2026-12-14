// A capture as the application holds it: its engine, the traffic built from what the engine
// hands over each frame, the names of the hosts (reverse DNS on the thread pool), their
// countries and networks (the MaxMind databases), the blacklist, what the alerts announce,
// and the exports (a CSV report, a pcap recording).
#include "app/app.h"

#include "platform/os.h"
#include "traffic/demo.h"

#include <stdio.h>
#include <stdlib.h>
#include <time.h>

// The most packets added in one frame: a large file is read over several frames, and the
// window keeps answering meanwhile.
#define PACKETS_PER_FRAME 200000
#define DNS_IN_FLIGHT 8

static u64 wall_now(void) {
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    return (u64)ts.tv_sec * 1000000000u + (u64)ts.tv_nsec;
}

u64 session_wall_ns(const App *app) {
    return app->fixed_clock ? app->clock_ns : wall_now();
}

bool session_running(const App *app) {
    return app->session.active && app->session.engine &&
           app->session.status.state == ENGINE_RUNNING;
}

void host_label(const Host *h, char *out, usize cap) {
    if (h->domain[0])
        snprintf(out, cap, "%s", h->domain);
    else
        ip_format(h->addr, out, cap);
}

// Made-up names and places: the demo's own, and every scripted run's, which must not depend
// on the network nor on databases.
static bool fake_hosts(const App *app) {
    return app->session.options.kind == SOURCE_DEMO || app->opt.script;
}

static void on_host(void *user, Host *h) {
    App *app = user;
    if (fake_hosts(app)) {
        demo_geo(h->addr, &h->geo);
    } else {
        if (app->country_db.data) mmdb_geo(&app->country_db, h->addr, &h->geo);
        if (app->asn_db.data) mmdb_geo(&app->asn_db, h->addr, &h->geo);
    }
    h->geo_done = true;
}

static void apply_alerts(App *app) {
    const Settings *s = &app->settings;
    app->session.traffic.alerts = (Alerts){.packets = s->notify_packets,
                                           .packets_per_s = s->packets_per_s,
                                           .bytes = s->notify_bytes,
                                           .bytes_per_s = s->bytes_per_s,
                                           .favorites = s->notify_favorites,
                                           .blacklisted = s->notify_blacklisted};
}

static void apply_favorites(App *app) {
    Traffic *t = &app->session.traffic;
    array_clear(&t->favorites);
    for (u32 i = 0; i < app->settings.favorite_count; i++) {
        IpAddr ip;
        if (ip_parse(str_from_cstr(app->settings.favorites[i]), &ip)) array_push(&t->favorites, ip);
    }
    for (usize i = 0; i < t->hosts.len; i++)
        t->hosts.items[i].favorite = traffic_is_favorite(t, t->hosts.items[i].addr);
    t->revision++;
}

void session_apply_settings(App *app) {
    apply_alerts(app);
    apply_favorites(app);
}

// A file's whole contents, malloc'd; empty on failure.
static Str read_whole(const char *path, char *error, usize cap) {
    FILE *f = fopen(path, "rb");
    if (!f) {
        snprintf(error, cap, "cannot read %s", path);
        return (Str){0};
    }
    fseek(f, 0, SEEK_END);
    long len = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (len <= 0 || len > 512L * 1024 * 1024) {
        fclose(f);
        snprintf(error, cap, "%s is empty or too large", path);
        return (Str){0};
    }
    char *data = malloc((usize)len);
    ASSERT(data);
    usize got = fread(data, 1, (usize)len, f);
    fclose(f);
    if (got != (usize)len) {
        free(data);
        snprintf(error, cap, "cannot read %s", path);
        return (Str){0};
    }
    return (Str){data, (usize)len};
}

static void load_db(App *app, const char *path, Mmdb *db, Str *bytes) {
    free((void *)bytes->ptr);
    *bytes = (Str){0};
    memset(db, 0, sizeof *db);
    if (!path[0]) return;
    char error[200];
    Str data = read_whole(path, error, sizeof error);
    if (!data.len) {
        snprintf(app->geo_error, sizeof app->geo_error, "%s", error);
        return;
    }
    ArenaMark scratch = scratch_begin(NULL);
    Str why;
    if (!mmdb_open(db, (const u8 *)data.ptr, data.len, &why, scratch.arena)) {
        snprintf(app->geo_error, sizeof app->geo_error, "%s: %.*s", path, STR_ARG(why));
        tel_event(TEL_WARN, TEL_GEO, "a database could not be read: %.*s", STR_ARG(why));
        free((void *)data.ptr);
        memset(db, 0, sizeof *db);
    } else {
        *bytes = data;
        tel_event(TEL_INFO, TEL_GEO, "%s database read: %u nodes, IPv%u", db->database_type,
                  db->node_count, db->ip_version);
    }
    scratch_end(scratch);
}

void session_load_geo(App *app) {
    app->geo_error[0] = 0;
    load_db(app, app->settings.country_db, &app->country_db, &app->country_bytes);
    load_db(app, app->settings.asn_db, &app->asn_db, &app->asn_bytes);
    // The hosts seen already are placed again.
    Traffic *t = &app->session.traffic;
    for (usize i = 0; i < t->hosts.len; i++) {
        memset(&t->hosts.items[i].geo, 0, sizeof t->hosts.items[i].geo);
        on_host(app, &t->hosts.items[i]);
    }
    t->revision++;
}

void session_load_blacklist(App *app) {
    Traffic *t = &app->session.traffic;
    if (!app->settings.blacklist[0]) {
        traffic_set_blacklist(t, S(""), NULL);
        app->blacklist_count = 0;
        return;
    }
    char error[200];
    Str text = read_whole(app->settings.blacklist, error, sizeof error);
    if (!text.len) {
        app_set_status(app, "%s", error);
        app->blacklist_count = 0;
        return;
    }
    u32 bad = 0;
    app->blacklist_count = traffic_set_blacklist(t, text, &bad);
    if (bad) app_set_status(app, "blacklist: %u lines are neither addresses nor prefixes", bad);
    tel_event(bad ? TEL_WARN : TEL_INFO, TEL_TRAFFIC,
              "blacklist read: %u addresses and prefixes, %u lines not understood",
              app->blacklist_count, bad);
    free((void *)text.ptr);
}

static void wake(void *user) {
    window_wake(user);
}

static void export_dir(App *app, char *out, usize cap) {
    if (app->settings.export_dir[0]) {
        snprintf(out, cap, "%s", app->settings.export_dir);
        return;
    }
    const char *home = getenv("HOME");
    snprintf(out, cap, "%s/Downloads", home ? home : ".");
    if (!os_file_info(out).is_dir) snprintf(out, cap, "%s", home ? home : ".");
}

// A file name for an export: nex-<what>-<date>-<time>.<ext>.
void export_path(App *app, const char *what, const char *ext, char *out, usize cap) {
    char dir[SETTINGS_PATH_MAX];
    export_dir(app, dir, sizeof dir);
    time_t now = (time_t)(session_wall_ns(app) / 1000000000u);
    struct tm tm;
    localtime_r(&now, &tm);
    snprintf(out, cap, "%s/nex-%s-%04d%02d%02d-%02d%02d%02d.%s", dir, what, tm.tm_year + 1900,
             tm.tm_mon + 1, tm.tm_mday, tm.tm_hour, tm.tm_min, tm.tm_sec, ext);
}

bool session_start(App *app, SourceKind kind, const char *name) {
    Session *s = &app->session;
    session_close(app);
    EngineOptions o = {
        .kind = kind,
        .promiscuous = app->settings.promiscuous,
        .snaplen = app->settings.snaplen,
        .synchronous = app->fixed_clock && kind != SOURCE_DEVICE,
        .demo_seed = 1,
        // The whole payload when conversations are kept; else what the log and
        // the dissectors need (a TLS hello is read from its first segment).
        .payload_copy = app->settings.streams
                            ? 65535
                            : MAX(app->settings.payload_bytes, app->settings.dissect ? 2048u : 0u),
        .wake = wake,
        .wake_user = app->window};
    snprintf(o.name, sizeof o.name, "%s", name ? name : "");
    snprintf(o.filter, sizeof o.filter, "%.*s", STR_ARG(field_str(&app->filter)));
    if (app->record_next) export_path(app, "capture", "pcap", o.record, sizeof o.record);
    char error[300];
    Engine *e = engine_start(&o, error, sizeof error);
    if (!e) {
        snprintf(app->start_error, sizeof app->start_error, "%s", error);
        tel_event(TEL_ERROR, TEL_CAPTURE, "a capture of %s could not start: %s",
                  kind == SOURCE_FILE ? "a file" : source_kind_name(kind), error);
        app->page = PAGE_START;
        app_set_status(app, "could not start: %s", error);
        return false;
    }
    app->start_error[0] = 0;
    s->engine = e;
    s->options = o;
    s->active = true;
    s->generation++;
    s->started_ns = session_wall_ns(app);
    s->ended_ns = 0;
    s->status = engine_status(e);
    snprintf(s->record_path, sizeof s->record_path, "%s", o.record);
    traffic_init(&s->traffic);
    s->traffic.payload_keep = app->settings.payload_bytes;
    s->traffic.dissect = app->settings.dissect;
    s->traffic.streams = app->settings.streams;
    s->traffic.stream_limit = app->settings.stream_kb * 1024u;
    s->traffic.stream_budget = (usize)app->settings.streams_mb << 20;
    s->traffic.on_host = on_host;
    s->traffic.on_host_user = app;
    traffic_set_locals(&s->traffic, s->status.locals, s->status.local_count);
    session_apply_settings(app);
    session_load_blacklist(app);
    if (kind == SOURCE_FILE) {
        const char *slash = strrchr(name, '/');
        snprintf(s->title, sizeof s->title, "%s", slash ? slash + 1 : name);
    } else if (kind == SOURCE_DEMO) {
        snprintf(s->title, sizeof s->title, "Demo");
    } else {
        snprintf(s->title, sizeof s->title, "%s", name);
        snprintf(app->settings.device, sizeof app->settings.device, "%s", name);
    }
    snprintf(app->settings.filter, sizeof app->settings.filter, "%s", o.filter);
    // The adapter's name and the filter are no secret; a file's path stays out of the log.
    tel_event(TEL_INFO, TEL_CAPTURE, "%s capture started (%s, %s)%s%s",
              kind == SOURCE_DEVICE ? s->title : source_kind_name(kind), link_name(s->status.link),
              o.filter[0] ? "filtered" : "no filter", o.record[0] ? ", recording" : "",
              o.promiscuous ? ", promiscuous" : "");
    tel_count(TEL_CAPTURE, "captures", 1);
    settings_save(app);
    app->page = PAGE_CAPTURE;
    if (app->tab == TAB_SETTINGS) app->tab = TAB_OVERVIEW;
    app->selected = -1;
    app->rows_scroll = 0;
    app->rows_revision = (u64)-1;
    char title[200];
    snprintf(title, sizeof title, "Nex — %s", s->title);
    window_set_title(app->window, title);
    app->dirty = true;
    return true;
}

void session_stop(App *app) {
    Session *s = &app->session;
    if (!s->engine) return;
    // The last of what was captured is taken before the engine goes.
    session_update(app);
    s->status = engine_status(s->engine);
    engine_stop(s->engine);
    s->engine = NULL;
    if (s->status.state == ENGINE_RUNNING) {
        s->status.state = ENGINE_STOPPED;
        tel_event(TEL_INFO, TEL_CAPTURE, "capture stopped after %llu frames",
                  (unsigned long long)s->status.frames);
    }
    if (!s->ended_ns) s->ended_ns = session_wall_ns(app);
    if (s->record_path[0])
        app_set_status(app, "recorded %llu frames to %s", (unsigned long long)s->status.recorded,
                       s->record_path);
    app->dirty = true;
}

void session_close(App *app) {
    Session *s = &app->session;
    session_stop(app);
    if (s->active) {
        traffic_free(&s->traffic);
        engine_batch_free(&s->batch);
    }
    u32 generation = s->generation;
    memset(s, 0, sizeof *s);
    s->generation = generation;
    array_clear(&app->rows);
    app->selected = -1;
    window_set_title(app->window, "Nex");
    window_set_badge(app->window, 0);
}

// --- names ------------------------------------------------------------------------------

typedef struct DnsJob {
    App *app;
    u32 generation;
    IpAddr addr;
    bool found;
    char name[128];
} DnsJob;

static void dns_done(void *arg) {
    DnsJob *job = arg;
    App *app = job->app;
    Session *s = &app->session;
    s->dns_in_flight--;
    if (s->active && job->generation == s->generation) {
        u32 h = traffic_find_host(&s->traffic, job->addr);
        if (h != UINT32_MAX) {
            Host *host = &s->traffic.hosts.items[h];
            host->dns = job->found ? DNS_DONE : DNS_FAILED;
            if (job->found) snprintf(host->domain, sizeof host->domain, "%s", job->name);
            s->traffic.revision++;
            app->data_dirty = true;
        }
    }
    free(job);
}

static void dns_run(void *arg) {
    DnsJob *job = arg;
    CaptureAddr a = {.family = job->addr.family};
    memcpy(a.bytes, job->addr.bytes, 16);
    u64 t = tel_now();
    job->found = capture_reverse_name(&a, job->name, sizeof job->name);
    tel_record_since(TEL_DNS, "reverse lookup", t);
    tel_count(TEL_DNS, job->found ? "names found" : "no name", 1);
    pool_post_main(job->app->pool, dns_done, job);
}

// Asks for the names of the hosts not asked about yet, a few at a time.
static void ask_names(App *app) {
    Session *s = &app->session;
    Traffic *t = &s->traffic;
    while (s->dns_cursor < t->hosts.len) {
        Host *h = &t->hosts.items[s->dns_cursor];
        if (h->dns != DNS_NONE) {
            s->dns_cursor++;
            continue;
        }
        if (fake_hosts(app)) {
            h->dns = demo_name(h->addr, h->domain, sizeof h->domain) ? DNS_DONE : DNS_FAILED;
            t->revision++;
            s->dns_cursor++;
            continue;
        }
        IpScope scope = (IpScope)h->scope;
        if (!app->settings.reverse_dns || scope == IP_SCOPE_MULTICAST ||
            scope == IP_SCOPE_BROADCAST || scope == IP_SCOPE_UNSPECIFIED) {
            s->dns_cursor++;
            continue;
        }
        if (s->dns_in_flight >= DNS_IN_FLIGHT) return;
        DnsJob *job = calloc(1, sizeof *job);
        ASSERT(job);
        job->app = app;
        job->generation = s->generation;
        job->addr = h->addr;
        h->dns = DNS_PENDING;
        s->dns_in_flight++;
        s->dns_cursor++;
        pool_submit_named(app->pool, "DNS", dns_run, job);
    }
}

// --- notices --------------------------------------------------------------------------

static void announce(App *app) {
    Session *s = &app->session;
    Traffic *t = &s->traffic;
    if (t->notices_total == s->notices_announced) return;
    u64 fresh = t->notices_total - s->notices_announced;
    tel_count(TEL_TRAFFIC, "notices", (i64)fresh);
    s->notices_announced = t->notices_total;
    if (!t->notices.len) return;
    const Notice *last = &array_last(&t->notices);
    char text[300];
    notice_text(app, last, text, sizeof text);
    if (app->settings.notify_sound) window_beep(app->window);
    if (app->settings.notify_system && !window_has_focus(app->window))
        window_notify(app->window, fresh > 1 ? "Nex: new notifications" : "Nex", text);
    if (app->tab != TAB_NOTICES || app->page != PAGE_CAPTURE) {
        app_set_status(app, "%s", text);
        window_set_badge(app->window, (u32)MIN(t->notices_total - s->notices_seen, 999u));
    }
}

bool session_update(App *app) {
    Session *s = &app->session;
    if (!s->active) return false;
    bool changed = false;
    if (s->engine) {
        u64 now = session_wall_ns(app);
        u64 t = tel_now();
        engine_take(s->engine, &s->batch, PACKETS_PER_FRAME, now);
        for (usize i = 0; i < s->batch.packets.len; i++) {
            const EnginePacket *ep = &s->batch.packets.items[i];
            traffic_add_bytes(&s->traffic, &ep->packet, ep->kept,
                              s->batch.bytes.items + ep->bytes_at, ep->bytes_len);
        }
        for (u64 i = 0; i < s->batch.undecoded; i++) traffic_add_undecoded(&s->traffic);
        if (s->batch.packets.len) {
            tel_record_since(TEL_ENGINE, "batch into the traffic", t);
            tel_count(TEL_ENGINE, "packets", (i64)s->batch.packets.len);
            tel_gauge(TEL_ENGINE, "batch size", (f64)s->batch.packets.len);
        }
        if (s->batch.undecoded)
            tel_count(TEL_ENGINE, "frames not decoded", (i64)s->batch.undecoded);
        u64 dropped_before = s->status.system_dropped + s->status.queue_dropped;
        changed = s->batch.packets.len || s->batch.undecoded;
        EngineState before = s->status.state;
        s->status = engine_status(s->engine);
        if (s->status.state != before) changed = true;
        u64 dropped = s->status.system_dropped + s->status.queue_dropped;
        if (dropped > dropped_before) {
            tel_count(TEL_ENGINE, "frames dropped", (i64)(dropped - dropped_before));
            tel_event(TEL_WARN, TEL_ENGINE, "%llu frames dropped (%llu by the system, %llu by Nex)",
                      (unsigned long long)(dropped - dropped_before),
                      (unsigned long long)s->status.system_dropped,
                      (unsigned long long)s->status.queue_dropped);
        }
        if (s->status.state != before && s->status.state == ENGINE_FINISHED) {
            u64 ms = (session_wall_ns(app) - s->started_ns) / 1000000u;
            tel_record_ms(TEL_CAPTURE, "file read", (f64)ms);
            tel_event(TEL_INFO, TEL_CAPTURE, "a file of %llu frames read in %llu ms",
                      (unsigned long long)s->status.frames, (unsigned long long)ms);
        }
        if (s->status.state != before && s->status.state == ENGINE_FAILED)
            tel_event(TEL_ERROR, TEL_CAPTURE, "the capture failed: %s", s->status.error);
        if (s->record_path[0] && !s->status.recording && s->status.state == ENGINE_RUNNING &&
            !s->record_pending) {
            app_set_status(app, "cannot record to %s", s->record_path);
            s->record_path[0] = 0;
        }
        s->record_pending = false;
        // A file read to its end closes its last second, with its alerts.
        if (s->options.kind == SOURCE_FILE && s->status.state == ENGINE_FINISHED &&
            !engine_pending(s->engine) && s->traffic.current_s && !s->last_second_closed) {
            traffic_tick(&s->traffic, (s->traffic.current_s + 1) * 1000000000ull);
            s->last_second_closed = true;
            changed = true;
        }
        // Live sources move the history on with the clock, packets or not.
        if (s->options.kind != SOURCE_FILE && s->status.state == ENGINE_RUNNING) {
            u64 second = s->traffic.current_s;
            traffic_tick(&s->traffic, now);
            if (s->traffic.current_s != second) changed = true;
        }
        if (s->status.state != ENGINE_RUNNING && !engine_pending(s->engine)) {
            if (!s->ended_ns) s->ended_ns = session_wall_ns(app);
            if (s->status.state == ENGINE_FINISHED && s->options.kind == SOURCE_FILE && changed)
                app_set_status(app, "read %s: %llu frames", s->title,
                               (unsigned long long)s->status.frames);
            if (s->status.state == ENGINE_FAILED)
                app_set_status(app, "%s: %s", s->title, s->status.error);
        }
    }
    u64 revision = s->traffic.revision;
    if (changed) {
        tel_gauge(TEL_TRAFFIC, "connections", (f64)s->traffic.conns.len);
        tel_gauge(TEL_TRAFFIC, "hosts", (f64)s->traffic.hosts.len);
    }
    ask_names(app);
    announce(app);
    return changed || revision != s->traffic.revision;
}

bool session_export_csv(App *app, char *path, usize cap) {
    export_path(app, "report", "csv", path, cap);
    ByteBuf b = {0};
    traffic_write_csv(&app->session.traffic, &b);
    bool ok = os_write_file(path, (Str){(const char *)b.items, b.len});
    if (ok)
        tel_event(TEL_INFO, TEL_CAPTURE, "a report of %zu connections exported",
                  app->session.traffic.conns.len);
    else
        tel_event(TEL_ERROR, TEL_CAPTURE, "a report could not be written");
    array_free(&b);
    return ok;
}

void session_toggle_favorite(App *app, IpAddr addr) {
    Settings *st = &app->settings;
    char text[IP_TEXT_MAX];
    ip_format(addr, text, sizeof text);
    bool was = false;
    for (u32 i = 0; i < st->favorite_count; i++) {
        if (strcmp(st->favorites[i], text)) continue;
        memmove(st->favorites[i], st->favorites[i + 1],
                (st->favorite_count - i - 1) * sizeof st->favorites[0]);
        st->favorite_count--;
        was = true;
        break;
    }
    if (!was && st->favorite_count < SETTINGS_FAVORITES)
        snprintf(st->favorites[st->favorite_count++], IP_TEXT_MAX, "%s", text);
    if (app->session.active) traffic_set_favorite(&app->session.traffic, addr, !was);
    settings_save(app);
    app->dirty = true;
}

void devices_refresh(App *app) {
    app->device_count = capture_devices(app->devices, ARRAY_LEN(app->devices));
    app->device_sel = -1;
    for (u32 i = 0; i < app->device_count; i++)
        if (!strcmp(app->devices[i].name, app->settings.device)) app->device_sel = (i32)i;
    if (app->device_sel < 0) {
        char def[64];
        if (capture_default_device(def, sizeof def))
            for (u32 i = 0; i < app->device_count; i++)
                if (!strcmp(app->devices[i].name, def)) app->device_sel = (i32)i;
    }
    app->dirty = true;
}

// The folder and those above it.
static void make_dirs(const char *path) {
    char buf[SETTINGS_PATH_MAX];
    snprintf(buf, sizeof buf, "%s", path);
    for (char *p = buf + 1; *p; p++) {
        if (*p != '/') continue;
        *p = 0;
        os_make_dir(buf);
        *p = '/';
    }
    os_make_dir(buf);
}

void settings_save(App *app) {
    if (app->settings_broken) {
        app_set_status(app, "settings.json does not parse: changes are not kept until it is fixed");
        return;
    }
    char dir[SETTINGS_PATH_MAX], path[SETTINGS_PATH_MAX + 32];
    settings_dir(dir, sizeof dir);
    make_dirs(dir);
    settings_path(path, sizeof path);
    ByteBuf b = {0};
    settings_write(&app->settings, &b);
    if (!os_write_file(path, (Str){(const char *)b.items, b.len}))
        app_set_status(app, "cannot write %s", path);
    array_free(&b);
}
