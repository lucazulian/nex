// Every command is a named action, as in Wye: what a button, a key, a menu item or a script
// does is one of these, by name, with an argument where it needs one. The table of keys and the
// menu bar name actions too.
#include "app/app.h"

#include "platform/os.h"

#include <math.h>
#include <stdio.h>
#include <stdlib.h>

typedef void (*ActionFn)(App *app, i64 arg);

static void refresh_inspect(App *app) {
    app->rows_revision = (u64)-1;
    app->dirty = true;
}

static void go_tab(App *app, TabId tab) {
    app->tab = tab;
    if (app->session.active || tab == TAB_SETTINGS) app->page = PAGE_CAPTURE;
    if (tab == TAB_NOTICES) {
        app->session.notices_seen = app->session.traffic.notices_total;
        window_set_badge(app->window, 0);
    }
    if (app->focus && app->focus != &app->search) app->focus = NULL;
    app->dirty = true;
}

static void act_tab(App *app, i64 arg) {
    go_tab(app, (TabId)CLAMP(arg, 0, TAB_COUNT - 1));
}
static void act_tab_overview(App *app, i64 arg) {
    UNUSED(arg);
    go_tab(app, TAB_OVERVIEW);
}
static void act_tab_inspect(App *app, i64 arg) {
    UNUSED(arg);
    go_tab(app, TAB_INSPECT);
}
static void act_tab_notices(App *app, i64 arg) {
    UNUSED(arg);
    go_tab(app, TAB_NOTICES);
}
static void act_tab_settings(App *app, i64 arg) {
    UNUSED(arg);
    go_tab(app, TAB_SETTINGS);
}

static void act_start_capture(App *app, i64 arg) {
    UNUSED(arg);
    if (app->device_sel < 0 || (u32)app->device_sel >= app->device_count) {
        app_set_status(app, "choose an adapter first");
        return;
    }
    session_start(app, SOURCE_DEVICE, app->devices[app->device_sel].name);
}

static void act_start_demo(App *app, i64 arg) {
    UNUSED(arg);
    session_start(app, SOURCE_DEMO, "demo");
}

static void act_open_file(App *app, i64 arg) {
    UNUSED(arg);
    window_open_dialog(app->window, false, NULL);
}

static void act_stop_capture(App *app, i64 arg) {
    UNUSED(arg);
    session_stop(app);
}

static void act_close_capture(App *app, i64 arg) {
    UNUSED(arg);
    session_close(app);
    app->page = PAGE_START;
    app->dirty = true;
}

static void act_new_capture(App *app, i64 arg) {
    UNUSED(arg);
    devices_refresh(app);
    app->page = PAGE_START;
    focus_field(app, &app->filter);
}

static void act_select_device(App *app, i64 arg) {
    if (arg < 0 || (u64)arg >= app->device_count) return;
    app->device_sel = (i32)arg;
    app->page = PAGE_START;
    app->dirty = true;
}

static void act_refresh_devices(App *app, i64 arg) {
    UNUSED(arg);
    devices_refresh(app);
    app_set_status(app, "%u adapters", app->device_count);
}

static void act_toggle_sidebar(App *app, i64 arg) {
    UNUSED(arg);
    app->settings.sidebar = !app->settings.sidebar;
    settings_save(app);
    app->dirty = true;
}

static void act_toggle_thumbnail(App *app, i64 arg) {
    UNUSED(arg);
    app->thumbnail = !app->thumbnail;
    window_set_compact(app->window, app->thumbnail, 380, 190);
    app->dirty = true;
}

static void act_toggle_record(App *app, i64 arg) {
    UNUSED(arg);
    Session *s = &app->session;
    if (!session_running(app)) {
        app->record_next = !app->record_next;
        app_set_status(app, app->record_next ? "the next capture is recorded"
                                             : "the next capture is not recorded");
        return;
    }
    char path[512] = "", error[300];
    // A recording of its own, from now on.
    if (!s->record_path[0]) export_path(app, "capture", "pcap", path, sizeof path);
    if (!engine_record(s->engine, path, error, sizeof error)) {
        app_set_status(app, "%s", error);
        return;
    }
    if (path[0])
        app_set_status(app, "recording to %s", path);
    else
        app_set_status(app, "recorded to %s", s->record_path);
    tel_event(TEL_INFO, TEL_CAPTURE, "recording %s", path[0] ? "started" : "stopped");
    snprintf(s->record_path, sizeof s->record_path, "%s", path);
    s->record_pending = path[0] != 0;
}

static void act_toggle_record_next(App *app, i64 arg) {
    UNUSED(arg);
    app->record_next = !app->record_next;
    app->dirty = true;
}

static void act_toggle_promiscuous(App *app, i64 arg) {
    UNUSED(arg);
    app->settings.promiscuous = !app->settings.promiscuous;
    settings_save(app);
    app->dirty = true;
}

static void act_export_report(App *app, i64 arg) {
    UNUSED(arg);
    if (!app->session.active) {
        app_set_status(app, "nothing to export: no capture");
        return;
    }
    char path[700];
    if (session_export_csv(app, path, sizeof path))
        app_set_status(app, "%zu connections written to %s", app->session.traffic.conns.len, path);
    else
        app_set_status(app, "cannot write %s", path);
}

static void act_filter_example(App *app, i64 arg) {
    const char *example = arg >= 0 ? filter_example((u32)arg) : NULL;
    if (!example) return;
    field_set(&app->filter, str_from_cstr(example));
    focus_field(app, &app->filter);
}

static void act_focus_field(App *app, i64 arg) {
    Field *fields[] = {&app->filter,        &app->search,          &app->country_field,
                       &app->asn_field,     &app->blacklist_field, &app->export_field,
                       &app->packets_field, &app->bytes_field};
    for (usize i = 0; i < ARRAY_LEN(fields); i++)
        if ((i64)(uintptr_t)fields[i] == arg) focus_field(app, fields[i]);
}

static void act_focus_search(App *app, i64 arg) {
    UNUSED(arg);
    if (!app->session.active) return;
    go_tab(app, TAB_INSPECT);
    focus_field(app, &app->search);
}

static void act_filter_protocol(App *app, i64 arg) {
    app->query.protocol = (u8)CLAMP(arg, 0, PROTO_COUNT - 1);
    refresh_inspect(app);
}

static void act_toggle_favorites_only(App *app, i64 arg) {
    UNUSED(arg);
    app->query.favorites = !app->query.favorites;
    refresh_inspect(app);
}

static void act_sort(App *app, i64 arg) {
    if (arg < 0 || arg >= SORT_COUNT) return;
    if (app->query.sort == arg)
        app->query.reverse = !app->query.reverse;
    else
        app->query.sort = (u8)arg, app->query.reverse = false;
    refresh_inspect(app);
}

static void act_select_conn(App *app, i64 arg) {
    if (arg < 0 || (u64)arg >= app->session.traffic.conns.len) return;
    if (app->selected != arg)
        app->flow_scroll = 0, app->flow_hold = 0, app->flow_pick = 0, app->conv_scroll = 0;
    app->selected = arg;
    app->dirty = true;
}

static void act_detail_page(App *app, i64 arg) {
    app->detail_page = (u8)CLAMP(arg, 0, 2);
    app->dirty = true;
}

static void act_flow_pick(App *app, i64 arg) {
    // A second click on the same packet puts its bytes away.
    u64 pick = (u64)arg + 1;
    app->flow_pick = app->flow_pick == pick ? 0 : pick;
    app->dirty = true;
}

static void act_conversation_hex(App *app, i64 arg) {
    app->conv_hex = arg != 0;
    app->conv_scroll = 0;
    app->dirty = true;
}

static void act_flow_live(App *app, i64 arg) {
    UNUSED(arg);
    app->flow_scroll = 0;
    app->flow_hold = 0;
    app->dirty = true;
}

static void act_close_detail(App *app, i64 arg) {
    UNUSED(arg);
    app->selected = -1;
    app->dirty = true;
}

static bool host_at(App *app, i64 arg, Host **out) {
    if (arg < 0 || (u64)arg >= app->session.traffic.hosts.len) return false;
    *out = &app->session.traffic.hosts.items[arg];
    return true;
}

static void act_toggle_favorite(App *app, i64 arg) {
    Host *h;
    if (host_at(app, arg, &h)) session_toggle_favorite(app, h->addr);
}

static void act_copy_address(App *app, i64 arg) {
    Host *h;
    if (!host_at(app, arg, &h)) return;
    char text[IP_TEXT_MAX];
    ip_format(h->addr, text, sizeof text);
    clipboard_set(str_from_cstr(text));
    app_set_status(app, "copied %s", text);
}

static void search_for(App *app, const char *text) {
    field_set(&app->search, str_from_cstr(text));
    app->selected = -1;
    app->rows_scroll = 0;
    go_tab(app, TAB_INSPECT);
    refresh_inspect(app);
}

static void act_inspect_host(App *app, i64 arg) {
    Host *h;
    if (!host_at(app, arg, &h)) return;
    char text[IP_TEXT_MAX];
    ip_format(h->addr, text, sizeof text);
    search_for(app, text);
}

static void act_inspect_service(App *app, i64 arg) {
    Traffic *t = &app->session.traffic;
    if (arg < 0 || (u64)arg >= t->services.len) return;
    char text[96];
    snprintf(text, sizeof text, "service:%s", t->services.items[arg].name);
    search_for(app, text);
}

static void act_show_favorite(App *app, i64 arg) {
    if (arg < 0 || (u64)arg >= app->settings.favorite_count) return;
    if (!app->session.active) {
        app_set_status(app, "no capture to look in");
        return;
    }
    search_for(app, app->settings.favorites[arg]);
}

static void act_clear_notices(App *app, i64 arg) {
    UNUSED(arg);
    array_clear(&app->session.traffic.notices);
    app->dirty = true;
}

static void act_theme(App *app, i64 arg) {
    const char *name = arg == 0 ? "system" : theme_builtin_name((u32)arg - 1);
    if (!name) return;
    snprintf(app->settings.theme, sizeof app->settings.theme, "%s", name);
    theme_apply(app);
    settings_save(app);
}

static void set_font_size(App *app, f32 size) {
    app->settings.font_size = CLAMP(size, 9, 24);
    settings_save(app);
    // main.c makes the fonts again when it sees the size change.
    app->dirty = true;
}
static void act_font_smaller(App *app, i64 arg) {
    UNUSED(arg);
    set_font_size(app, app->settings.font_size - 1);
}
static void act_font_larger(App *app, i64 arg) {
    UNUSED(arg);
    set_font_size(app, app->settings.font_size + 1);
}

#define SETTING_TOGGLE(fn, field)                                                                  \
    static void fn(App *app, i64 arg) {                                                            \
        UNUSED(arg);                                                                               \
        app->settings.field = !app->settings.field;                                                \
        session_apply_settings(app);                                                               \
        settings_save(app);                                                                        \
        app->dirty = true;                                                                         \
    }
SETTING_TOGGLE(act_toggle_frame_meter, frame_meter)
SETTING_TOGGLE(act_toggle_dissect, dissect)
SETTING_TOGGLE(act_toggle_streams, streams)

static void act_payload_bytes(App *app, i64 arg) {
    app->settings.payload_bytes = (u32)CLAMP(arg, 0, 1024);
    settings_save(app);
    app->dirty = true;
}

static void act_stream_kb(App *app, i64 arg) {
    app->settings.stream_kb = (u32)CLAMP(arg, 16, 16384);
    settings_save(app);
    app->dirty = true;
}
SETTING_TOGGLE(act_toggle_alert_packets, notify_packets)
SETTING_TOGGLE(act_toggle_alert_bytes, notify_bytes)
SETTING_TOGGLE(act_toggle_alert_favorites, notify_favorites)
SETTING_TOGGLE(act_toggle_alert_blacklisted, notify_blacklisted)
SETTING_TOGGLE(act_toggle_alert_sound, notify_sound)
SETTING_TOGGLE(act_toggle_alert_system, notify_system)

static void act_toggle_reverse_dns(App *app, i64 arg) {
    UNUSED(arg);
    app->settings.reverse_dns = !app->settings.reverse_dns;
    // The hosts seen while it was off are asked about now.
    app->session.dns_cursor = 0;
    settings_save(app);
    app->dirty = true;
}

static bool field_number(App *app, Field *f, u64 *out) {
    Str s = str_trim(field_str(f));
    u64 v = 0;
    if (!s.len || s.len > 13) goto bad;
    for (usize i = 0; i < s.len; i++) {
        if (s.ptr[i] < '0' || s.ptr[i] > '9') goto bad;
        v = v * 10 + (u64)(s.ptr[i] - '0');
    }
    if (!v) goto bad;
    *out = v;
    return true;
bad:
    app_set_status(app, "\"%.*s\" is not a number above zero", STR_ARG(s));
    return false;
}

static void act_apply_packets_threshold(App *app, i64 arg) {
    UNUSED(arg);
    if (!field_number(app, &app->packets_field, &app->settings.packets_per_s)) return;
    app->settings.notify_packets = true;
    session_apply_settings(app);
    settings_save(app);
    app_set_status(app, "an alert over %llu packets a second",
                   (unsigned long long)app->settings.packets_per_s);
}

static void act_apply_bytes_threshold(App *app, i64 arg) {
    UNUSED(arg);
    if (!field_number(app, &app->bytes_field, &app->settings.bytes_per_s)) return;
    app->settings.notify_bytes = true;
    session_apply_settings(app);
    settings_save(app);
    app_set_status(app, "an alert over %llu bytes a second",
                   (unsigned long long)app->settings.bytes_per_s);
}

static void copy_field(char *out, usize cap, const Field *f) {
    Str s = str_trim(field_str(f));
    snprintf(out, cap, "%.*s", STR_ARG(s));
}

static void act_apply_geo(App *app, i64 arg) {
    UNUSED(arg);
    copy_field(app->settings.country_db, sizeof app->settings.country_db, &app->country_field);
    copy_field(app->settings.asn_db, sizeof app->settings.asn_db, &app->asn_field);
    session_load_geo(app);
    settings_save(app);
    if (!app->geo_error[0])
        app_set_status(app, "databases: %s%s%s",
                       app->country_db.data ? app->country_db.database_type : "",
                       app->country_db.data && app->asn_db.data ? ", " : "",
                       app->asn_db.data ? app->asn_db.database_type : "");
    app->dirty = true;
}

static void act_apply_blacklist(App *app, i64 arg) {
    UNUSED(arg);
    copy_field(app->settings.blacklist, sizeof app->settings.blacklist, &app->blacklist_field);
    session_load_blacklist(app);
    settings_save(app);
    app->dirty = true;
}

static void act_apply_export_dir(App *app, i64 arg) {
    UNUSED(arg);
    copy_field(app->settings.export_dir, sizeof app->settings.export_dir, &app->export_field);
    if (app->settings.export_dir[0] && !os_file_info(app->settings.export_dir).is_dir)
        app_set_status(app, "%s is not a folder", app->settings.export_dir);
    settings_save(app);
    app->dirty = true;
}

static void act_chart_range(App *app, i64 arg) {
    app->settings.chart_seconds = (u32)CLAMP(arg, 30, 3600);
    settings_save(app);
    app->dirty = true;
}

static void act_chart_unit(App *app, i64 arg) {
    app->settings.chart_packets = arg != 0;
    settings_save(app);
    app->dirty = true;
}

static void act_toggle_chart_unit(App *app, i64 arg) {
    UNUSED(arg);
    act_chart_unit(app, !app->settings.chart_packets);
}

static void act_toggle_performance(App *app, i64 arg) {
    UNUSED(arg);
    app->perf.open = !app->perf.open;
    if (app->perf.open) app->tel.open = false; // the two panels take the same place
    app->dirty = true;
}

static void act_toggle_telemetry(App *app, i64 arg) {
    UNUSED(arg);
    telemetry_set_open(app, !app->tel.open);
}

static void act_telemetry_page(App *app, i64 arg) {
    telemetry_page(app, arg);
}

static void act_telemetry_reports(App *app, i64 arg) {
    UNUSED(arg);
    telemetry_page(app, 2);
}

static void act_telemetry_series(App *app, i64 arg) {
    telemetry_choose(app, arg);
}

static void act_telemetry_report(App *app, i64 arg) {
    telemetry_reveal_report(app, arg);
}

static void act_telemetry_export(App *app, i64 arg) {
    UNUSED(arg);
    telemetry_export(app);
}

static void act_telemetry_clear(App *app, i64 arg) {
    UNUSED(arg);
    telemetry_clear(app);
}

static void act_about(App *app, i64 arg) {
    UNUSED(arg);
    app->about_open = true;
    app->about_button = 0;
    app->dirty = true;
}

static void act_quit(App *app, i64 arg) {
    UNUSED(arg);
    app->quit = true;
}

typedef struct Action {
    const char *name;
    ActionFn fn;
    const char *title; // in the menu bar and the documentation
} Action;

static const Action k_actions[] = {
    {"start-capture", act_start_capture, "Start Capture"},
    {"start-demo", act_start_demo, "Try the Demo"},
    {"open-file", act_open_file, "Open Capture File…"},
    {"stop-capture", act_stop_capture, "Stop Capture"},
    {"close-capture", act_close_capture, "Close Capture"},
    {"new-capture", act_new_capture, "New Capture"},
    {"select-device", act_select_device, "Choose an Adapter"},
    {"refresh-devices", act_refresh_devices, "Look for Adapters Again"},
    {"toggle-record", act_toggle_record, "Record to a pcap File"},
    {"toggle-record-next", act_toggle_record_next, "Record the Next Capture"},
    {"toggle-promiscuous", act_toggle_promiscuous, "Promiscuous Mode"},
    {"export-report", act_export_report, "Export Report (CSV)"},
    {"tab", act_tab, "Show a Tab"},
    {"tab-overview", act_tab_overview, "Overview"},
    {"tab-inspect", act_tab_inspect, "Inspect"},
    {"tab-notices", act_tab_notices, "Notifications"},
    {"tab-settings", act_tab_settings, "Settings…"},
    {"toggle-sidebar", act_toggle_sidebar, "Toggle Sidebar"},
    {"toggle-thumbnail", act_toggle_thumbnail, "Thumbnail"},
    {"filter-example", act_filter_example, "Use an Example Filter"},
    {"focus-field", act_focus_field, "Focus a Field"},
    {"focus-search", act_focus_search, "Search Connections"},
    {"filter-protocol", act_filter_protocol, "Only a Protocol"},
    {"toggle-favorites-only", act_toggle_favorites_only, "Only Favorites"},
    {"sort", act_sort, "Sort Connections"},
    {"select-conn", act_select_conn, "Show a Connection"},
    {"close-detail", act_close_detail, "Close the Detail"},
    {"detail-page", act_detail_page, "Flow or Details"},
    {"flow-live", act_flow_live, "Follow the Flow Again"},
    {"flow-pick", act_flow_pick, "A Packet's Bytes"},
    {"conversation-hex", act_conversation_hex, "Conversation as Text or Hex"},
    {"toggle-favorite", act_toggle_favorite, "Toggle Favorite"},
    {"copy-address", act_copy_address, "Copy Address"},
    {"inspect-host", act_inspect_host, "Connections of a Host"},
    {"inspect-service", act_inspect_service, "Connections of a Service"},
    {"show-favorite", act_show_favorite, "Connections of a Favorite"},
    {"clear-notices", act_clear_notices, "Clear Notifications"},
    {"theme", act_theme, "Choose a Theme"},
    {"font-smaller", act_font_smaller, "Smaller Text"},
    {"font-larger", act_font_larger, "Larger Text"},
    {"toggle-frame-meter", act_toggle_frame_meter, "Frame Meter"},
    {"toggle-alert-packets", act_toggle_alert_packets, "Alert on Packets"},
    {"toggle-alert-bytes", act_toggle_alert_bytes, "Alert on Bytes"},
    {"toggle-alert-favorites", act_toggle_alert_favorites, "Alert on Favorites"},
    {"toggle-alert-blacklisted", act_toggle_alert_blacklisted, "Alert on the Blacklist"},
    {"toggle-alert-sound", act_toggle_alert_sound, "Alert Sound"},
    {"toggle-alert-system", act_toggle_alert_system, "System Notifications"},
    {"toggle-reverse-dns", act_toggle_reverse_dns, "Reverse DNS"},
    {"toggle-dissect", act_toggle_dissect, "Read What Packets Carry"},
    {"toggle-streams", act_toggle_streams, "Keep Conversations"},
    {"payload-bytes", act_payload_bytes, "Bytes Kept of Each Packet"},
    {"stream-kb", act_stream_kb, "Kept of Each Conversation"},
    {"apply-packets-threshold", act_apply_packets_threshold, "Apply the Packets Threshold"},
    {"apply-bytes-threshold", act_apply_bytes_threshold, "Apply the Bytes Threshold"},
    {"apply-geo", act_apply_geo, "Load the Databases"},
    {"apply-blacklist", act_apply_blacklist, "Load the Blacklist"},
    {"apply-export-dir", act_apply_export_dir, "Set the Export Folder"},
    {"chart-range", act_chart_range, "Chart Range"},
    {"chart-unit", act_chart_unit, "Chart Unit"},
    {"toggle-chart-unit", act_toggle_chart_unit, "Bytes or Packets"},
    {"toggle-performance", act_toggle_performance, "Performance"},
    {"toggle-telemetry", act_toggle_telemetry, "Telemetry"},
    {"telemetry-page", act_telemetry_page, "A Page of the Telemetry"},
    {"telemetry-reports", act_telemetry_reports, "Crash and Hang Reports"},
    {"telemetry-series", act_telemetry_series, "Chart a Series"},
    {"telemetry-report", act_telemetry_report, "Show a Report"},
    {"telemetry-export", act_telemetry_export, "Export the Telemetry"},
    {"telemetry-clear", act_telemetry_clear, "Clear the Telemetry"},
    {"about", act_about, "About Nex"},
    {"quit", act_quit, "Quit Nex"},
};

const char *action_name(u32 index) {
    return index < ARRAY_LEN(k_actions) ? k_actions[index].name : NULL;
}

static bool run_action(App *app, const char *name, i64 arg);

bool app_run_action(App *app, const char *name, i64 arg) {
    u64 t = tel_now();
    bool ran = run_action(app, name, arg);
    if (ran && t) {
        char key[TEL_NAME_MAX];
        usize n = strcspn(name, ":");
        snprintf(key, sizeof key, "%.*s", (int)MIN(n, sizeof key - 1), name);
        tel_record_since(TEL_ACTION, key, t);
    }
    return ran;
}

static bool run_action(App *app, const char *name, i64 arg) {
    // Actions with their argument in the name: "start-file:/path/x.pcap", "tab:2".
    if (!strncmp(name, "start-file:", 11)) {
        session_start(app, SOURCE_FILE, name + 11);
        return true;
    }
    if (!strncmp(name, "start-device:", 13)) {
        session_start(app, SOURCE_DEVICE, name + 13);
        return true;
    }
    const char *colon = strchr(name, ':');
    usize len = colon ? (usize)(colon - name) : strlen(name);
    if (colon) arg = atoll(colon + 1);
    for (usize i = 0; i < ARRAY_LEN(k_actions); i++) {
        if (strlen(k_actions[i].name) != len || strncmp(k_actions[i].name, name, len)) continue;
        k_actions[i].fn(app, arg);
        app->dirty = true;
        return true;
    }
    return false;
}

// Keys: "primary" is Command on macOS and Control elsewhere; either is taken on both.
typedef struct KeyBinding {
    u32 mods; // MOD_SHIFT, plus the primary modifier when `primary`
    bool primary;
    u32 key;
    const char *action;
    i64 arg;
} KeyBinding;

static const KeyBinding k_keys[] = {
    {0, true, KEY_ENTER, "start-capture", 0},
    {MOD_SHIFT, true, 'd', "start-demo", 0},
    {0, true, 'o', "open-file", 0},
    {0, true, '.', "stop-capture", 0},
    {0, true, 'n', "new-capture", 0},
    {0, true, 'r', "toggle-record", 0},
    {0, true, 'e', "export-report", 0},
    {0, true, '1', "tab-overview", 0},
    {0, true, '2', "tab-inspect", 0},
    {0, true, '3', "tab-notices", 0},
    {0, true, '4', "tab-settings", 0},
    {0, true, ',', "tab-settings", 0},
    {0, true, 'b', "toggle-sidebar", 0},
    {0, true, 't', "toggle-thumbnail", 0},
    {0, true, 'f', "focus-search", 0},
    {0, true, '-', "font-smaller", 0},
    {0, true, '=', "font-larger", 0},
    {MOD_SHIFT, true, '=', "font-larger", 0},
    {0, true, 'q', "quit", 0},
    {MOD_SHIFT, true, 'p', "toggle-chart-unit", 0},
};

bool app_key(App *app, const Event *ev) {
    bool primary = (ev->mods & (MOD_SUPER | MOD_CTRL)) != 0;
    u32 rest = ev->mods & MOD_SHIFT;
    for (usize i = 0; i < ARRAY_LEN(k_keys); i++) {
        const KeyBinding *k = &k_keys[i];
        if (k->key != ev->key || k->primary != primary || k->mods != rest) continue;
        app_run_action(app, k->action, k->arg);
        return true;
    }
    // Without a modifier: Escape closes what is open; the arrows move in the table.
    if (ev->mods) return false;
    if (ev->key == KEY_ESCAPE) {
        if (app->focus) {
            app->focus = NULL;
        } else if (app->perf.open || app->tel.open) {
            app->perf.open = app->tel.open = false;
        } else if (app->thumbnail) {
            act_toggle_thumbnail(app, 0);
        } else if (app->selected >= 0) {
            app->selected = -1;
        } else {
            return false;
        }
        app->dirty = true;
        return true;
    }
    if (app->page == PAGE_CAPTURE && app->tab == TAB_INSPECT &&
        (ev->key == KEY_DOWN || ev->key == KEY_UP) && app->rows.len) {
        usize at = 0;
        bool found = false;
        for (usize i = 0; i < app->rows.len && app->selected >= 0; i++)
            if (app->rows.items[i] == (u32)app->selected) at = i, found = true;
        if (!found)
            at = 0;
        else if (ev->key == KEY_DOWN && at + 1 < app->rows.len)
            at++;
        else if (ev->key == KEY_UP && at > 0)
            at--;
        app->selected = app->rows.items[at];
        // Keep it in view.
        f32 rh = px(app, 26), top = (f32)at * rh;
        if (top < app->rows_scroll) app->rows_scroll = top;
        if (top + rh > app->rows_scroll + app->rows_rect.h)
            app->rows_scroll = top + rh - app->rows_rect.h;
        app->dirty = true;
        return true;
    }
    return false;
}

static bool menu_enabled(void *user, const char *action) {
    App *app = user;
    if (!strcmp(action, "stop-capture") || !strcmp(action, "toggle-record"))
        return session_running(app) || !strcmp(action, "toggle-record");
    if (!strcmp(action, "export-report") || !strcmp(action, "close-capture") ||
        !strcmp(action, "tab-overview") || !strcmp(action, "tab-inspect") ||
        !strcmp(action, "tab-notices") || !strcmp(action, "focus-search"))
        return app->session.active;
    if (!strcmp(action, "start-capture")) return app->device_sel >= 0;
    return true;
}

void app_install_menus(App *app) {
    static const MenuItem items[] = {
        {0, false, "Nex", NULL, 0, 0},
        {1, false, "About Nex", "about", 0, 0},
        {1, true, NULL, NULL, 0, 0},
        {1, false, "Settings…", "tab-settings", MOD_SUPER, ','},
        {1, true, NULL, NULL, 0, 0},
        {1, false, "Hide Nex", "native:hide", MOD_SUPER, 'h'},
        {1, false, "Hide Others", "native:hide-others", MOD_SUPER | MOD_ALT, 'h'},
        {1, false, "Show All", "native:show-all", 0, 0},
        {1, true, NULL, NULL, 0, 0},
        {1, false, "Quit Nex", "quit", MOD_SUPER, 'q'},
        {0, false, "Capture", NULL, 0, 0},
        {1, false, "New Capture", "new-capture", MOD_SUPER, 'n'},
        {1, false, "Start Capture", "start-capture", MOD_SUPER, KEY_ENTER},
        {1, false, "Open Capture File…", "open-file", MOD_SUPER, 'o'},
        {1, false, "Try the Demo", "start-demo", MOD_SUPER | MOD_SHIFT, 'd'},
        {1, true, NULL, NULL, 0, 0},
        {1, false, "Stop Capture", "stop-capture", MOD_SUPER, '.'},
        {1, false, "Close Capture", "close-capture", 0, 0},
        {1, true, NULL, NULL, 0, 0},
        {1, false, "Record to a pcap File", "toggle-record", MOD_SUPER, 'r'},
        {1, false, "Export Report (CSV)", "export-report", MOD_SUPER, 'e'},
        {1, true, NULL, NULL, 0, 0},
        {1, false, "Look for Adapters Again", "refresh-devices", 0, 0},
        {0, false, "View", NULL, 0, 0},
        {1, false, "Overview", "tab-overview", MOD_SUPER, '1'},
        {1, false, "Inspect", "tab-inspect", MOD_SUPER, '2'},
        {1, false, "Notifications", "tab-notices", MOD_SUPER, '3'},
        {1, false, "Settings", "tab-settings", MOD_SUPER, '4'},
        {1, true, NULL, NULL, 0, 0},
        {1, false, "Search Connections", "focus-search", MOD_SUPER, 'f'},
        {1, false, "Bytes or Packets", "toggle-chart-unit", MOD_SUPER | MOD_SHIFT, 'p'},
        {1, true, NULL, NULL, 0, 0},
        {1, false, "Toggle Sidebar", "toggle-sidebar", MOD_SUPER, 'b'},
        {1, false, "Thumbnail", "toggle-thumbnail", MOD_SUPER, 't'},
        {1, false, "Larger Text", "font-larger", MOD_SUPER, '='},
        {1, false, "Smaller Text", "font-smaller", MOD_SUPER, '-'},
        {1, false, "Performance", "toggle-performance", 0, 0},
        {1, false, "Telemetry", "toggle-telemetry", 0, 0},
        {1, false, "Enter Full Screen", "native:fullscreen", MOD_SUPER | MOD_CTRL, 'f'},
        {0, false, "Window", NULL, 0, 0},
        {1, false, "Minimize", "native:minimize", MOD_SUPER, 'm'},
        {1, false, "Zoom", "native:zoom", 0, 0},
        {1, false, "Bring All to Front", "native:front", 0, 0},
    };
    window_set_menus(app->window, items, ARRAY_LEN(items), menu_enabled, app);
}
