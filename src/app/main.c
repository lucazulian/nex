// Start-up, the event loop and input routing. The loop sleeps until something happens: an
// event, a batch from the capture thread (which wakes it), or the next second of a live
// capture. The traffic is drawn again at most ten times a second; input at once.
#include "app/app.h"

#include "platform/os.h"
#include "version.h"

#include <math.h>
#include <stdio.h>
#include <stdlib.h>

void app_handle_event(App *app, const Event *ev);
void app_draw_frame(App *app, const char *shot);

// The interface's font, then fallbacks for the symbols it lacks.
static const char *const k_ui_fonts[] = {
#ifdef __APPLE__
    "/System/Library/Fonts/SFNS.ttf",
    "/System/Library/Fonts/HelveticaNeue.ttc",
    "/System/Library/Fonts/Apple Symbols.ttf",
    "/System/Library/Fonts/Menlo.ttc",
    "/System/Library/Fonts/Supplemental/Arial Unicode.ttf",
#else
    "/usr/share/fonts/truetype/noto/NotoSans-Regular.ttf",
    "/usr/share/fonts/noto/NotoSans-Regular.ttf",
    "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
    "/usr/share/fonts/TTF/DejaVuSans.ttf",
    "/usr/share/fonts/dejavu-sans-fonts/DejaVuSans.ttf",
    "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
#endif
};

static const char *const k_mono_fonts[] = {
#ifdef __APPLE__
    "/System/Library/Fonts/SFNSMono.ttf",
    "/System/Library/Fonts/Menlo.ttc",
    "/System/Library/Fonts/Apple Symbols.ttf",
#else
    "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
    "/usr/share/fonts/TTF/DejaVuSansMono.ttf",
    "/usr/share/fonts/truetype/liberation/LiberationMono-Regular.ttf",
#endif
};

// The paths that exist, in order.
static u32 existing(const char *const *paths, u32 count, const char **out) {
    u32 n = 0;
    for (u32 i = 0; i < count; i++)
        if (os_file_info(paths[i]).exists) out[n++] = paths[i];
    return n;
}

static f32 g_fonts_size, g_fonts_scale;

static void wake_main(void *window) {
    window_wake(window);
}

static void free_fonts(App *app) {
    FontSet *sets[] = {app->small, app->mono, app->big, app->title};
    for (usize i = 0; i < ARRAY_LEN(sets); i++)
        if (sets[i]) fontset_free(sets[i]);
    if (app->fonts) fontset_free(app->fonts);
    app->fonts = app->small = app->mono = app->big = app->title = NULL;
}

static bool update_fonts(App *app) {
    const char *ui[8], *mono[8];
    u32 nu = existing(k_ui_fonts, ARRAY_LEN(k_ui_fonts), ui);
    u32 nm = existing(k_mono_fonts, ARRAY_LEN(k_mono_fonts), mono);
    if (!nm) memcpy(mono, ui, nu * sizeof *ui), nm = nu;
    if (!nu) memcpy(ui, mono, nm * sizeof *mono), nu = nm;
    f32 size = app->settings.font_size * app->scale;
    free_fonts(app);
    app->fonts = fontset_new(ui, nu, roundf(size));
    if (!app->fonts) return false;
    app->small = fontset_new_shared(app->fonts, ui, nu, roundf(size * 0.86f));
    app->mono = fontset_new_shared(app->fonts, mono, nm, roundf(size * 0.92f));
    app->big = fontset_new_shared(app->fonts, ui, nu, roundf(size * 1.75f));
    app->title = fontset_new_shared(app->fonts, ui, nu, roundf(size * 1.3f));
    // Monospaced digits for the figures that change, so they do not jitter.
    fontset_set_features(app->small, "tnum");
    fontset_set_features(app->big, "tnum");
    g_fonts_size = app->settings.font_size;
    g_fonts_scale = app->scale;
    app->dirty = true;
    return app->small && app->mono && app->big && app->title;
}

static void sync_size(App *app) {
    f32 scale;
    window_size(app->window, &app->fb_w, &app->fb_h, &scale);
    app->scale = scale;
    app->dirty = true;
}

static void begin_fonts(App *app) {
    FontSet *sets[] = {app->fonts, app->small, app->mono, app->big, app->title};
    for (usize i = 0; i < ARRAY_LEN(sets); i++) fontset_begin_frame(sets[i]);
}

void app_draw_frame(App *app, const char *shot) {
    u64 start = os_now_ns();
    if (g_fonts_size != app->settings.font_size || g_fonts_scale != app->scale) update_fonts(app);
    begin_fonts(app);
    u32 generation = fontset_atlas_generation(app->fonts);
    gfx_begin(app->renderer, app->fb_w, app->fb_h, g_theme.background);
    panels_draw(app);
    about_draw(app);
    int aw, ah, y0, y1;
    const u8 *atlas = fontset_atlas(app->fonts, &aw, &ah, &y0, &y1);
    gfx_atlas_update(app->renderer, atlas, aw, ah, y0, y1);
    fontset_atlas_clean(app->fonts);
    gfx_end(app->renderer);
    if (shot) save_screenshot(app, shot);
    gfx_present(app->renderer);
    window_swap(app->window);
    // The atlas filled up and started again mid-frame: draw again.
    app->dirty = fontset_atlas_generation(app->fonts) != generation;
    app->data_dirty = false;
    app->last_draw_ns = os_now_ns();
    f32 work_ms = (f32)((f64)(app->last_draw_ns - start) / 1e6);
    perf_frame(app, work_ms);
    telemetry_frame(app, work_ms);
}

static void live_redraw(void *user) {
    App *app = user;
    if (!app->fonts) return;
    sync_size(app);
    app_draw_frame(app, NULL);
}

// The topmost rectangle under a point: the last one drawn.
static i32 hit_at(const App *app, f32 x, f32 y) {
    for (usize i = app->hits.len; i-- > 0;)
        if (rect_contains(app->hits.items[i].rect, x, y)) return (i32)i;
    return -1;
}

static void submit_field(App *app, Field *f) {
    if (f == &app->filter && !app->filter_error[0])
        app_run_action(app, "start-capture", 0);
    else if (f == &app->packets_field)
        app_run_action(app, "apply-packets-threshold", 0);
    else if (f == &app->bytes_field)
        app_run_action(app, "apply-bytes-threshold", 0);
    else if (f == &app->country_field || f == &app->asn_field)
        app_run_action(app, "apply-geo", 0);
    else if (f == &app->blacklist_field)
        app_run_action(app, "apply-blacklist", 0);
    else if (f == &app->export_field)
        app_run_action(app, "apply-export-dir", 0);
}

static void scroll_by(App *app, f32 dy) {
    if (telemetry_scroll(app, app->mouse_x, app->mouse_y, dy)) return;
    if (app->page != PAGE_CAPTURE) return;
    if (app->tab == TAB_INSPECT && app->selected >= 0 && app->detail_page == 1 &&
        rect_contains(app->conv_rect, app->mouse_x, app->mouse_y)) {
        app->conv_scroll = MAX(0, app->conv_scroll + dy);
    } else if (app->tab == TAB_INSPECT && app->selected >= 0 && app->detail_page == 0 &&
               rect_contains(app->flow_rect, app->mouse_x, app->mouse_y)) {
        // Scrolled away from the newest, the list holds still; back at the top it follows.
        app->flow_scroll = MAX(0, app->flow_scroll + dy);
        if (app->flow_scroll > 0 && !app->flow_hold)
            app->flow_hold = app->session.traffic.log_count;
        if (app->flow_scroll <= 0) app->flow_hold = 0;
    } else if (app->tab == TAB_INSPECT && rect_contains(app->rows_rect, app->mouse_x, app->mouse_y))
        app->rows_scroll = MAX(0, app->rows_scroll + dy);
    else if (app->tab == TAB_SETTINGS)
        app->settings_scroll = MAX(0, app->settings_scroll + dy);
    else if (app->tab == TAB_NOTICES)
        app->notices_scroll = MAX(0, app->notices_scroll + dy);
    app->dirty = true;
}

void app_handle_event(App *app, const Event *ev) {
    switch (ev->kind) {
    case EV_QUIT:
        app->quit = true;
        return;
    case EV_RESIZE:
        sync_size(app);
        return;
    case EV_REDRAW:
    case EV_WAKE:
    case EV_TIMER:
        app->dirty |= ev->kind == EV_REDRAW;
        return;
    case EV_APPEARANCE:
        app->system_dark = window_dark_appearance(app->window);
        theme_apply(app);
        return;
    case EV_ACTION:
        app_run_action(app, ev->text, 0);
        return;
    case EV_FILE_DROP:
        session_start(app, SOURCE_FILE, ev->text);
        return;
    default:
        break;
    }
    // What a person does: the frame that shows it measures the latency.
    if (ev->kind == EV_KEY_DOWN || ev->kind == EV_TEXT || ev->kind == EV_MOUSE_DOWN ||
        ev->kind == EV_SCROLL) {
        perf_input(app);
        telemetry_input(app);
    }
    if (about_event(app, ev)) return;
    switch (ev->kind) {
    case EV_MOUSE_MOVE: {
        app->mouse_x = ev->x, app->mouse_y = ev->y;
        i32 h = hit_at(app, ev->x, ev->y);
        if (h != app->hover) {
            app->hover = h;
            app->hover_since_ns = app->now_ns;
            window_set_cursor(app->window, MOUSE_ARROW);
        }
        app->dirty = true; // hover marks follow the pointer
        return;
    }
    case EV_MOUSE_DOWN: {
        app->mouse_x = ev->x, app->mouse_y = ev->y;
        app->mouse_down = true;
        i32 h = hit_at(app, ev->x, ev->y);
        if (h < 0) {
            app->focus = NULL;
            app->dirty = true;
            return;
        }
        Hit hit = app->hits.items[h];
        if (!hit.action) return;
        if (strcmp(hit.action, "focus-field")) app->focus = NULL;
        app_run_action(app, hit.action, hit.arg);
        return;
    }
    case EV_MOUSE_UP:
        app->mouse_down = false;
        app->dirty = true;
        return;
    case EV_SCROLL:
        scroll_by(app, ev->scroll_y);
        return;
    case EV_KEY_DOWN:
        if (app->focus) {
            if (ev->key == KEY_ENTER && !ev->mods) {
                submit_field(app, app->focus);
                return;
            }
            if (field_event(app, app->focus, ev)) return;
        }
        app_key(app, ev);
        return;
    case EV_TEXT:
        if (app->focus) field_event(app, app->focus, ev);
        return;
    default:
        return;
    }
}

static void load_settings(App *app) {
    settings_default(&app->settings);
    char path[SETTINGS_PATH_MAX + 32];
    settings_path(path, sizeof path);
    ArenaMark scratch = scratch_begin(NULL);
    Str text, error;
    if (os_read_file(scratch.arena, path, &text) &&
        !settings_parse(&app->settings, text, scratch.arena, &error)) {
        fprintf(stderr, "nex: %s: %.*s; the defaults are used, and the file is left alone\n", path,
                STR_ARG(error));
        app->settings_broken = true;
    }
    scratch_end(scratch);
}

static void init_fields(App *app) {
    Settings *s = &app->settings;
    app->filter.id = "filter";
    app->search.id = "search";
    app->country_field.id = "country_db";
    app->asn_field.id = "asn_db";
    app->blacklist_field.id = "blacklist";
    app->export_field.id = "export_dir";
    app->packets_field.id = "packets_threshold";
    app->bytes_field.id = "bytes_threshold";
    field_set(&app->filter, str_from_cstr(app->opt.filter ? app->opt.filter : s->filter));
    field_set(&app->country_field, str_from_cstr(s->country_db));
    field_set(&app->asn_field, str_from_cstr(s->asn_db));
    field_set(&app->blacklist_field, str_from_cstr(s->blacklist));
    field_set(&app->export_field, str_from_cstr(s->export_dir));
    char n[32];
    snprintf(n, sizeof n, "%llu", (unsigned long long)s->packets_per_s);
    field_set(&app->packets_field, str_from_cstr(n));
    snprintf(n, sizeof n, "%llu", (unsigned long long)s->bytes_per_s);
    field_set(&app->bytes_field, str_from_cstr(n));
}

static void usage(void) {
    fprintf(stderr, "usage: nex [--demo | --file CAPTURE | --device NAME] [--filter TEXT]\n"
                    "           [--hidden] [--script FILE] [--size WxH]\n"
                    "       nex CAPTURE.pcap\n"
                    "       nex --version\n"
                    "       nex --write-icon PATH SIZE\n");
}

static bool parse_args(int argc, char **argv, Options *o) {
    for (int i = 1; i < argc; i++) {
        const char *a = argv[i];
        bool more = i + 1 < argc;
        if (!strcmp(a, "--demo"))
            o->demo = true;
        else if (!strcmp(a, "--file") && more)
            o->file = argv[++i];
        else if (!strcmp(a, "--device") && more)
            o->device = argv[++i];
        else if (!strcmp(a, "--filter") && more)
            o->filter = argv[++i];
        else if (!strcmp(a, "--hidden"))
            o->hidden = true;
        else if (!strcmp(a, "--script") && more)
            o->script = argv[++i];
        else if (!strcmp(a, "--size") && more) {
            if (sscanf(argv[++i], "%dx%d", &o->width, &o->height) != 2) return false;
        } else if (a[0] == '-')
            return false;
        else
            o->file = a;
    }
    return true;
}

int main(int argc, char **argv) {
    if (argc == 4 && !strcmp(argv[1], "--write-icon")) {
        int size = CLAMP(atoi(argv[3]), 16, 2048);
        u8 *pixels = malloc((usize)size * (usize)size * 4);
        ASSERT(pixels);
        icon_render(pixels, size);
        bool ok = icon_write_png(argv[2], pixels, size, size);
        free(pixels);
        return ok ? 0 : 1;
    }
    if (argc == 2 && !strcmp(argv[1], "--version")) {
        char version[160];
        about_version(version, sizeof version);
        printf("nex %s\n", version);
        return 0;
    }
    static App app; // large, and zero-initialised
    if (!parse_args(argc, argv, &app.opt)) {
        usage();
        return 2;
    }
    load_settings(&app);
    app.window = window_open((WindowOptions){.title = "Nex",
                                             .width = app.opt.width ? app.opt.width : 1280,
                                             .height = app.opt.height ? app.opt.height : 820,
                                             .hidden = app.opt.hidden,
                                             .vsync = true});
    if (!app.window) return 1;
    if (!app.opt.hidden) {
        enum { ICON = 256 };
        u8 *icon = malloc(ICON * ICON * 4);
        ASSERT(icon);
        icon_render(icon, ICON);
        window_set_icon(app.window, icon, ICON, ICON);
        free(icon);
    }
    app.renderer = gfx_new(window_surface(app.window));
    if (!app.renderer) return 1;
    app.now_ns = os_now_ns();
    sync_size(&app);
    if (!update_fonts(&app)) {
        fprintf(stderr, "nex: no usable font found\n");
        return 1;
    }
    app.pool = pool_new(4);
    pool_set_wake(app.pool, wake_main, app.window);
    app.system_dark = window_dark_appearance(app.window);
    app.hover = -1;
    app.selected = -1;
    theme_apply(&app);
    // Metrics, the event log, and crash and hang reports (Telemetry in the status bar).
    telemetry_configure(&app);
    if (app.settings_broken)
        tel_event(TEL_WARN, TEL_APP, "settings.json does not parse: the defaults are used");
    init_fields(&app);
    session_load_geo(&app);
    session_load_blacklist(&app);
    devices_refresh(&app);
    app_install_menus(&app);
    window_set_live_redraw(app.window, live_redraw, &app);
    if (app.opt.script) {
        app.script = script_open(&app, app.opt.script);
        if (!app.script) return 2;
    }
    if (app.opt.demo)
        session_start(&app, SOURCE_DEMO, "demo");
    else if (app.opt.file)
        session_start(&app, SOURCE_FILE, app.opt.file);
    else if (app.opt.device)
        session_start(&app, SOURCE_DEVICE, app.opt.device);
    // Without a capture, the start page waits for a filter to be typed.
    if (!app.session.active) focus_field(&app, &app.filter);

    while (!app.quit) {
        app.now_ns = os_now_ns();
        bool live = session_running(&app);
        // Woken for the next second of a live capture, the caret's blink and the tooltip.
        int timeout = live ? 250 : app.focus ? 265 : app.hover >= 0 ? 650 : -1;
        // The meters of the status bar are sampled twice a second.
        if (app.settings.frame_meter && (timeout < 0 || timeout > 500)) timeout = 500;
        bool busy = app.dirty || app.script || (app.data_dirty && !live);
        Event ev;
        // The watchdog measures only time spent busy: waiting for input is not a hang.
        if (!busy) tel_main_idle();
        bool got = !busy && window_wait(app.window, &ev, timeout);
        tel_main_busy();
        tel_set_activity("input");
        if (got) {
            app.now_ns = os_now_ns();
            app_handle_event(&app, &ev);
        }
        while (window_poll(app.window, &ev)) app_handle_event(&app, &ev);
        if (app.focus || app.hover >= 0) app.dirty = true;
        pool_run_main(app.pool);
        if (perf_sample(&app) && app.settings.frame_meter) app.dirty = true;
        telemetry_tick(&app);
        tel_set_activity("script");
        if (app.script && !app.quit && !script_step(&app)) {
            if (!app.quit) app.quit = true;
        }
        app.now_ns = os_now_ns();
        tel_set_activity("capture");
        if (!app.script && session_update(&app)) app.data_dirty = true;
        bool due = app.data_dirty && app.now_ns - app.last_draw_ns >= 100000000u;
        tel_set_activity("frame");
        if (app.dirty || due) app_draw_frame(&app, NULL);
    }

    int status = app.exit_status;
    session_close(&app);
    telemetry_shutdown(&app);
    // Names still being looked up: their answers are taken and dropped.
    pool_wait_idle(app.pool);
    pool_run_main(app.pool);
    pool_free(app.pool);
    script_free(app.script);
    free((void *)app.country_bytes.ptr);
    free((void *)app.asn_bytes.ptr);
    array_free(&app.hits);
    array_free(&app.rows);
    array_free(&app.top_hosts);
    array_free(&app.top_services);
    free_fonts(&app);
    gfx_free(app.renderer);
    window_close(app.window);
    return status;
}
