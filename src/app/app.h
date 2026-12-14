// app: the Nex executable. Shared declarations for its source files.
//
//   main.c          start-up, the event loop, input routing, the arguments
//   ui.c            the theme, the fonts, text, and the widgets every view is drawn with
//   icons.c         the interface's icons: icons/*.svg, embedded at build time
//   icon.c          Nex's logo, drawn by code
//   about.c         the About panel
//   panels.c        the window's frame: the sidebar, the tab bar, the status bar, the
//                   thumbnail mode
//   start.c         the start page: an adapter, a capture file or the demo, and the filter
//   overview.c      the Overview tab: the chart, the totals, the busiest hosts and services
//   inspect.c       the Inspect tab: the connections, sorted and searched, one in detail
//   notices.c       the Notifications tab
//   settings_view.c the Settings tab
//   actions.c       named actions, their keys, the menu bar
//   session.c       a capture: its engine and traffic, names and places of hosts, exports
//   script.c        scripted input and checks (--script), what a script can ask (queries)
//   perf.c          the status bar's meters (CPU, RAM, frames) and the performance panel
//   telemetry.c     the Input button and the telemetry panel: metrics, events, reports
//
// The interface is immediate-mode, as Wye's is: each frame lays everything out and draws it,
// and registers the rectangles that react to the mouse (Hit). Nothing is kept between frames
// but the state below.
#ifndef NEX_APP_H
#define NEX_APP_H

#include "base/array.h"
#include "base/base.h"
#include "base/geom.h"
#include "base/pool.h"
#include "gfx/font.h"
#include "gfx/gfx.h"
#include "look/theme.h"
#include "net/mmdb.h"
#include "platform/capture.h"
#include "platform/window.h"
#include "telemetry/telemetry.h"
#include "traffic/engine.h"
#include "traffic/settings.h"
#include "traffic/traffic.h"

// One Color per name in THEME_COLORS.
typedef struct Theme {
#define X(name) Color name;
    THEME_COLORS(X)
#undef X
} Theme;
extern Theme g_theme;

typedef enum Page { PAGE_START, PAGE_CAPTURE } Page;
typedef enum TabId { TAB_OVERVIEW, TAB_INSPECT, TAB_NOTICES, TAB_SETTINGS, TAB_COUNT } TabId;
const char *tab_name(TabId tab);

// What a click on a rectangle does: an action by name (actions.c), with an argument.
typedef struct Hit {
    RectF rect;
    const char *action;
    i64 arg;
    const char *tip; // shown under the pointer after a moment; NULL for none
    u8 cursor;       // MouseCursor
} Hit;

// A line of text being edited: the filter, the search, a path, a number.
typedef struct Field {
    char text[512];
    u32 len;
    u32 cursor;     // byte offset
    const char *id; // which field this is, for focus and for scripts
} Field;

// Interface icons, in the order of k_ui_icons in icons.c.
typedef enum UiIcon {
    ICON_SIDEBAR,
    ICON_SEARCH,
    ICON_BOLT,
    ICON_ERROR,
    ICON_WARNING,
    ICON_CHECK,
    ICON_BUG,
    ICON_PEOPLE,
    ICON_SPARK,
    ICON_DATABASE,
    ICON_ZEN,
    ICON_SETTINGS,
    ICON_SERVER,
    ICON_LOCK,
    ICON_KEY,
    ICON_TERMINAL,
    ICON_ARCHIVE,
    ICON_FILE,
    ICON_FIT,
    ICON_ADAPTER,
    ICON_STAR,
    ICON_RECORD,
    ICON_BELL,
    ICON_CHART,
    ICON_LIST,
    ICON_CLOSE,
    ICON_COUNT
} UiIcon;

// The performance meters of the status bar (perf.c), as Wye's: each frame's time, the time from
// an input to the frame that shows it, and what the process uses, sampled twice a second.
#define METER_SAMPLES 120 // frames
#define INPUT_SAMPLES 64  // inputs, for the 95th percentile
#define USAGE_SAMPLES 60  // half seconds, in the status bar
#define USAGE_HISTORY 240 // half seconds, in the performance panel
#define FRAME_BUDGET_MS 8.0f

typedef struct Perf {
    f32 frame_ms[METER_SAMPLES]; // time spent producing each frame
    u32 frame_head, frame_count;
    f32 shown_ms, shown_fps; // refreshed twice a second
    u64 period_ns;           // when they were
    u32 period_frames;
    f32 period_work_ms, period_max_ms;
    u64 input_ns; // when the input not yet shown arrived; 0 for none
    f32 input_ms[INPUT_SAMPLES];
    u32 input_head, input_count;
    f32 input_p95;
    // Twice a second: processor (percent of one core), memory (MB), frames, frame times.
    f32 cpu[USAGE_HISTORY], memory[USAGE_HISTORY], fps[USAGE_HISTORY], frame[USAGE_HISTORY];
    f32 input[USAGE_HISTORY];
    u32 usage_head, usage_count;
    u64 usage_ns, usage_cpu_ns;
    bool open; // the performance panel
} Perf;

// The telemetry panel's state (telemetry.c); what is measured lives in src/telemetry.
typedef struct Telemetry {
    bool open;
    RectF rect;   // of the last frame
    u8 page;      // Metrics, Events, Reports
    u8 sel_group; // the series shown in the chart, by name: the list is sorted again
    char sel_name[TEL_NAME_MAX];
    f32 scroll; // rows of the page's list scrolled past
    f32 row_h;
    RectF list;
    // Refreshed at most twice a second, for the status bar: warnings and errors logged since
    // the panel was last open, and the 95th percentile of input to frame.
    u64 seen_uptime, problem_uptime;
    u32 unseen;
    f64 input_p95;
    u64 checked_generation, checked_ns, usage_ns;
    u64 input_ns; // the first input not yet answered by a frame, from tel_now
    u32 hang_ms;
    TelReport previous[4]; // sessions that did not end cleanly, found at start
    u32 previous_count;
} Telemetry;

typedef struct Options {
    bool hidden;
    const char *script;
    bool demo;
    const char *file;
    const char *device;
    const char *filter;
    int width, height;
} Options;

typedef struct Script Script;

typedef struct Session {
    Engine *engine;
    EngineOptions options;
    Traffic traffic;
    EngineBatch batch;
    bool active;     // a capture is open (running, finished or failed)
    u64 started_ns;  // wall clock
    u64 ended_ns;    // when it stopped or finished; 0 while it runs
    char title[160]; // "en0", "sample.pcap", "Demo"
    u32 generation;  // moves with each capture, so late DNS answers are dropped
    u32 dns_in_flight;
    usize dns_cursor;      // hosts before it were asked for already
    u64 notices_seen;      // notices_total when the Notifications tab was last looked at
    u64 notices_announced; // notices_total when the last ones were announced
    EngineStatus status;
    char record_path[512];
    bool record_pending; // asked for: the capture thread has not started it yet
    bool last_second_closed;
} Session;

typedef struct App {
    Options opt;
    Window *window;
    Renderer *renderer;
    ThreadPool *pool;
    FontSet *fonts; // the interface's font, which owns the atlas
    FontSet *small; // smaller text: the status bar, captions
    FontSet *mono;  // addresses and numbers in tables
    FontSet *big;   // the figures of the overview's cards
    FontSet *title; // headings
    int fb_w, fb_h;
    f32 scale;
    bool dirty, quit;
    bool data_dirty; // the traffic changed: drawn again at most ten times a second
    u64 now_ns;      // the monotonic clock of this frame
    u64 last_draw_ns;
    // The wall clock the traffic is ticked with. A script holds it still and moves it.
    bool fixed_clock;
    u64 clock_ns;

    Settings settings;
    bool settings_broken; // settings.json did not parse: it is not written over
    ThemeSpec theme;
    bool system_dark;

    Page page;
    TabId tab;
    bool thumbnail;

    // The start page.
    CaptureDevice devices[32];
    u32 device_count;
    i32 device_sel; // in devices; -1 for none
    Field filter;
    char filter_error[200];
    char start_error[300];
    bool record_next; // the next capture is recorded to a pcap file

    Session session;
    Mmdb country_db, asn_db;
    Str country_bytes, asn_bytes; // the files' contents, malloc'd
    char geo_error[300];
    u32 blacklist_count;

    // Overview.
    U32Array top_hosts, top_services;

    // Inspect.
    ConnQuery query;
    Field search;
    U32Array rows;
    u64 rows_revision; // the traffic revision rows were made for
    f32 rows_scroll;   // pixels
    i64 selected;      // a connection's index, -1 for none
    RectF rows_rect;
    u8 detail_page;  // 0: the flow of the chosen connection, 1: its conversation, 2: its details
    u64 flow_pick;   // the packet of the flow shown in bytes: its log number + 1; 0 for none
    bool conv_hex;   // the conversation in hexadecimal rather than as text
    f32 conv_scroll; // pixels down the conversation
    RectF conv_rect;
    f32 flow_scroll; // pixels down the list of its packets
    u64 flow_hold;   // the log's count when the list was held still by scrolling; 0: live
    RectF flow_rect;

    // Settings.
    f32 settings_scroll;
    Field country_field, asn_field, blacklist_field, export_field, packets_field, bytes_field;

    // Notifications.
    f32 notices_scroll;

    // Input.
    Array(Hit) hits;
    f32 mouse_x, mouse_y;
    bool mouse_down;
    i32 hover; // in hits, -1 for none
    u64 hover_since_ns;
    Field *focus;
    u64 caret_ns; // when the caret was last moved: it shows steadily for a moment

    char status[256];
    u64 status_until_ns;

    bool about_open;
    int about_button;

    Perf perf;
    Telemetry tel;

    Script *script;
    int exit_status;
} App;

// --- ui.c -----------------------------------------------------------------------------------

void theme_apply(App *app);
Color color_mix(Color a, Color b, f32 t);
f32 px(const App *app, f32 points);
f32 draw_text(App *app, FontSet *fonts, Str text, f32 x, f32 baseline, Color color, f32 clip_left,
              f32 clip_right);
f32 draw_text_bold(App *app, FontSet *fonts, Str text, f32 x, f32 baseline, Color color,
                   f32 clip_left, f32 clip_right);
f32 text_width(FontSet *fonts, Str text);
// The width of a digit: a column of a monospaced font.
f32 digit_width_of(FontSet *fonts);
// The text as it fits in `room`, cut at a character and ended with an ellipsis.
Str text_fit(Arena *arena, FontSet *fonts, Str text, f32 room);
// Text in a box: left, centred (align 1) or right (align 2), vertically centred.
void draw_label(App *app, FontSet *fonts, Str text, RectF box, int align, Color color);
void draw_labelf(App *app, FontSet *fonts, RectF box, int align, Color color, const char *fmt, ...)
    NEX_PRINTF(6, 7);
// Registers a rectangle the mouse acts on; returns whether the pointer is over it.
bool hit_add(App *app, RectF rect, const char *action, i64 arg, const char *tip);
bool hovered(const App *app, RectF rect);
// A button: text (and an icon) in a rounded box. `on` draws it as chosen.
void button(App *app, RectF box, Str text, UiIcon icon, bool on, const char *action, i64 arg,
            const char *tip);
// The width a button needs for its text and icon.
f32 button_width(App *app, Str text, bool icon);
// A switch with its label on the left.
void toggle(App *app, RectF row, Str label, bool on, const char *action, i64 arg);
// A field: its text, the caret when it has the focus, the placeholder when empty.
void field_draw(App *app, RectF box, Field *f, Str placeholder, bool error);
void field_set(Field *f, Str text);
Str field_str(const Field *f);
// Keys and text for the focused field; true when the event was the field's.
bool field_event(App *app, Field *f, const Event *ev);
void focus_field(App *app, Field *f);
// A section's heading, in small capitals; returns the y under it.
f32 section_title(App *app, f32 x, f32 y, f32 w, const char *title);
// A rounded card behind a part of a view.
void card(App *app, RectF box);
// A thin scroll bar for a list of `content` pixels shown in `view` from `scroll`.
void scrollbar(App *app, RectF view, f32 content, f32 scroll);
f32 clamp_scroll(f32 scroll, f32 content, f32 view);
void app_set_status(App *app, const char *fmt, ...) NEX_PRINTF(2, 3);
// --- telemetry.c ----------------------------------------------------------------------------

void telemetry_configure(App *app);
void telemetry_shutdown(App *app);
void telemetry_input(App *app);
void telemetry_frame(App *app, f32 work_ms);
// Twice a second at most: the status bar's numbers, the gauges of the meters.
void telemetry_tick(App *app);
// The Input (or Telemetry) button of the status bar; returns its left edge.
f32 telemetry_status_item(App *app, f32 right, f32 top, f32 h);
void telemetry_draw(App *app);
bool telemetry_scroll(App *app, f32 x, f32 y, f32 dy);
void telemetry_set_open(App *app, bool open);
void telemetry_page(App *app, i64 page);
void telemetry_choose(App *app, i64 index);
void telemetry_reveal_report(App *app, i64 index);
void telemetry_export(App *app);
void telemetry_clear(App *app);

// --- perf.c ---------------------------------------------------------------------------------

// An input arrived: the next frame shows it, and its time counts as the input's latency.
void perf_input(App *app);
// A frame was drawn in work_ms.
void perf_frame(App *app, f32 work_ms);
// Samples the process twice a second; returns whether it did (the status bar changed).
bool perf_sample(App *app);
// The meters at the right of the status bar, right-aligned at `right`; returns their left edge.
f32 perf_status_draw(App *app, f32 right, f32 top, f32 h);
// The panel above the status bar, its charts over the last two minutes.
void perf_panel_draw(App *app);

// --- icons.c, icon.c ------------------------------------------------------------------------

void icon_draw(App *app, UiIcon icon, RectF box, Color color);
void icon_draw_size(App *app, UiIcon icon, f32 x, f32 y, f32 size, Color color);
void icon_render(u8 *rgba, int size);
bool icon_write_png(const char *path, const u8 *rgba, int width, int height);

// --- about.c --------------------------------------------------------------------------------

void about_version(char *out, usize cap);
void about_draw(App *app);
bool about_event(App *app, const Event *ev);

// --- panels.c and the views -----------------------------------------------------------------

typedef struct Frame {
    RectF sidebar, tabs, content, status;
} Frame;
Frame panels_layout(App *app);
void panels_draw(App *app);
void start_draw(App *app, RectF box);
// The filters the start page offers as examples; NULL past the last.
const char *filter_example(u32 index);
void overview_draw(App *app, RectF box);
void chart_draw(App *app, RectF box, bool compact);
// Bars in above an axis and out below it, n slots right-aligned (the newest at the right),
// scaled to the largest, in bytes or packets a second.
void bars_draw(App *app, RectF plot, const u64 *in, const u64 *out, u32 n, bool packets);
void inspect_draw(App *app, RectF box);
void inspect_refresh(App *app);
void notices_draw(App *app, RectF box);
void settings_draw(App *app, RectF box);
// The text of a notice, for its row and for the system's notification.
void notice_text(App *app, const Notice *n, char *out, usize cap);

// --- actions.c ------------------------------------------------------------------------------

// Runs an action by name ("start-demo", "tab:inspect"...). False when there is none.
bool app_run_action(App *app, const char *name, i64 arg);
bool app_key(App *app, const Event *ev);
void app_install_menus(App *app);
// Every action's name, for scripts and the documentation; NULL past the last.
const char *action_name(u32 index);

// --- session.c ------------------------------------------------------------------------------

bool session_start(App *app, SourceKind kind, const char *name);
void session_stop(App *app);
void session_close(App *app);
// Takes what the engine captured; true when the traffic changed.
bool session_update(App *app);
u64 session_wall_ns(const App *app);
bool session_running(const App *app);
void session_load_geo(App *app);
void session_load_blacklist(App *app);
void session_apply_settings(App *app);
bool session_export_csv(App *app, char *path, usize cap);
// A file for an export in the export folder: nex-<what>-<date>-<time>.<ext>.
void export_path(App *app, const char *what, const char *ext, char *out, usize cap);
void session_toggle_favorite(App *app, IpAddr addr);
void devices_refresh(App *app);
void settings_save(App *app);
// A host's name as the views show it: its domain, else its address.
void host_label(const Host *h, char *out, usize cap);

// --- script.c -------------------------------------------------------------------------------

Script *script_open(App *app, const char *path);
// Runs commands until one waits for something; false when the script has ended.
bool script_step(App *app);
bool script_active(const App *app);
void script_free(Script *s);
// What the application holds, by name, for checks: "rows", "tab", "packets"...
bool app_query(App *app, const char *name, char *out, usize cap);
void save_screenshot(App *app, const char *path);

#endif
