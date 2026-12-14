// traffic/settings: what a person chooses, kept in settings.json in the configuration folder
// ($NEX_CONFIG_DIR, else $XDG_CONFIG_HOME/nex, else ~/.config/nex). Every key is optional;
// a value out of range is clamped, an unknown key is ignored, and a file that does not parse
// leaves the settings as they were. documentation/settings.example.jsonc lists every key.
#ifndef NEX_SETTINGS_H
#define NEX_SETTINGS_H

#include "base/arena.h"
#include "base/array.h"
#include "base/str.h"
#include "net/addr.h"

#define SETTINGS_PATH_MAX 512
#define SETTINGS_FAVORITES 64

typedef struct Settings {
    char theme[64]; // a built-in theme's name, or "system": nex-dark or nex-light as the system is
    f32 font_size;  // points, 9..24
    bool sidebar;
    bool frame_meter; // the frame time and rate in the status bar

    char device[64];  // the adapter chosen last; "" for the system's default
    char filter[512]; // the last capture filter
    bool promiscuous; // frames for other machines too
    u32 snaplen;      // bytes kept of each frame recorded, 64..262144
    // What packets carry, kept in memory while the capture is open:
    u32 payload_bytes; // the first bytes of each packet's payload, 0..1024; 0 keeps none
    bool dissect;      // DNS, HTTP, TLS and QUIC read: names, requests, server names
    bool streams;      // TCP conversations put back together, UDP datagrams in order
    u32 stream_kb;     // kept of each direction of a conversation, 16..16384
    u32 streams_mb;    // kept of all conversations together, 8..2048

    bool notify_packets;
    u64 packets_per_s;
    bool notify_bytes;
    u64 bytes_per_s;
    bool notify_favorites;
    bool notify_blacklisted;
    bool notify_sound;  // the system's alert sound with each notice
    bool notify_system; // a notification of the system, when the window is not in front

    bool reverse_dns;
    char country_db[SETTINGS_PATH_MAX]; // MaxMind DB files; "" for none
    char asn_db[SETTINGS_PATH_MAX];
    char blacklist[SETTINGS_PATH_MAX]; // a file of addresses and prefixes

    u32 chart_seconds;  // 30..3600
    bool chart_packets; // the chart counts packets instead of bytes

    char export_dir[SETTINGS_PATH_MAX]; // where reports and recordings go; "" for Downloads
    char favorites[SETTINGS_FAVORITES][IP_TEXT_MAX];
    u32 favorite_count;

    // What Nex measures about itself; nothing leaves the machine.
    bool telemetry_metrics;     // latencies, counts and gauges, in memory for the session
    bool telemetry_diagnostics; // the event log, and crash and hang reports on disk
    u32 hang_ms;                // the main thread busy this long is a hang; 0 for no reports
} Settings;

void settings_default(Settings *s);
// Applies a settings file on top of *s. False with the reason (line and column) when it does
// not parse; *s is then unchanged.
bool settings_parse(Settings *s, Str json, Arena *arena, Str *error);
// The settings as a file a person can read and edit.
void settings_write(const Settings *s, ByteBuf *out);
bool settings_equal(const Settings *a, const Settings *b);

// The configuration folder, and a file in it.
void settings_dir(char *out, usize cap);
void settings_path(char *out, usize cap);

#endif
