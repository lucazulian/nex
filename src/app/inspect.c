// The Inspect tab: every connection in a table that sorts by a click on its column and narrows
// to what the search finds (an address, a port, a service, a name, a country, an
// organisation), to one protocol, or to the favorites; and the one chosen, in detail beside it.
#include "app/app.h"

#include "net/dissect.h"

#include <math.h>
#include <stdio.h>

typedef struct Column {
    const char *title;
    f32 width; // points; 0 grows
    i32 sort;  // ConnSort, -1 when the column does not sort
    int align; // 0 left, 2 right
} Column;

enum {
    COL_STAR,
    COL_PROTO,
    COL_LOCAL,
    COL_REMOTE,
    COL_SERVICE,
    COL_HOST,
    COL_COUNTRY,
    COL_PACKETS,
    COL_BYTES,
    COL_LAST,
    COL_COUNT
};

static const Column k_columns[COL_COUNT] = {
    {"", 24, -1, 0},
    {"Proto", 54, -1, 0},
    {"Local", 200, -1, 0},
    {"Remote", 240, SORT_REMOTE, 0},
    {"Service", 104, SORT_SERVICE, 0},
    {"Host", 0, -1, 0},
    {"", 34, -1, 0},
    {"Packets", 74, SORT_PACKETS, 2},
    {"Bytes", 84, SORT_BYTES, 2},
    {"Last seen", 82, SORT_RECENT, 2},
};

static const struct {
    const char *name;
    u8 protocol;
} k_protocols[] = {{"All", PROTO_OTHER},
                   {"TCP", PROTO_TCP},
                   {"UDP", PROTO_UDP},
                   {"ICMP", PROTO_ICMP},
                   {"ARP", PROTO_ARP}};

void inspect_refresh(App *app) {
    Traffic *t = &app->session.traffic;
    app->query.search = field_str(&app->search);
    traffic_query(t, &app->query, &app->rows);
    app->rows_revision = t->revision;
}

static void addr_port(IpAddr ip, u16 port, char *out, usize cap) {
    char a[IP_TEXT_MAX];
    ip_format(ip, a, sizeof a);
    if (!port)
        snprintf(out, cap, "%s", a);
    else if (ip.family == 6)
        snprintf(out, cap, "[%s]:%u", a, port);
    else
        snprintf(out, cap, "%s:%u", a, port);
}

static void detail_line(App *app, f32 x, f32 *y, f32 w, const char *label, const char *value,
                        FontSet *font) {
    f32 lw = px(app, 96), rh = px(app, 22);
    draw_label(app, app->small, str_from_cstr(label), (RectF){x, *y, lw, rh}, 0, g_theme.dim);
    draw_label(app, font, str_from_cstr(value), (RectF){x + lw, *y, w - lw, rh}, 0, g_theme.text);
    *y += rh;
}

#define FLOW_MAX 500
#define FLOW_SECONDS 60

// What a logged packet says beyond its size: its TCP flags, ICMP type, ARP operation.
static void packet_note(const Traffic *t, const Connection *c, const LoggedPacket *lp, char *out,
                        usize cap) {
    out[0] = 0;
    // What a dissector read in it comes first: that is what it says.
    const PacketNote *dn = traffic_packet_note(t, lp);
    if (dn) {
        snprintf(out, cap, "%s", dn->text);
        return;
    }
    if (c->protocol == PROTO_TCP) {
        static const char *const flags[] = {"FIN", "SYN", "RST", "PSH", "ACK", "URG"};
        usize n = 0;
        for (int i = 0; i < 6 && n < cap; i++)
            if (lp->tcp_flags & (1 << i))
                n += (usize)snprintf(out + n, cap - n, "%s%s", n ? " " : "", flags[i]);
    } else if (c->protocol == PROTO_ICMP) {
        snprintf(out, cap, "type %u", lp->icmp_type);
    } else if (c->protocol == PROTO_ARP) {
        snprintf(out, cap, "%s", lp->arp_op == ARP_REPLY ? "reply" : "request");
    }
    if (c->protocol == PROTO_TCP || c->protocol == PROTO_UDP) {
        usize n = strlen(out);
        if (lp->payload_len)
            snprintf(out + n, cap - n, "%s%u B data", n ? "  " : "", lp->payload_len);
    }
}

// A hex dump of bytes: an offset, then `per` bytes in hexadecimal, then the same as text.
static void hex_line(char *out, usize cap, usize offset, const u8 *b, usize n, usize per) {
    usize k = (usize)snprintf(out, cap, "%04zx  ", offset);
    for (usize i = 0; i < per && k + 4 < cap; i++) {
        if (i < n)
            k += (usize)snprintf(out + k, cap - k, "%02x ", b[i]);
        else
            k += (usize)snprintf(out + k, cap - k, "   ");
        if (i == 7 && per > 8 && k + 2 < cap) out[k++] = ' ';
    }
    if (k + 2 < cap) out[k++] = ' ';
    for (usize i = 0; i < n && k + 1 < cap; i++)
        out[k++] = b[i] >= 0x20 && b[i] < 0x7f ? (char)b[i] : '.';
    out[MIN(k, cap - 1)] = 0;
}

// How many bytes a hex line holds in `w` pixels: 16, else 8, else 4.
static usize hex_per_line(App *app, f32 w) {
    f32 cw = digit_width_of(app->mono);
    for (usize per = 16; per >= 4; per /= 2)
        if ((f32)(6 + per * 3 + 2 + per + 1) * cw <= w) return per;
    return 4;
}

// The packet picked in the flow: what it is, then its bytes.
static void bytes_draw(App *app, RectF box, const Connection *c, const LoggedPacket *lp) {
    Traffic *t = &app->session.traffic;
    Renderer *r = app->renderer;
    gfx_rect(r, (RectF){box.x, box.y - px(app, 6), box.w, MAX(1, px(app, 1))},
             g_theme.panel_border);
    f32 y = section_title(app, box.x, box.y, box.w, "PACKET");
    char line[200], when[32];
    format_clock_ms(lp->ts_ns, when, sizeof when);
    snprintf(line, sizeof line, "%s · %s · %u bytes on the wire, %u of data", when,
             lp->dir == DIR_IN ? "in" : "out", lp->wire_len, lp->payload_len);
    if (c->protocol == PROTO_TCP) {
        usize k = strlen(line);
        snprintf(line + k, sizeof line - k, " · seq %u", lp->tcp_seq);
    }
    FontMetrics sm = fontset_metrics(app->small);
    draw_label(app, app->small, str_from_cstr(line), (RectF){box.x, y, box.w, sm.line_height}, 0,
               g_theme.dim);
    y += sm.line_height + px(app, 4);
    const PacketNote *dn = traffic_packet_note(t, lp);
    if (dn) {
        draw_label(app, app->small, str_from_cstr(dn->text),
                   (RectF){box.x, y, box.w, sm.line_height}, 0, g_theme.text);
        y += sm.line_height + px(app, 4);
    }
    Str bytes = traffic_packet_bytes(t, lp);
    if (!bytes.len) {
        const char *why = !lp->payload_len ? "It carries no data."
                          : !app->settings.payload_bytes
                              ? "No bytes are kept: capture.payload_bytes is 0."
                              : "Its bytes have left the log.";
        draw_label(app, app->small, str_from_cstr(why), (RectF){box.x, y, box.w, sm.line_height}, 0,
                   g_theme.faint);
        return;
    }
    FontMetrics mm = fontset_metrics(app->mono);
    usize per = hex_per_line(app, box.w);
    RectF clip = {box.x, y, box.w, box.y + box.h - y};
    gfx_clip(r, &clip);
    for (usize at = 0; at < bytes.len && y < box.y + box.h; at += per) {
        hex_line(line, sizeof line, at, (const u8 *)bytes.ptr + at, MIN(per, bytes.len - at), per);
        draw_text(app, app->mono, str_from_cstr(line), box.x, y + mm.baseline, g_theme.text, box.x,
                  box.x + box.w);
        y += mm.line_height;
    }
    if (bytes.len < lp->payload_len) {
        snprintf(line, sizeof line, "the first %zu of %u bytes", bytes.len, lp->payload_len);
        draw_label(app, app->small, str_from_cstr(line), (RectF){box.x, y, box.w, sm.line_height},
                   0, g_theme.faint);
    }
    gfx_clip(r, NULL);
}

// The conversation as lines: a header for each chunk, then its bytes as text (lines cut at
// their newlines and at the width) or as a hex dump. Measured on every frame, drawn only where
// it shows.
typedef struct ConvLine {
    u8 kind; // 0 a chunk's header, 1 text, 2 a gap or a note
    u8 dir;
    u32 chunk, at, len;
} ConvLine;

static void conversation_draw(App *app, RectF box, const Connection *c) {
    Renderer *r = app->renderer;
    f32 x = box.x, w = box.w, y = box.y;
    // Text or hex, at the right of the title.
    f32 ty = section_title(app, x, y, w, "CONVERSATION");
    static const char *const modes[] = {"Text", "Hex"};
    f32 bx = x + w;
    for (int i = 1; i >= 0; i--) {
        Str label = str_from_cstr(modes[i]);
        f32 bw = text_width(app->small, label) + px(app, 14);
        bx -= bw + px(app, 4);
        RectF b = {bx, y - px(app, 4), bw, px(app, 20)};
        bool on = app->conv_hex == (i == 1);
        bool over = hit_add(app, b, "conversation-hex", i, NULL);
        gfx_rect_styled(r, b,
                        on     ? g_theme.selection
                        : over ? g_theme.hover
                               : g_theme.control,
                        px(app, 4), 0, g_theme.control);
        draw_label(app, app->small, label, b, 1, on ? g_theme.text : g_theme.dim);
    }
    y = ty;
    FontMetrics sm = fontset_metrics(app->small);
    const Stream *s = c->stream;
    if (!s || !s->chunks.len) {
        const char *why = !app->settings.streams
                              ? "Conversations are not kept: capture.streams is off."
                          : c->protocol != PROTO_TCP && c->protocol != PROTO_UDP
                              ? "Only TCP and UDP carry a conversation."
                              : "Nothing carried yet.";
        draw_label(app, app->small, str_from_cstr(why), (RectF){x, y, w, sm.line_height}, 0,
                   g_theme.faint);
        return;
    }
    char line[256];
    snprintf(line, sizeof line, "out %llu bytes, in %llu bytes%s%s",
             (unsigned long long)s->side[DIR_OUT].seen, (unsigned long long)s->side[DIR_IN].seen,
             s->gaps ? ", with gaps" : "",
             s->side[0].cut || s->side[1].cut ? ", not all kept" : "");
    draw_label(app, app->small, str_from_cstr(line), (RectF){x, y, w, sm.line_height}, 0,
               g_theme.dim);
    y += sm.line_height + px(app, 6);
    RectF view = {x, y, w, box.y + box.h - y};
    app->conv_rect = view;
    FontMetrics mm = fontset_metrics(app->mono);
    f32 lh = mm.line_height, cw = digit_width_of(app->mono);
    usize cols = (usize)MAX(8, floorf((w - px(app, 8)) / cw));
    usize per = hex_per_line(app, w - px(app, 8));
    // Lay the lines out; the arena holds them for this frame.
    ArenaMark scratch = scratch_begin(NULL);
    Array(ConvLine) lines = {0};
    for (u32 ci = 0; ci < s->chunks.len; ci++) {
        const StreamChunk *ch = &s->chunks.items[ci];
        ConvLine head = {.kind = 0, .dir = ch->dir, .chunk = ci};
        array_push(&lines, head);
        if (ch->gap) continue;
        const u8 *b = s->data.items + ch->at;
        if (app->conv_hex) {
            for (u32 at = 0; at < ch->len; at += (u32)per) {
                ConvLine l = {.kind = 1,
                              .dir = ch->dir,
                              .chunk = ci,
                              .at = at,
                              .len = (u32)MIN(per, (usize)(ch->len - at))};
                array_push(&lines, l);
            }
            continue;
        }
        u32 start = 0;
        for (u32 i = 0; i <= ch->len; i++) {
            bool end = i == ch->len || b[i] == '\n' || i - start == cols;
            if (!end) continue;
            if (i > start || (i < ch->len && b[i] == '\n')) {
                ConvLine l = {
                    .kind = 1, .dir = ch->dir, .chunk = ci, .at = start, .len = i - start};
                array_push(&lines, l);
            }
            start = i < ch->len && b[i] == '\n' ? i + 1 : i;
        }
    }
    f32 content = (f32)lines.len * lh + lh;
    app->conv_scroll = clamp_scroll(app->conv_scroll, content, view.h);
    gfx_clip(r, &view);
    for (usize k = (usize)(app->conv_scroll / lh); k < lines.len; k++) {
        f32 ly = view.y + (f32)k * lh - app->conv_scroll;
        if (ly > view.y + view.h) break;
        const ConvLine *l = &lines.items[k];
        const StreamChunk *ch = &s->chunks.items[l->chunk];
        Color ink = l->dir == DIR_OUT ? g_theme.chart_out : g_theme.chart_in;
        if (l->kind == 0) {
            char when[32];
            format_clock_ms(ch->ts_ns, when, sizeof when);
            if (ch->gap)
                snprintf(line, sizeof line, "%s %s · %u bytes never seen",
                         l->dir == DIR_OUT ? "↑" : "↓", when, ch->len);
            else
                snprintf(line, sizeof line, "%s %s · %s · %u bytes", l->dir == DIR_OUT ? "↑" : "↓",
                         when, l->dir == DIR_OUT ? "sent" : "received", ch->len);
            gfx_rect(r, (RectF){x, ly + px(app, 2), px(app, 3), lh - px(app, 4)}, ink);
            draw_text(app, app->small, str_from_cstr(line), x + px(app, 8), ly + mm.baseline,
                      ch->gap ? g_theme.warn : ink, x, x + w);
            continue;
        }
        const u8 *b = s->data.items + ch->at + l->at;
        if (app->conv_hex) {
            hex_line(line, sizeof line, l->at, b, l->len, per);
        } else {
            usize n = 0;
            for (u32 i = 0; i < l->len && n + 1 < sizeof line; i++) {
                if (b[i] == '\r') continue; // a line's CR, before its LF: not a character
                line[n++] = b[i] >= 0x20 && b[i] < 0x7f ? (char)b[i] : b[i] == '\t' ? ' ' : '.';
            }
            line[n] = 0;
        }
        draw_text(app, app->mono, str_from_cstr(line), x + px(app, 8), ly + mm.baseline,
                  g_theme.text, x, x + w);
    }
    // Past the end: what was not kept.
    f32 ly = view.y + (f32)lines.len * lh - app->conv_scroll;
    if ((s->side[0].cut || s->side[1].cut) && ly < view.y + view.h) {
        snprintf(line, sizeof line, "… only the first %u KB of each direction are kept",
                 s->limit / 1024);
        draw_text(app, app->small, str_from_cstr(line), x + px(app, 8), ly + mm.baseline,
                  g_theme.faint, x, x + w);
    }
    gfx_clip(r, NULL);
    scrollbar(app, view, content, app->conv_scroll);
    array_free(&lines);
    scratch_end(scratch);
}

// The chosen connection's flow: its last minute, then its packets, newest first. The list
// follows the traffic until it is scrolled, which holds it still; back at the top, or with
// Live, it follows again.
static void flow_draw(App *app, RectF box, const Connection *c) {
    Traffic *t = &app->session.traffic;
    Renderer *r = app->renderer;
    u32 ci = (u32)(c - t->conns.items);
    f32 x = box.x, w = box.w, y = box.y;
    // The last minute, the second under way left out while the capture runs.
    u64 now_s = session_running(app) ? session_wall_ns(app) / 1000000000u - 1 : t->current_s;
    ConnSecond secs[FLOW_SECONDS];
    traffic_conn_series(t, ci, now_s, FLOW_SECONDS, secs);
    u64 in[FLOW_SECONDS], out[FLOW_SECONDS];
    bool packets = app->settings.chart_packets;
    for (u32 i = 0; i < FLOW_SECONDS; i++) {
        in[i] = packets ? secs[i].packets[DIR_IN] : secs[i].bytes[DIR_IN];
        out[i] = packets ? secs[i].packets[DIR_OUT] : secs[i].bytes[DIR_OUT];
    }
    f32 ny = section_title(app, x, y, w, "LAST MINUTE");
    char rate[64], value[32];
    if (packets)
        format_count(in[FLOW_SECONDS - 1] + out[FLOW_SECONDS - 1], value, sizeof value);
    else
        format_bytes(in[FLOW_SECONDS - 1] + out[FLOW_SECONDS - 1], value, sizeof value);
    snprintf(rate, sizeof rate, "%s%s in the last second", value, packets ? " packets" : "");
    draw_label(app, app->small, str_from_cstr(rate), (RectF){x, y - px(app, 2), w, px(app, 18)}, 2,
               g_theme.dim);
    y = ny;
    f32 ch = MIN(px(app, 110), box.h * 0.3f);
    bars_draw(app, (RectF){x, y, w, ch}, in, out, FLOW_SECONDS, packets);
    y += ch + px(app, 16);

    // The packets.
    static LoggedPacket list[FLOW_MAX];
    u64 before = app->flow_hold ? app->flow_hold : t->log_count;
    bool complete;
    u32 n = traffic_conn_packets(t, ci, before, FLOW_MAX, list, &complete);
    f32 hy = section_title(app, x, y, w, "PACKETS");
    if (app->flow_hold) {
        Str live = S("Live");
        f32 lw = button_width(app, live, false);
        button(app, (RectF){x + w - lw, y - px(app, 5), lw, px(app, 22)}, live, ICON_COUNT, false,
               "flow-live", 0, "Follow the new packets again");
        draw_label(app, app->small, S("held"),
                   (RectF){x, y - px(app, 2), w - lw - px(app, 8), px(app, 18)}, 2, g_theme.warn);
    } else if (session_running(app)) {
        f32 d = px(app, 7);
        Str live = S("live");
        f32 tw = text_width(app->small, live);
        gfx_rect_styled(r, (RectF){x + w - tw - d - px(app, 6), y + px(app, 4), d, d}, g_theme.good,
                        d * 0.5f, 0, g_theme.good);
        draw_label(app, app->small, live, (RectF){x + w - tw, y - px(app, 2), tw + 1, px(app, 18)},
                   0, g_theme.good);
    }
    y = hy;
    f32 rh = px(app, 22);
    // The packet picked, if still listed: its bytes under the list.
    const LoggedPacket *picked = NULL;
    for (u32 i = 0; i < n && app->flow_pick; i++)
        if (list[i].seq + 1 == app->flow_pick) picked = &list[i];
    f32 bytes_h = picked ? MIN(px(app, 260), (box.y + box.h - y) * 0.5f) : 0;
    RectF view = {x, y, w, box.y + box.h - y - bytes_h};
    app->flow_rect = view;
    f32 content = (f32)n * rh + (complete ? 0 : rh);
    app->flow_scroll = clamp_scroll(app->flow_scroll, content, view.h);
    gfx_clip(r, &view);
    f32 tw = px(app, 96), aw = px(app, 18), sw = px(app, 64);
    for (u32 i = (u32)(app->flow_scroll / rh); i < n; i++) {
        f32 ry = view.y + (f32)i * rh - app->flow_scroll;
        if (ry > view.y + view.h) break;
        const LoggedPacket *lp = &list[i];
        RectF row = {x, ry, w, rh};
        bool chosen = app->flow_pick == lp->seq + 1;
        bool over = hit_add(app, row, "flow-pick", (i64)lp->seq, "Its bytes");
        if (chosen || over)
            gfx_rect_styled(r, row, chosen ? g_theme.selection : g_theme.hover, px(app, 3), 0,
                            g_theme.hover);
        else if (i % 2)
            gfx_rect(r, row, color_alpha(g_theme.hover, 0.5f));
        char when[32], size[32], note[180];
        format_clock_ms(lp->ts_ns, when, sizeof when);
        draw_label(app, app->mono, str_from_cstr(when), (RectF){x + px(app, 4), ry, tw, rh}, 0,
                   g_theme.dim);
        bool in_dir = lp->dir == DIR_IN;
        draw_label(app, app->fonts, in_dir ? S("↓") : S("↑"), (RectF){x + tw, ry, aw, rh}, 1,
                   in_dir ? g_theme.chart_in : g_theme.chart_out);
        format_bytes(lp->wire_len, size, sizeof size);
        draw_label(app, app->mono, str_from_cstr(size), (RectF){x + tw + aw, ry, sw, rh}, 2,
                   g_theme.text);
        packet_note(t, c, lp, note, sizeof note);
        f32 nx = x + tw + aw + sw + px(app, 10);
        draw_label(app, app->small, str_from_cstr(note), (RectF){nx, ry, x + w - nx, rh}, 0,
                   lp->noted ? g_theme.text : g_theme.dim);
    }
    if (!complete) {
        f32 ry = view.y + (f32)n * rh - app->flow_scroll;
        draw_label(app, app->small,
                   n == FLOW_MAX ? S("only the newest 500 are listed")
                                 : S("older packets have left the log"),
                   (RectF){x + px(app, 4), ry, w, rh}, 0, g_theme.faint);
    }
    gfx_clip(r, NULL);
    scrollbar(app, view, content, app->flow_scroll);
    if (!n)
        draw_label(app, app->fonts, S("No packets in the log."), (RectF){x, view.y, w, rh}, 0,
                   g_theme.faint);
    if (picked)
        bytes_draw(app, (RectF){x, view.y + view.h + px(app, 10), w, bytes_h - px(app, 10)}, c,
                   picked);
}

static void detail_draw(App *app, RectF box, const Connection *c) {
    Traffic *t = &app->session.traffic;
    const Host *h = &t->hosts.items[c->host];
    Renderer *r = app->renderer;
    gfx_rect(r, box, g_theme.panel);
    gfx_rect(r, (RectF){box.x, box.y, MAX(1, px(app, 1)), box.h}, g_theme.panel_border);
    f32 x = box.x + px(app, 16), w = box.w - px(app, 32), y = box.y + px(app, 14);
    char name[160], buf[200], a[32], b[32];
    host_label(h, name, sizeof name);
    FontMetrics tm = fontset_metrics(app->title);
    draw_label(app, app->title, str_from_cstr(name), (RectF){x, y, w - px(app, 28), tm.line_height},
               0, g_theme.text);
    button(app, (RectF){box.x + box.w - px(app, 36), y, px(app, 26), px(app, 26)}, S(""),
           ICON_CLOSE, false, "close-detail", 0, "Close (Esc)");
    y += tm.line_height + px(app, 10);
    // Two pages: the flow of its packets, and what is known of it.
    static const char *const pages[] = {"Flow", "Conversation", "Details"};
    f32 sw = (w - px(app, 4)) / 3, sh = px(app, 26);
    gfx_rect_styled(r, (RectF){x, y, w, sh}, g_theme.control, px(app, 6), 0, g_theme.control);
    for (int i = 0; i < 3; i++) {
        RectF seg = {x + px(app, 2) + (f32)i * sw, y + px(app, 2), sw, sh - px(app, 4)};
        bool on = app->detail_page == i;
        bool over = hit_add(app, seg, "detail-page", i, NULL);
        if (on || over)
            gfx_rect_styled(r, seg, on ? g_theme.background : g_theme.hover, px(app, 5), 0,
                            g_theme.hover);
        draw_label(app, app->fonts, str_from_cstr(pages[i]), seg, 1,
                   on ? g_theme.text : g_theme.dim);
    }
    y += sh + px(app, 14);
    if (app->detail_page == 0) {
        flow_draw(app, (RectF){x, y, w, box.y + box.h - y - px(app, 12)}, c);
        return;
    }
    if (app->detail_page == 1) {
        conversation_draw(app, (RectF){x, y, w, box.y + box.h - y - px(app, 12)}, c);
        return;
    }
    y = section_title(app, x, y, w, "CONNECTION");
    detail_line(app, x, &y, w, "Protocol", protocol_name((Protocol)c->protocol), app->fonts);
    addr_port(c->local, c->local_port, buf, sizeof buf);
    detail_line(app, x, &y, w, "Local", buf, app->mono);
    addr_port(c->remote, c->remote_port, buf, sizeof buf);
    detail_line(app, x, &y, w, "Remote", buf, app->mono);
    if (c->service) {
        snprintf(buf, sizeof buf, "%s (port %u)", c->service, c->service_port);
        detail_line(app, x, &y, w, "Service", c->service_port ? buf : c->service, app->fonts);
    }
    detail_line(app, x, &y, w, "Kind", traffic_kind_name((TrafficKind)c->kind), app->fonts);
    detail_line(app, x, &y, w, "Began", c->first_dir == DIR_OUT ? "from here" : "from there",
                app->fonts);
    format_clock(c->first_ns, a, sizeof a);
    format_clock(c->last_ns, b, sizeof b);
    snprintf(buf, sizeof buf, "%s to %s", a, b);
    detail_line(app, x, &y, w, "Seen", buf, app->fonts);
    format_bytes(c->counts.bytes[DIR_IN], a, sizeof a);
    snprintf(buf, sizeof buf, "%llu packets, %s", (unsigned long long)c->counts.packets[DIR_IN], a);
    detail_line(app, x, &y, w, "In", buf, app->fonts);
    format_bytes(c->counts.bytes[DIR_OUT], a, sizeof a);
    snprintf(buf, sizeof buf, "%llu packets, %s", (unsigned long long)c->counts.packets[DIR_OUT],
             a);
    detail_line(app, x, &y, w, "Out", buf, app->fonts);
    if (c->protocol == PROTO_TCP) {
        static const char *const flags[] = {"FIN", "SYN", "RST", "PSH", "ACK", "URG"};
        usize n = 0;
        buf[0] = 0;
        for (int i = 0; i < 6; i++)
            if (c->tcp_flags & (1 << i))
                n += (usize)snprintf(buf + n, sizeof buf - n, "%s%s", n ? " " : "", flags[i]);
        detail_line(app, x, &y, w, "TCP flags", n ? buf : "none", app->fonts);
    }
    if (c->protocol == PROTO_ICMP && c->icmp_types) {
        usize n = 0;
        for (int i = 0; i < 32 && n + 8 < sizeof buf; i++)
            if (c->icmp_types & (1u << i))
                n += (usize)snprintf(buf + n, sizeof buf - n, "%s%d", n ? ", " : "", i);
        detail_line(app, x, &y, w, "ICMP types", buf, app->fonts);
    }
    if (c->protocol == PROTO_ARP) {
        snprintf(buf, sizeof buf, "%s%s%s", c->arp_ops & (1 << ARP_REQUEST) ? "request" : "",
                 (c->arp_ops & 6) == 6 ? ", " : "", c->arp_ops & (1 << ARP_REPLY) ? "reply" : "");
        detail_line(app, x, &y, w, "ARP", buf, app->fonts);
    }
    if (c->app_proto) {
        y += px(app, 10);
        y = section_title(app, x, y, w, "APPLICATION");
        detail_line(app, x, &y, w, "Protocol", app_proto_name((AppProto)c->app_proto), app->fonts);
        if (c->app_host[0])
            detail_line(app, x, &y, w, c->app_proto == APP_DNS ? "Asked for" : "Server name",
                        c->app_host, app->fonts);
        if (c->app_alpn[0]) detail_line(app, x, &y, w, "ALPN", c->app_alpn, app->fonts);
    }
    y += px(app, 10);
    y = section_title(app, x, y, w, "HOST");
    ip_format(h->addr, buf, sizeof buf);
    detail_line(app, x, &y, w, "Address", buf, app->mono);
    detail_line(app, x, &y, w, "Name",
                h->domain[0]                ? h->domain
                : h->dns == DNS_PENDING     ? "looking it up…"
                : h->dns == DNS_FAILED      ? "none"
                : app->settings.reverse_dns ? "not asked yet"
                                            : "reverse DNS is off",
                app->fonts);
    detail_line(app, x, &y, w, "Scope", ip_scope_name((IpScope)h->scope), app->fonts);
    if (h->geo.country[0]) detail_line(app, x, &y, w, "Country", h->geo.country, app->fonts);
    if (h->geo.asn) {
        snprintf(buf, sizeof buf, "AS%u %s", h->geo.asn, h->geo.as_org);
        detail_line(app, x, &y, w, "Network", buf, app->fonts);
    }
    snprintf(buf, sizeof buf, "%u", h->connections);
    detail_line(app, x, &y, w, "Connections", buf, app->fonts);
    format_bytes(counts_bytes(h->counts), a, sizeof a);
    detail_line(app, x, &y, w, "Exchanged", a, app->fonts);
    if (h->blacklisted) {
        y += px(app, 4);
        icon_draw(app, ICON_WARNING, (RectF){x, y, px(app, 18), px(app, 22)}, g_theme.bad);
        draw_label(app, app->fonts, S("On the blacklist"),
                   (RectF){x + px(app, 24), y, w, px(app, 22)}, 0, g_theme.bad);
        y += px(app, 22);
    }
    y += px(app, 14);
    f32 bw = (w - px(app, 8)) * 0.5f, bh = px(app, 28);
    button(app, (RectF){x, y, bw, bh}, h->favorite ? S("Favorite") : S("Add to favorites"),
           ICON_STAR, h->favorite, "toggle-favorite", c->host, "Notices when it exchanges data");
    button(app, (RectF){x + bw + px(app, 8), y, bw, bh}, S("Copy address"), ICON_COUNT, false,
           "copy-address", c->host, NULL);
    y += bh + px(app, 8);
    button(app, (RectF){x, y, w, bh}, S("Only this host"), ICON_SEARCH, false, "inspect-host",
           c->host, "Search for its address");
}

void inspect_draw(App *app, RectF box) {
    Traffic *t = &app->session.traffic;
    Renderer *r = app->renderer;
    if (app->rows_revision != t->revision || app->query.search.ptr != app->search.text ||
        app->query.search.len != app->search.len)
        inspect_refresh(app);
    if (app->selected >= (i64)t->conns.len) app->selected = -1;
    RectF table = box;
    if (app->selected >= 0) {
        // The flow and the conversation need room for their bytes.
        f32 dw = app->detail_page == 2 ? MIN(px(app, 340), box.w * 0.45f)
                                       : MIN(px(app, 560), box.w * 0.5f);
        table.w -= dw;
        detail_draw(app, (RectF){box.x + box.w - dw, box.y, dw, box.h},
                    &t->conns.items[app->selected]);
    }
    f32 pad = px(app, 14);
    f32 x = table.x + pad, w = table.w - 2 * pad, y = table.y + pad;
    // The toolbar: search, protocols, favorites, the count, export.
    f32 bh = px(app, 28);
    // The search takes what the chips, the star and Export leave, between 120 and 320 points.
    Str export = S("Export CSV");
    f32 ew = button_width(app, export, false), chips = 0;
    for (usize i = 0; i < ARRAY_LEN(k_protocols); i++)
        chips += text_width(app->small, str_from_cstr(k_protocols[i].name)) + px(app, 22);
    f32 rest = chips + bh + px(app, 8) + ew + px(app, 24);
    f32 sw = CLAMP(w - rest - px(app, 60), px(app, 120), px(app, 320));
    RectF search = {x, y, sw, bh};
    field_draw(app, search, &app->search, S("Search addresses, ports, services, names…"), false);
    f32 cx = x + sw + px(app, 10);
    for (usize i = 0; i < ARRAY_LEN(k_protocols); i++) {
        Str label = str_from_cstr(k_protocols[i].name);
        f32 cw = text_width(app->small, label) + px(app, 18);
        RectF chip = {cx, y + px(app, 2), cw, bh - px(app, 4)};
        bool on = app->query.protocol == k_protocols[i].protocol;
        bool over = hit_add(app, chip, "filter-protocol", k_protocols[i].protocol, NULL);
        gfx_rect_styled(r, chip,
                        on     ? g_theme.selection
                        : over ? g_theme.hover
                               : g_theme.control,
                        chip.h * 0.5f, 0, g_theme.control);
        draw_label(app, app->small, label, chip, 1, on ? g_theme.text : g_theme.dim);
        cx += cw + px(app, 4);
    }
    RectF fav = {cx + px(app, 4), y + px(app, 2), bh + px(app, 4), bh - px(app, 4)};
    bool fover = hit_add(app, fav, "toggle-favorites-only", 0, "Only the favorites");
    gfx_rect_styled(r, fav,
                    app->query.favorites ? g_theme.selection
                    : fover              ? g_theme.hover
                                         : g_theme.control,
                    fav.h * 0.5f, 0, g_theme.control);
    icon_draw(app, ICON_STAR, fav, app->query.favorites ? g_theme.favorite : g_theme.dim);
    button(app, (RectF){x + w - ew, y, ew, bh}, export, ICON_COUNT, false, "export-report", 0,
           "Every connection, as a CSV file (⌘E)");
    char count[64];
    snprintf(count, sizeof count, "%zu of %zu", app->rows.len, t->conns.len);
    draw_label(
        app, app->small, str_from_cstr(count),
        (RectF){fav.x + fav.w + px(app, 10), y, x + w - ew - fav.x - fav.w - px(app, 20), bh}, 2,
        g_theme.dim);
    y += bh + px(app, 12);

    // Columns go, least useful first, until Host has room.
    static const int drop_order[] = {COL_LOCAL, COL_LAST, COL_COUNTRY, COL_PACKETS};
    f32 widths[COL_COUNT], fixed = 0;
    for (int i = 0; i < COL_COUNT; i++) fixed += widths[i] = px(app, k_columns[i].width);
    for (usize d = 0; d < ARRAY_LEN(drop_order) && w - fixed < px(app, 150); d++) {
        fixed -= widths[drop_order[d]];
        widths[drop_order[d]] = 0;
    }
    widths[COL_HOST] = MAX(px(app, 60), w - fixed);
    RectF table_clip = {table.x, table.y, table.w, table.h};
    gfx_clip(r, &table_clip);
    f32 rh = px(app, 26);
    // The header.
    RectF header = {x, y, w, rh};
    gfx_rect(r, (RectF){x, y + rh - MAX(1, px(app, 1)), w, MAX(1, px(app, 1))},
             g_theme.panel_border);
    f32 colx = x;
    for (int i = 0; i < COL_COUNT; i++) {
        if (widths[i] <= 0) continue;
        RectF cell = {colx, header.y, widths[i], rh};
        const Column *col = &k_columns[i];
        bool sorted = col->sort >= 0 && app->query.sort == col->sort;
        if (col->sort >= 0) hit_add(app, cell, "sort", col->sort, "Sort by this column");
        char title[48];
        snprintf(title, sizeof title, "%s%s", col->title,
                 sorted ? (app->query.reverse ? " ▲" : " ▼") : "");
        draw_label(app, app->small, str_from_cstr(title),
                   (RectF){cell.x + px(app, 6), cell.y, cell.w - px(app, 12), cell.h}, col->align,
                   sorted ? g_theme.text : g_theme.dim);
        colx += widths[i];
    }
    y += rh;
    // The rows, only those in view.
    RectF view = {x, y, w, table.y + table.h - y - pad};
    app->rows_rect = view;
    f32 content = (f32)app->rows.len * rh;
    app->rows_scroll = clamp_scroll(app->rows_scroll, content, view.h);
    gfx_clip(r, &view);
    usize first = (usize)(app->rows_scroll / rh);
    ArenaMark scratch = scratch_begin(NULL);
    for (usize i = first; i < app->rows.len; i++) {
        f32 ry = view.y + (f32)i * rh - app->rows_scroll;
        if (ry > view.y + view.h) break;
        u32 ci = app->rows.items[i];
        const Connection *c = &t->conns.items[ci];
        const Host *h = &t->hosts.items[c->host];
        RectF row = {x, ry, w, rh};
        bool on = app->selected == (i64)ci;
        bool over = hit_add(app, row, "select-conn", ci, NULL);
        if (on || over || i % 2)
            gfx_rect_styled(r, row,
                            on     ? g_theme.selection
                            : over ? g_theme.hover
                                   : color_alpha(g_theme.hover, 0.45f),
                            px(app, 4), 0, g_theme.hover);
        // A row that saw nothing for a minute is dimmer.
        u64 now = session_running(app) ? session_wall_ns(app) : t->last_ns;
        bool stale = now > c->last_ns + 60000000000ull;
        Color ink = stale ? g_theme.dim : g_theme.text;
        char buf[160];
        colx = x;
        for (int k = 0; k < COL_COUNT; k++) {
            if (widths[k] <= 0) continue;
            RectF cell = {colx + px(app, 6), ry, widths[k] - px(app, 12), rh};
            colx += widths[k];
            FontSet *font = app->fonts;
            Color color = ink;
            buf[0] = 0;
            switch (k) {
            case COL_STAR:
                if (h->favorite)
                    icon_draw_size(app, ICON_STAR, cell.x, ry + px(app, 6), px(app, 13),
                                   g_theme.favorite);
                else if (h->blacklisted)
                    icon_draw_size(app, ICON_WARNING, cell.x, ry + px(app, 6), px(app, 13),
                                   g_theme.bad);
                continue;
            case COL_PROTO:
                snprintf(buf, sizeof buf, "%s", protocol_name((Protocol)c->protocol));
                color = c->protocol == PROTO_TCP    ? g_theme.series0
                        : c->protocol == PROTO_UDP  ? g_theme.series1
                        : c->protocol == PROTO_ICMP ? g_theme.series2
                                                    : g_theme.series3;
                if (stale) color = color_alpha(color, 0.6f);
                break;
            case COL_LOCAL:
                addr_port(c->local, c->local_port, buf, sizeof buf);
                font = app->mono;
                break;
            case COL_REMOTE:
                addr_port(c->remote, c->remote_port, buf, sizeof buf);
                font = app->mono;
                break;
            case COL_SERVICE:
                snprintf(buf, sizeof buf, "%s", c->service ? c->service : "");
                break;
            case COL_HOST:
                // The name: from DNS, else the one the application asked for, else the network.
                snprintf(buf, sizeof buf, "%s",
                         h->domain[0]     ? h->domain
                         : c->app_host[0] ? c->app_host
                                          : h->geo.as_org);
                if (!h->domain[0]) color = g_theme.dim;
                break;
            case COL_COUNTRY:
                snprintf(buf, sizeof buf, "%s", h->geo.country);
                color = g_theme.dim;
                break;
            case COL_PACKETS:
                format_count(counts_packets(c->counts), buf, sizeof buf);
                font = app->mono;
                break;
            case COL_BYTES:
                format_bytes(counts_bytes(c->counts), buf, sizeof buf);
                font = app->mono;
                break;
            case COL_LAST:
                format_clock(c->last_ns, buf, sizeof buf);
                font = app->mono;
                color = g_theme.dim;
                break;
            }
            draw_label(app, font, str_from_cstr(buf), cell, k_columns[k].align, color);
        }
    }
    scratch_end(scratch);
    gfx_clip(r, NULL);
    scrollbar(app, view, content, app->rows_scroll);
    if (!app->rows.len)
        draw_label(app, app->fonts,
                   t->conns.len ? S("No connection matches.") : S("No connections yet."),
                   (RectF){view.x, view.y + px(app, 12), view.w, px(app, 24)}, 1, g_theme.faint);
}
