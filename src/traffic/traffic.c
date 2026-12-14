#include "traffic/traffic.h"

#include "net/dissect.h"
#include "net/services.h"

#include <stdio.h>
#include <stdlib.h>
#include <time.h>

const char *traffic_kind_name(TrafficKind k) {
    static const char *const names[KIND_COUNT] = {"unicast", "multicast", "broadcast"};
    return (u32)k < KIND_COUNT ? names[k] : "unicast";
}

const char *notice_kind_name(NoticeKind k) {
    static const char *const names[NOTICE_KIND_COUNT] = {"packets", "bytes", "favorite",
                                                         "blacklisted"};
    return (u32)k < NOTICE_KIND_COUNT ? names[k] : "unknown";
}

const char *conn_sort_name(ConnSort s) {
    static const char *const names[SORT_COUNT] = {"recent",  "bytes",  "packets",
                                                  "started", "remote", "service"};
    return (u32)s < SORT_COUNT ? names[s] : "recent";
}

void traffic_init(Traffic *t) {
    memset(t, 0, sizeof *t);
}

static void free_tables(Traffic *t) {
    for (usize i = 0; i < t->conns.len; i++) {
        free(t->conns.items[i].seconds);
        if (t->conns.items[i].stream) {
            stream_free(t->conns.items[i].stream);
            free(t->conns.items[i].stream);
        }
    }
    array_free(&t->conns);
    free(t->log);
    free(t->log_bytes);
    free(t->notes);
    t->log = NULL;
    t->log_bytes = NULL;
    t->notes = NULL;
    t->log_count = t->notes_count = 0;
    t->stream_used = 0;
    array_free(&t->hosts);
    array_free(&t->services);
    array_free(&t->notices);
    free(t->conn_slots);
    free(t->host_slots);
    t->conn_slots = t->host_slots = NULL;
    t->conn_cap = t->host_cap = 0;
}

void traffic_free(Traffic *t) {
    free_tables(t);
    array_free(&t->favorites);
    array_free(&t->blacklist);
}

void traffic_clear(Traffic *t) {
    free_tables(t);
    memset(t->history, 0, sizeof t->history);
    t->history_head = t->history_len = 0;
    t->current_s = 0;
    memset(&t->total, 0, sizeof t->total);
    t->seen_packets = t->seen_bytes = t->undecoded = 0;
    t->first_ns = t->last_ns = 0;
    t->notices_total = 0;
    t->revision++;
}

void traffic_set_locals(Traffic *t, const IpAddr *addrs, u32 count) {
    t->local_count = MIN(count, (u32)TRAFFIC_LOCALS);
    memcpy(t->locals, addrs, t->local_count * sizeof *addrs);
    t->revision++;
}

// --- hash tables ----------------------------------------------------------------------

static u64 conn_hash(u8 protocol, IpAddr local, u16 lport, IpAddr remote, u16 rport) {
    return hash_u64(ip_hash(local) * 31 + ip_hash(remote) * 17 + ((u64)lport << 24) +
                    ((u64)rport << 8) + protocol);
}

static bool conn_is(const Connection *c, u8 protocol, IpAddr local, u16 lport, IpAddr remote,
                    u16 rport) {
    return c->protocol == protocol && c->local_port == lport && c->remote_port == rport &&
           ip_eq(c->local, local) && ip_eq(c->remote, remote);
}

static void conn_rehash(Traffic *t) {
    usize cap = t->conn_cap ? t->conn_cap * 2 : 1024;
    u32 *slots = calloc(cap, sizeof *slots);
    ASSERT(slots);
    for (usize i = 0; i < t->conns.len; i++) {
        const Connection *c = &t->conns.items[i];
        u64 h = conn_hash(c->protocol, c->local, c->local_port, c->remote, c->remote_port);
        usize s = h & (cap - 1);
        while (slots[s]) s = (s + 1) & (cap - 1);
        slots[s] = (u32)i + 1;
    }
    free(t->conn_slots);
    t->conn_slots = slots;
    t->conn_cap = cap;
}

static void host_rehash(Traffic *t) {
    usize cap = t->host_cap ? t->host_cap * 2 : 256;
    u32 *slots = calloc(cap, sizeof *slots);
    ASSERT(slots);
    for (usize i = 0; i < t->hosts.len; i++) {
        usize s = ip_hash(t->hosts.items[i].addr) & (cap - 1);
        while (slots[s]) s = (s + 1) & (cap - 1);
        slots[s] = (u32)i + 1;
    }
    free(t->host_slots);
    t->host_slots = slots;
    t->host_cap = cap;
}

u32 traffic_find_host(const Traffic *t, IpAddr addr) {
    if (!t->host_cap) return UINT32_MAX;
    for (usize s = ip_hash(addr) & (t->host_cap - 1);; s = (s + 1) & (t->host_cap - 1)) {
        u32 v = t->host_slots[s];
        if (!v) return UINT32_MAX;
        if (ip_eq(t->hosts.items[v - 1].addr, addr)) return v - 1;
    }
}

bool traffic_is_favorite(const Traffic *t, IpAddr addr) {
    for (usize i = 0; i < t->favorites.len; i++)
        if (ip_eq(t->favorites.items[i], addr)) return true;
    return false;
}

bool traffic_is_blacklisted(const Traffic *t, IpAddr addr) {
    for (usize i = 0; i < t->blacklist.len; i++)
        if (ip_in_prefix(addr, t->blacklist.items[i].net, t->blacklist.items[i].bits)) return true;
    return false;
}

static u32 host_get(Traffic *t, IpAddr addr, bool *created) {
    *created = false;
    u32 found = traffic_find_host(t, addr);
    if (found != UINT32_MAX) return found;
    if ((t->hosts.len + 1) * 10 > t->host_cap * 7) host_rehash(t);
    Host h = {0};
    h.addr = addr;
    h.scope = (u8)ip_scope(addr);
    h.favorite = traffic_is_favorite(t, addr);
    h.blacklisted = traffic_is_blacklisted(t, addr);
    array_push(&t->hosts, h);
    u32 index = (u32)t->hosts.len - 1;
    usize s = ip_hash(addr) & (t->host_cap - 1);
    while (t->host_slots[s]) s = (s + 1) & (t->host_cap - 1);
    t->host_slots[s] = index + 1;
    *created = true;
    if (t->on_host) t->on_host(t->on_host_user, &t->hosts.items[index]);
    return index;
}

static ServiceStat *service_get(Traffic *t, const char *name) {
    const char *key = name ? name : "?";
    for (usize i = 0; i < t->services.len; i++)
        if (t->services.items[i].name == key || !strcmp(t->services.items[i].name, key))
            return &t->services.items[i];
    ServiceStat s = {.name = key};
    array_push(&t->services, s);
    return &array_last(&t->services);
}

// --- notices --------------------------------------------------------------------------

static void notice(Traffic *t, NoticeKind kind, u64 ts_ns, u64 value, u64 threshold, u32 host) {
    if (t->notices.len == TRAFFIC_NOTICES) array_remove(&t->notices, 0);
    Notice n = {
        .ts_ns = ts_ns, .kind = (u8)kind, .value = value, .threshold = threshold, .host = host};
    array_push(&t->notices, n);
    t->notices_total++;
}

// The second at history_head is over: its rates are checked against the thresholds.
static void close_second(Traffic *t) {
    Counts c = t->history[t->history_head];
    u64 ts = t->current_s * 1000000000u;
    u64 packets = counts_packets(c), bytes = counts_bytes(c);
    if (t->alerts.packets && t->alerts.packets_per_s && packets > t->alerts.packets_per_s)
        notice(t, NOTICE_PACKETS, ts, packets, t->alerts.packets_per_s, 0);
    if (t->alerts.bytes && t->alerts.bytes_per_s && bytes > t->alerts.bytes_per_s)
        notice(t, NOTICE_BYTES, ts, bytes, t->alerts.bytes_per_s, 0);
}

// Moves the history on to second `s`, closing the ones before it.
static void advance_to(Traffic *t, u64 s) {
    if (!t->current_s) {
        t->current_s = s;
        t->history_head = 0;
        t->history_len = 1;
        memset(&t->history[0], 0, sizeof t->history[0]);
        return;
    }
    if (s <= t->current_s) return; // late packets count in the current second
    u64 gap = s - t->current_s;
    if (gap > TRAFFIC_HISTORY) {
        // A long silence: everything kept is older than the history.
        close_second(t);
        memset(t->history, 0, sizeof t->history);
        t->history_head = 0;
        t->history_len = TRAFFIC_HISTORY;
        t->current_s = s;
        return;
    }
    for (u64 i = 0; i < gap; i++) {
        close_second(t);
        t->history_head = (t->history_head + 1) % TRAFFIC_HISTORY;
        memset(&t->history[t->history_head], 0, sizeof t->history[0]);
        if (t->history_len < TRAFFIC_HISTORY) t->history_len++;
        t->current_s++;
    }
    t->revision++;
}

void traffic_tick(Traffic *t, u64 now_ns) {
    if (!t->current_s) return;
    advance_to(t, now_ns / 1000000000u);
}

// --- packets --------------------------------------------------------------------------

static bool is_local(const Traffic *t, IpAddr a, bool *exact) {
    *exact = false;
    for (u32 i = 0; i < t->local_count; i++)
        if (ip_eq(t->locals[i], a)) return *exact = true;
    if (t->local_count) return false;
    IpScope s = ip_scope(a);
    return s == IP_SCOPE_PRIVATE || s == IP_SCOPE_LOOPBACK || s == IP_SCOPE_LINK_LOCAL;
}

// Which side of `p` is remote: true when it is the destination (the packet goes out).
static bool goes_out(const Traffic *t, const Packet *p) {
    IpScope ds = ip_scope(p->dst);
    if (ds == IP_SCOPE_MULTICAST || ds == IP_SCOPE_BROADCAST) return true;
    if (p->protocol == PROTO_ARP && p->arp_op == ARP_REQUEST) return true;
    bool se, de;
    bool sl = is_local(t, p->src, &se), dl = is_local(t, p->dst, &de);
    if (sl != dl) return sl;
    if (se != de) return se; // both private, but one is the adapter's own
    // Both local or both not: the server's side, the one with a known port, is remote.
    const char *ss = service_name(p->src_port, (Protocol)p->protocol);
    const char *ds_name = service_name(p->dst_port, (Protocol)p->protocol);
    if (ss && !ds_name) return false;
    if (ds_name && !ss) return true;
    if (p->src_port != p->dst_port) return p->dst_port < p->src_port;
    return ip_cmp(p->src, p->dst) <= 0;
}

static TrafficKind kind_of(IpAddr dst) {
    IpScope s = ip_scope(dst);
    if (s == IP_SCOPE_MULTICAST) return KIND_MULTICAST;
    if (s == IP_SCOPE_BROADCAST) return KIND_BROADCAST;
    return KIND_UNICAST;
}

void traffic_add_undecoded(Traffic *t) {
    t->undecoded++;
    t->revision++;
}

void traffic_add(Traffic *t, const Packet *p, bool kept) {
    traffic_add_bytes(t, p, kept, NULL, 0);
}

// What the application says, at the start of each direction (TLS's hello, HTTP's request
// line, a DNS question): the connection learns its name and protocols. Tried on each direction's
// conversation while it is short, so a hello cut across segments is read once it is whole.
static void learn_app(Connection *c, const Dissection *d) {
    if (!d->proto) return;
    if (!c->app_proto || d->proto == APP_TLS) c->app_proto = d->proto;
    if (d->host[0] && (!c->app_host[0] || d->request))
        snprintf(c->app_host, sizeof c->app_host, "%s", d->host);
    if (d->alpn[0] && (!c->app_alpn[0] || !d->request))
        snprintf(c->app_alpn, sizeof c->app_alpn, "%s", d->alpn);
}

static void note(Traffic *t, u64 seq, const Dissection *d) {
    if (!t->notes) {
        t->notes = calloc(TRAFFIC_NOTES, sizeof *t->notes);
        ASSERT(t->notes);
    }
    PacketNote *n = &t->notes[t->notes_count++ % TRAFFIC_NOTES];
    n->seq = seq;
    n->proto = d->proto;
    snprintf(n->text, sizeof n->text, "%s %s", app_proto_name((AppProto)d->proto), d->summary);
}

const PacketNote *traffic_packet_note(const Traffic *t, const LoggedPacket *lp) {
    if (!lp->noted || !t->notes) return NULL;
    // Notes are fewer than log entries: the one of this packet may have been written over.
    for (u64 k = t->notes_count, seen = 0; k-- > 0 && seen < TRAFFIC_NOTES; seen++) {
        const PacketNote *n = &t->notes[k % TRAFFIC_NOTES];
        if (n->seq == lp->seq) return n;
        if (n->seq < lp->seq) break;
    }
    return NULL;
}

Str traffic_packet_bytes(const Traffic *t, const LoggedPacket *lp) {
    if (!t->log_bytes || !lp->bytes_len) return (Str){0};
    if (lp->seq + TRAFFIC_PACKET_LOG < t->log_count) return (Str){0};
    const u8 *at = t->log_bytes + (lp->seq % TRAFFIC_PACKET_LOG) * t->payload_keep;
    return (Str){(const char *)at, MIN((usize)lp->bytes_len, (usize)t->payload_keep)};
}

void traffic_add_bytes(Traffic *t, const Packet *p, bool kept, const u8 *payload, usize len) {
    t->seen_packets++;
    t->seen_bytes += p->wire_len;
    t->revision++;
    if (!kept) return;
    advance_to(t, p->ts_ns / 1000000000u);
    bool out = goes_out(t, p);
    Dir dir = out ? DIR_OUT : DIR_IN;
    IpAddr local = out ? p->src : p->dst, remote = out ? p->dst : p->src;
    u16 lport = out ? p->src_port : p->dst_port, rport = out ? p->dst_port : p->src_port;
    u8 proto = p->protocol;

    bool new_host;
    u32 hi = host_get(t, remote, &new_host);

    u64 h = conn_hash(proto, local, lport, remote, rport);
    Connection *c = NULL;
    if (t->conn_cap) {
        for (usize s = h & (t->conn_cap - 1);; s = (s + 1) & (t->conn_cap - 1)) {
            u32 v = t->conn_slots[s];
            if (!v) break;
            if (conn_is(&t->conns.items[v - 1], proto, local, lport, remote, rport)) {
                c = &t->conns.items[v - 1];
                break;
            }
        }
    }
    if (!c) {
        if ((t->conns.len + 1) * 10 > t->conn_cap * 7) conn_rehash(t);
        Connection fresh = {0};
        fresh.local = local, fresh.remote = remote;
        fresh.local_port = lport, fresh.remote_port = rport;
        fresh.protocol = proto;
        fresh.kind = (u8)kind_of(p->dst);
        fresh.first_dir = (u8)dir;
        fresh.first_ns = p->ts_ns;
        fresh.host = hi;
        fresh.service = service_of(lport, rport, (Protocol)proto, &fresh.service_port);
        array_push(&t->conns, fresh);
        usize s = h & (t->conn_cap - 1);
        while (t->conn_slots[s]) s = (s + 1) & (t->conn_cap - 1);
        t->conn_slots[s] = (u32)t->conns.len;
        c = &array_last(&t->conns);
        t->hosts.items[hi].connections++;
    }
    u64 bytes = p->wire_len;
    c->last_ns = MAX(c->last_ns, p->ts_ns);
    c->counts.packets[dir]++;
    c->counts.bytes[dir] += bytes;
    c->tcp_flags |= p->tcp_flags;
    if (proto == PROTO_ICMP && p->icmp_type < 32) c->icmp_types |= 1u << p->icmp_type;
    if (proto == PROTO_ARP && p->arp_op < 16) c->arp_ops |= (u16)(1u << p->arp_op);

    Host *host = &t->hosts.items[hi];
    u64 silent_since = host->last_ns;
    if (!host->first_ns) host->first_ns = p->ts_ns;
    host->last_ns = MAX(host->last_ns, p->ts_ns);
    host->counts.packets[dir]++;
    host->counts.bytes[dir] += bytes;
    if (new_host && host->blacklisted && t->alerts.blacklisted)
        notice(t, NOTICE_BLACKLISTED, p->ts_ns, bytes, 0, hi);
    // A favorite is announced when it is first seen, and again after a minute of silence.
    if (host->favorite && t->alerts.favorites &&
        (!silent_since || !host->favorite_notice_ns || p->ts_ns >= silent_since + 60000000000ull)) {
        notice(t, NOTICE_FAVORITE, p->ts_ns, bytes, 0, hi);
        host->favorite_notice_ns = p->ts_ns;
    }

    ServiceStat *svc = service_get(t, c->service);
    svc->counts.packets[dir]++;
    svc->counts.bytes[dir] += bytes;

    // The connection's own seconds: the ring moves on to this packet's second, clearing those
    // in between; a late packet counts in its own second while that is still kept.
    u64 s = p->ts_ns / 1000000000u;
    if (!c->seconds) {
        c->seconds = calloc(CONN_SECONDS, sizeof *c->seconds);
        ASSERT(c->seconds);
        c->seconds_last = s;
    }
    if (s > c->seconds_last) {
        u64 gap = MIN(s - c->seconds_last, (u64)CONN_SECONDS);
        for (u64 k = 1; k <= gap; k++)
            memset(&c->seconds[(c->seconds_last + k) % CONN_SECONDS], 0, sizeof *c->seconds);
        c->seconds_last = s;
    }
    if (c->seconds_last - s < CONN_SECONDS) {
        ConnSecond *cs = &c->seconds[s % CONN_SECONDS];
        cs->packets[dir]++;
        cs->bytes[dir] += (u32)MIN(bytes, 0xffffffffu - cs->bytes[dir]);
    }
    // The packet itself, in the log.
    if (!t->log) {
        t->log = malloc(TRAFFIC_PACKET_LOG * sizeof *t->log);
        ASSERT(t->log);
    }
    u64 seq = t->log_count;
    LoggedPacket *lp = &t->log[seq % TRAFFIC_PACKET_LOG];
    *lp = (LoggedPacket){
        .ts_ns = p->ts_ns,
        .seq = seq,
        .conn = (u32)(c - t->conns.items),
        .wire_len = p->wire_len,
        .payload_len = p->payload_len,
        .tcp_seq = p->tcp_seq,
        .dir = (u8)dir,
        .tcp_flags = p->tcp_flags,
        .icmp_type = p->icmp_type,
        .arp_op = (u8)MIN(p->arp_op, 255u),
    };
    t->log_count++;
    // Its first bytes, in the log's slot of its own.
    if (len && t->payload_keep) {
        if (!t->log_bytes) {
            t->log_bytes = malloc((usize)TRAFFIC_PACKET_LOG * t->payload_keep);
            ASSERT(t->log_bytes);
        }
        lp->bytes_len = (u16)MIN(len, (usize)t->payload_keep);
        memcpy(t->log_bytes + (seq % TRAFFIC_PACKET_LOG) * t->payload_keep, payload, lp->bytes_len);
    }
    // What the application says in it.
    if (len && t->dissect) {
        Dissection d;
        if (dissect((Protocol)proto, p->src_port, p->dst_port, payload, len, &d)) {
            note(t, seq, &d);
            lp->noted = true;
            learn_app(c, &d);
        }
    }
    // Its conversation.
    if (len && t->streams && (proto == PROTO_TCP || proto == PROTO_UDP)) {
        if (!c->stream) {
            c->stream = malloc(sizeof *c->stream);
            ASSERT(c->stream);
            stream_init(c->stream, t->stream_limit);
        }
        usize room = t->stream_budget > t->stream_used ? t->stream_budget - t->stream_used : 0;
        usize added = proto == PROTO_TCP
                          ? stream_tcp(c->stream, (u8)dir, p->tcp_seq, p->tcp_flags, payload, len,
                                       p->ts_ns, room)
                          : stream_datagram(c->stream, (u8)dir, payload, len, p->ts_ns, room);
        t->stream_used += added;
        // A TCP hello cut across segments: read again from the conversation's start, while
        // it is short, until it says something.
        if (proto == PROTO_TCP && t->dissect && !(c->app_tried & (1u << dir)) &&
            c->stream->side[dir].kept <= 16384) {
            static u8 start[16384];
            usize n = 0;
            for (usize i = 0; i < c->stream->chunks.len && n < sizeof start; i++) {
                const StreamChunk *ch = &c->stream->chunks.items[i];
                if (ch->dir != dir) continue;
                if (ch->gap) break;
                usize k = MIN((usize)ch->len, sizeof start - n);
                memcpy(start + n, c->stream->data.items + ch->at, k);
                n += k;
            }
            Dissection d;
            if (n && dissect((Protocol)proto, p->src_port, p->dst_port, start, n, &d) &&
                (d.host[0] || d.proto != APP_TLS || n >= 4096)) {
                learn_app(c, &d);
                c->app_tried |= (u8)(1u << dir);
            }
        }
    }

    Counts *sec = &t->history[t->history_head];
    sec->packets[dir]++;
    sec->bytes[dir] += bytes;
    t->total.packets[dir]++;
    t->total.bytes[dir] += bytes;
    if (!t->first_ns || p->ts_ns < t->first_ns) t->first_ns = p->ts_ns;
    t->last_ns = MAX(t->last_ns, p->ts_ns);
}

u32 traffic_series(const Traffic *t, u32 seconds, Counts *out) {
    u32 n = MIN(seconds, t->history_len);
    for (u32 i = 0; i < n; i++) {
        u32 back = n - 1 - i;
        out[i] = t->history[(t->history_head + TRAFFIC_HISTORY - back) % TRAFFIC_HISTORY];
    }
    return n;
}

Counts traffic_last_second(const Traffic *t) {
    Counts none = {0};
    if (t->history_len < 2) return none;
    return t->history[(t->history_head + TRAFFIC_HISTORY - 1) % TRAFFIC_HISTORY];
}

void traffic_conn_series(const Traffic *t, u32 conn, u64 now_s, u32 seconds, ConnSecond *out) {
    memset(out, 0, seconds * sizeof *out);
    if (conn >= t->conns.len) return;
    const Connection *c = &t->conns.items[conn];
    if (!c->seconds) return;
    for (u32 i = 0; i < seconds; i++) {
        u64 back = seconds - 1 - i;
        if (back > now_s) continue;
        u64 s = now_s - back;
        // Kept: not newer than the newest written, not older than the ring holds.
        if (s > c->seconds_last || c->seconds_last - s >= CONN_SECONDS) continue;
        out[i] = c->seconds[s % CONN_SECONDS];
    }
}

u32 traffic_conn_packets(const Traffic *t, u32 conn, u64 before, u32 max, LoggedPacket *out,
                         bool *complete) {
    u32 n = 0;
    u64 seen = 0;
    before = MIN(before, t->log_count);
    u64 oldest = t->log_count > TRAFFIC_PACKET_LOG ? t->log_count - TRAFFIC_PACKET_LOG : 0;
    bool limited = false;
    for (u64 i = before; t->log && i-- > oldest;) {
        const LoggedPacket *lp = &t->log[i % TRAFFIC_PACKET_LOG];
        if (lp->conn != conn) continue;
        seen++;
        if (n == max) {
            limited = true;
            break;
        }
        out[n++] = *lp;
    }
    if (complete) {
        // Every packet of the connection up to `before` is in the log when as many were seen.
        u64 total = conn < t->conns.len ? counts_packets(t->conns.items[conn].counts) : 0;
        u64 later = 0;
        for (u64 i = before; t->log && i < t->log_count; i++)
            later += t->log[i % TRAFFIC_PACKET_LOG].conn == conn;
        *complete = !limited && seen + later == total;
    }
    return n;
}

// --- queries --------------------------------------------------------------------------

static char lower(char c) {
    return c >= 'A' && c <= 'Z' ? (char)(c + 32) : c;
}

static bool contains(Str hay, Str needle) {
    if (!needle.len) return true;
    if (needle.len > hay.len) return false;
    for (usize i = 0; i + needle.len <= hay.len; i++) {
        usize k = 0;
        while (k < needle.len && lower(hay.ptr[i + k]) == lower(needle.ptr[k])) k++;
        if (k == needle.len) return true;
    }
    return false;
}

bool traffic_conn_matches(const Traffic *t, const Connection *c, Str search) {
    search = str_trim(search);
    if (!search.len) return true;
    // A whole address is that host, not every address that starts like it.
    IpAddr exact;
    if (ip_parse(search, &exact)) return ip_eq(c->remote, exact) || ip_eq(c->local, exact);
    // "service:https" is that service alone; "service:?" the connections of none.
    if (str_starts_with(search, S("service:"))) {
        Str name = str_sub(search, 8, search.len);
        if (str_eq(name, S("?"))) return c->service == NULL;
        return c->service && str_eq(str_from_cstr(c->service), name);
    }
    char buf[IP_TEXT_MAX];
    ip_format(c->remote, buf, sizeof buf);
    if (contains(str_from_cstr(buf), search)) return true;
    ip_format(c->local, buf, sizeof buf);
    if (contains(str_from_cstr(buf), search)) return true;
    snprintf(buf, sizeof buf, "%u", c->remote_port);
    if (c->remote_port && contains(str_from_cstr(buf), search)) return true;
    snprintf(buf, sizeof buf, "%u", c->local_port);
    if (c->local_port && contains(str_from_cstr(buf), search)) return true;
    if (c->service && contains(str_from_cstr(c->service), search)) return true;
    if (contains(str_from_cstr(protocol_name((Protocol)c->protocol)), search)) return true;
    if (contains(str_from_cstr(c->app_host), search)) return true;
    const Host *h = &t->hosts.items[c->host];
    return contains(str_from_cstr(h->domain), search) ||
           contains(str_from_cstr(h->geo.country), search) ||
           contains(str_from_cstr(h->geo.as_org), search);
}

// qsort has no context argument everywhere: the query sorts through these.
static const Traffic *g_sort_traffic;
static const ConnQuery *g_sort_query;

static int cmp_u64_desc(u64 a, u64 b) {
    return a > b ? -1 : a < b ? 1 : 0;
}

static int cmp_conn(const void *pa, const void *pb) {
    u32 ia = *(const u32 *)pa, ib = *(const u32 *)pb;
    const Connection *a = &g_sort_traffic->conns.items[ia], *b = &g_sort_traffic->conns.items[ib];
    int r = 0;
    switch (g_sort_query->sort) {
    case SORT_BYTES:
        r = cmp_u64_desc(counts_bytes(a->counts), counts_bytes(b->counts));
        break;
    case SORT_PACKETS:
        r = cmp_u64_desc(counts_packets(a->counts), counts_packets(b->counts));
        break;
    case SORT_STARTED:
        r = cmp_u64_desc(a->first_ns, b->first_ns);
        break;
    case SORT_REMOTE:
        r = ip_cmp(a->remote, b->remote);
        if (!r) r = a->remote_port < b->remote_port ? -1 : a->remote_port > b->remote_port;
        break;
    case SORT_SERVICE: {
        const char *sa = a->service ? a->service : "\x7f", *sb = b->service ? b->service : "\x7f";
        r = strcmp(sa, sb);
        break;
    }
    default:
        r = cmp_u64_desc(a->last_ns, b->last_ns);
        break;
    }
    if (g_sort_query->reverse) r = -r;
    if (!r) r = ia < ib ? -1 : ia > ib; // stable: the order they were first seen
    return r;
}

void traffic_query(const Traffic *t, const ConnQuery *q, U32Array *out) {
    array_clear(out);
    for (usize i = 0; i < t->conns.len; i++) {
        const Connection *c = &t->conns.items[i];
        if (q->protocol && c->protocol != q->protocol) continue;
        if (q->favorites && !t->hosts.items[c->host].favorite) continue;
        if (!traffic_conn_matches(t, c, q->search)) continue;
        array_push(out, (u32)i);
    }
    g_sort_traffic = t;
    g_sort_query = q;
    if (out->len > 1) qsort(out->items, out->len, sizeof *out->items, cmp_conn);
}

static u64 measure(Counts c, bool by_bytes) {
    return by_bytes ? counts_bytes(c) : counts_packets(c);
}

// The n largest by `key`, largest first; ties in the order they came.
static void top_n(u32 count, u32 n, U32Array *out, const void *items, usize stride, usize counts_at,
                  bool by_bytes) {
    array_clear(out);
    for (u32 i = 0; i < count; i++) {
        const Counts *c =
            (const Counts *)(const void *)((const u8 *)items + i * stride + counts_at);
        u64 v = measure(*c, by_bytes);
        if (!v) continue;
        usize at = out->len;
        while (at > 0) {
            const Counts *o =
                (const Counts *)(const void *)((const u8 *)items + out->items[at - 1] * stride +
                                               counts_at);
            if (measure(*o, by_bytes) >= v) break;
            at--;
        }
        if (at >= n) continue;
        if (out->len < n) array_push(out, 0);
        memmove(out->items + at + 1, out->items + at, (out->len - 1 - at) * sizeof *out->items);
        out->items[at] = i;
    }
}

void traffic_top_hosts(const Traffic *t, u32 n, bool by_bytes, U32Array *out) {
    top_n((u32)t->hosts.len, n, out, t->hosts.items, sizeof(Host), offsetof(Host, counts),
          by_bytes);
}

void traffic_top_services(const Traffic *t, u32 n, bool by_bytes, U32Array *out) {
    top_n((u32)t->services.len, n, out, t->services.items, sizeof(ServiceStat),
          offsetof(ServiceStat, counts), by_bytes);
}

void traffic_set_favorite(Traffic *t, IpAddr addr, bool on) {
    bool was = traffic_is_favorite(t, addr);
    if (on && !was) array_push(&t->favorites, addr);
    for (usize i = 0; !on && i < t->favorites.len; i++)
        if (ip_eq(t->favorites.items[i], addr)) {
            array_remove(&t->favorites, i);
            break;
        }
    u32 h = traffic_find_host(t, addr);
    if (h != UINT32_MAX) t->hosts.items[h].favorite = on;
    t->revision++;
}

u32 traffic_set_blacklist(Traffic *t, Str text, u32 *bad) {
    array_clear(&t->blacklist);
    u32 wrong = 0;
    while (text.len) {
        usize nl = str_find_char(text, '\n');
        Str line = str_sub(text, 0, nl);
        text = nl == STR_NPOS ? (Str){text.ptr + text.len, 0} : str_sub(text, nl + 1, text.len);
        usize hash = str_find_char(line, '#');
        line = str_trim(str_sub(line, 0, hash));
        if (!line.len) continue;
        Prefix p;
        if (ip_parse_prefix(line, &p.net, &p.bits))
            array_push(&t->blacklist, p);
        else
            wrong++;
    }
    for (usize i = 0; i < t->hosts.len; i++)
        t->hosts.items[i].blacklisted = traffic_is_blacklisted(t, t->hosts.items[i].addr);
    if (bad) *bad = wrong;
    t->revision++;
    return (u32)t->blacklist.len;
}

// --- output ---------------------------------------------------------------------------

static void csv_field(ByteBuf *out, const char *s) {
    bool quote = strpbrk(s, ",\"\n\r") != NULL;
    if (quote) array_push(out, (u8)'"');
    for (const char *p = s; *p; p++) {
        if (*p == '"') array_push(out, (u8)'"');
        array_push(out, (u8)*p);
    }
    if (quote) array_push(out, (u8)'"');
}

static void csv_text(ByteBuf *out, const char *s) {
    array_append(out, (const u8 *)s, strlen(s));
}

void traffic_write_csv(const Traffic *t, ByteBuf *out) {
    csv_text(out, "protocol,local_address,local_port,remote_address,remote_port,service,"
                  "kind,domain,country,asn,as_organization,first_seen_ns,last_seen_ns,"
                  "packets_in,bytes_in,packets_out,bytes_out,application,server_name\n");
    for (usize i = 0; i < t->conns.len; i++) {
        const Connection *c = &t->conns.items[i];
        const Host *h = &t->hosts.items[c->host];
        char local[IP_TEXT_MAX], remote[IP_TEXT_MAX], line[256];
        ip_format(c->local, local, sizeof local);
        ip_format(c->remote, remote, sizeof remote);
        snprintf(line, sizeof line, "%s,%s,%u,%s,%u,", protocol_name((Protocol)c->protocol), local,
                 c->local_port, remote, c->remote_port);
        csv_text(out, line);
        csv_field(out, c->service ? c->service : "");
        array_push(out, (u8)',');
        csv_text(out, traffic_kind_name((TrafficKind)c->kind));
        array_push(out, (u8)',');
        csv_field(out, h->domain);
        array_push(out, (u8)',');
        csv_field(out, h->geo.country);
        snprintf(line, sizeof line, ",%u,", h->geo.asn);
        csv_text(out, h->geo.asn ? line : ",,");
        csv_field(out, h->geo.as_org);
        snprintf(line, sizeof line, ",%llu,%llu,%llu,%llu,%llu,%llu,",
                 (unsigned long long)c->first_ns, (unsigned long long)c->last_ns,
                 (unsigned long long)c->counts.packets[DIR_IN],
                 (unsigned long long)c->counts.bytes[DIR_IN],
                 (unsigned long long)c->counts.packets[DIR_OUT],
                 (unsigned long long)c->counts.bytes[DIR_OUT]);
        csv_text(out, line);
        csv_text(out, app_proto_name((AppProto)c->app_proto));
        array_push(out, (u8)',');
        csv_field(out, c->app_host);
        array_push(out, (u8)'\n');
    }
}

static void format_scaled(u64 v, const char *const *units, u32 count, const char *space, char *out,
                          usize cap) {
    if (v < 1000) {
        snprintf(out, cap, "%llu%s%s", (unsigned long long)v, space, units[0]);
        return;
    }
    f64 x = (f64)v;
    u32 u = 0;
    while (x >= 999.95 && u + 1 < count) x /= 1000.0, u++;
    snprintf(out, cap,
             x < 9.995   ? "%.2f%s%s"
             : x < 99.95 ? "%.1f%s%s"
                         : "%.0f%s%s",
             x, space, units[u]);
}

void format_bytes(u64 bytes, char *out, usize cap) {
    static const char *const units[] = {"B", "KB", "MB", "GB", "TB", "PB"};
    format_scaled(bytes, units, ARRAY_LEN(units), " ", out, cap);
}

void format_count(u64 n, char *out, usize cap) {
    static const char *const units[] = {"", "k", "M", "G", "T"};
    if (n < 1000) {
        snprintf(out, cap, "%llu", (unsigned long long)n);
        return;
    }
    format_scaled(n, units, ARRAY_LEN(units), " ", out, cap);
}

void format_clock_ms(u64 ts_ns, char *out, usize cap) {
    char hms[16];
    format_clock(ts_ns, hms, sizeof hms);
    snprintf(out, cap, "%s.%03u", hms, (unsigned)(ts_ns / 1000000u % 1000u));
}

void format_clock(u64 ts_ns, char *out, usize cap) {
    time_t secs = (time_t)(ts_ns / 1000000000u);
    struct tm tm;
    if (!localtime_r(&secs, &tm)) {
        snprintf(out, cap, "--:--:--");
        return;
    }
    snprintf(out, cap, "%02d:%02d:%02d", tm.tm_hour, tm.tm_min, tm.tm_sec);
}
