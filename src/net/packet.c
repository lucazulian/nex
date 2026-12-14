#include "net/packet.h"

enum {
    ETH_IPV4 = 0x0800,
    ETH_ARP = 0x0806,
    ETH_IPV6 = 0x86dd,
    ETH_VLAN = 0x8100,
    ETH_QINQ = 0x88a8
};
enum { IPP_ICMP = 1, IPP_TCP = 6, IPP_UDP = 17, IPP_ICMPV6 = 58 };

static u16 be16(const u8 *p) {
    return (u16)(p[0] << 8 | p[1]);
}
static u32 be32(const u8 *p) {
    return (u32)p[0] << 24 | (u32)p[1] << 16 | (u32)p[2] << 8 | p[3];
}
static u32 le32(const u8 *p) {
    return (u32)p[3] << 24 | (u32)p[2] << 16 | (u32)p[1] << 8 | p[0];
}
static void put16(u8 *p, u16 v) {
    p[0] = (u8)(v >> 8), p[1] = (u8)v;
}
static void put32(u8 *p, u32 v) {
    p[0] = (u8)(v >> 24), p[1] = (u8)(v >> 16), p[2] = (u8)(v >> 8), p[3] = (u8)v;
}

bool link_supported(u32 link) {
    switch (link) {
    case LINK_NULL:
    case LINK_ETHERNET:
    case LINK_RAW:
    case LINK_LOOP:
    case LINK_LINUX_SLL:
    case LINK_IPV4:
    case LINK_IPV6:
    case LINK_LINUX_SLL2:
        return true;
    default:
        return false;
    }
}

const char *link_name(u32 link) {
    switch (link) {
    case LINK_NULL:
        return "BSD loopback";
    case LINK_ETHERNET:
        return "Ethernet";
    case LINK_RAW:
        return "Raw IP";
    case LINK_LOOP:
        return "OpenBSD loopback";
    case LINK_LINUX_SLL:
        return "Linux cooked";
    case LINK_IPV4:
        return "IPv4";
    case LINK_IPV6:
        return "IPv6";
    case LINK_LINUX_SLL2:
        return "Linux cooked v2";
    default:
        return "unsupported";
    }
}

const char *protocol_name(Protocol p) {
    static const char *const names[PROTO_COUNT] = {"Other", "TCP", "UDP", "ICMP", "ARP"};
    return (u32)p < PROTO_COUNT ? names[p] : "Other";
}

// The address families a loopback header may carry: AF_INET everywhere, and AF_INET6 as the
// BSDs and macOS each number it.
static int loop_version(u32 family) {
    if (family == 2) return 4;
    if (family == 24 || family == 28 || family == 30) return 6;
    return 0;
}

static bool decode_transport(const u8 *base, const u8 *d, usize len, Packet *p) {
    switch (p->ip_proto) {
    case IPP_TCP: {
        p->protocol = PROTO_TCP;
        if (len < 20) return true;
        usize header = (usize)(d[12] >> 4) * 4;
        p->src_port = be16(d), p->dst_port = be16(d + 2);
        p->tcp_flags = d[13] & 0x3f;
        p->tcp_seq = be32(d + 4), p->tcp_ack = be32(d + 8);
        if (header >= 20 && header <= len) {
            p->payload_len = (u16)MIN(len - header, 0xffff);
            p->payload_off = (u16)MIN((usize)(d + header - base), 0xffff);
        }
        return true;
    }
    case IPP_UDP:
        p->protocol = PROTO_UDP;
        if (len < 8) return true;
        p->src_port = be16(d), p->dst_port = be16(d + 2);
        p->payload_len = (u16)MIN(len - 8, 0xffff);
        p->payload_off = (u16)MIN((usize)(d + 8 - base), 0xffff);
        return true;
    case IPP_ICMP:
    case IPP_ICMPV6:
        p->protocol = PROTO_ICMP;
        if (len < 4) return true;
        p->icmp_type = d[0], p->icmp_code = d[1];
        p->payload_len = (u16)MIN(len >= 8 ? len - 8 : 0, 0xffff);
        return true;
    default:
        p->protocol = PROTO_OTHER;
        p->payload_len = (u16)MIN(len, 0xffff);
        return true;
    }
}

static bool decode_ipv4(const u8 *base, const u8 *d, usize len, Packet *p) {
    if (len < 20 || d[0] >> 4 != 4) return false;
    usize header = (usize)(d[0] & 0xf) * 4, total = be16(d + 2);
    if (header < 20 || header > len) return false;
    if (total >= header && total < len) len = total; // Ethernet pads short frames
    p->ip_version = 4;
    p->ip_proto = d[9];
    p->src = ip_v4(d[12], d[13], d[14], d[15]);
    p->dst = ip_v4(d[16], d[17], d[18], d[19]);
    // A fragment after the first has no transport header.
    if ((be16(d + 6) & 0x1fff) != 0) {
        p->protocol = d[9] == IPP_TCP    ? PROTO_TCP
                      : d[9] == IPP_UDP  ? PROTO_UDP
                      : d[9] == IPP_ICMP ? PROTO_ICMP
                                         : PROTO_OTHER;
        return true;
    }
    return decode_transport(base, d + header, len - header, p);
}

static bool decode_ipv6(const u8 *base, const u8 *d, usize len, Packet *p) {
    if (len < 40 || d[0] >> 4 != 6) return false;
    usize payload = be16(d + 4);
    if (40 + payload < len) len = 40 + payload;
    p->ip_version = 6;
    p->src = ip_v6(d + 8);
    p->dst = ip_v6(d + 24);
    u8 next = d[6];
    usize at = 40;
    // Extension headers, a few at most: a chain longer than this is not traffic worth reading.
    for (int hops = 0; hops < 8; hops++) {
        if (next == 0 || next == 43 || next == 60) { // hop-by-hop, routing, destination
            if (at + 8 > len) break;
            u8 n = d[at];
            at += ((usize)d[at + 1] + 1) * 8;
            next = n;
        } else if (next == 44) { // fragment
            if (at + 8 > len) break;
            u8 n = d[at];
            bool later = (be16(d + at + 2) & 0xfff8) != 0;
            at += 8;
            next = n;
            if (later) {
                p->ip_proto = next;
                p->protocol = next == IPP_TCP      ? PROTO_TCP
                              : next == IPP_UDP    ? PROTO_UDP
                              : next == IPP_ICMPV6 ? PROTO_ICMP
                                                   : PROTO_OTHER;
                return true;
            }
        } else if (next == 51) { // authentication header
            if (at + 8 > len) break;
            u8 n = d[at];
            at += ((usize)d[at + 1] + 2) * 4;
            next = n;
        } else {
            break;
        }
    }
    p->ip_proto = next;
    if (at > len) {
        p->protocol = PROTO_OTHER;
        return true;
    }
    return decode_transport(base, d + at, len - at, p);
}

static bool decode_arp(const u8 *d, usize len, Packet *p) {
    if (len < 28) return false;
    if (be16(d) != 1 || be16(d + 2) != ETH_IPV4 || d[4] != 6 || d[5] != 4) return false;
    p->protocol = PROTO_ARP;
    p->ip_version = 4;
    p->arp_op = be16(d + 6);
    p->src = ip_v4(d[14], d[15], d[16], d[17]);
    p->dst = ip_v4(d[24], d[25], d[26], d[27]);
    return true;
}

static bool decode_ether_type(const u8 *base, u16 type, const u8 *d, usize len, Packet *p) {
    switch (type) {
    case ETH_IPV4:
        return decode_ipv4(base, d, len, p);
    case ETH_IPV6:
        return decode_ipv6(base, d, len, p);
    case ETH_ARP:
        return decode_arp(d, len, p);
    default:
        return false;
    }
}

static bool decode_ip_by_version(const u8 *base, const u8 *d, usize len, Packet *p) {
    if (!len) return false;
    if (d[0] >> 4 == 4) return decode_ipv4(base, d, len, p);
    if (d[0] >> 4 == 6) return decode_ipv6(base, d, len, p);
    return false;
}

bool packet_decode(u32 link, const u8 *d, usize len, u32 wire_len, u64 ts_ns, Packet *out) {
    Packet p = {.ts_ns = ts_ns, .wire_len = MAX(wire_len, (u32)MIN(len, 0xffffffffu))};
    bool ok = false;
    switch (link) {
    case LINK_ETHERNET: {
        if (len < 14) return false;
        memcpy(p.dst_mac, d, 6);
        memcpy(p.src_mac, d + 6, 6);
        p.has_mac = true;
        usize at = 12;
        u16 type = be16(d + at);
        for (int tags = 0; (type == ETH_VLAN || type == ETH_QINQ) && tags < 4; tags++) {
            at += 4;
            if (at + 2 > len) return false;
            type = be16(d + at);
        }
        at += 2;
        ok = decode_ether_type(d, type, d + at, len - at, &p);
        break;
    }
    case LINK_NULL:
    case LINK_LOOP: {
        if (len < 4) return false;
        u32 family = link == LINK_LOOP ? be32(d) : le32(d);
        int v = loop_version(family);
        if (!v && link == LINK_NULL) v = loop_version(be32(d)); // written on another machine
        if (v == 4) ok = decode_ipv4(d, d + 4, len - 4, &p);
        if (v == 6) ok = decode_ipv6(d, d + 4, len - 4, &p);
        break;
    }
    case LINK_RAW:
        ok = decode_ip_by_version(d, d, len, &p);
        break;
    case LINK_IPV4:
        ok = decode_ipv4(d, d, len, &p);
        break;
    case LINK_IPV6:
        ok = decode_ipv6(d, d, len, &p);
        break;
    case LINK_LINUX_SLL:
        if (len < 16) return false;
        ok = decode_ether_type(d, be16(d + 14), d + 16, len - 16, &p);
        break;
    case LINK_LINUX_SLL2:
        if (len < 20) return false;
        ok = decode_ether_type(d, be16(d), d + 20, len - 20, &p);
        break;
    default:
        return false;
    }
    if (ok) *out = p;
    return ok;
}

static u16 checksum(const u8 *d, usize len) {
    u32 sum = 0;
    for (usize i = 0; i + 1 < len; i += 2) sum += be16(d + i);
    if (len & 1) sum += (u32)d[len - 1] << 8;
    while (sum >> 16) sum = (sum & 0xffff) + (sum >> 16);
    return (u16)~sum;
}

static usize transport_size(const Packet *p) {
    switch (p->protocol) {
    case PROTO_TCP:
        return 20;
    case PROTO_UDP:
    case PROTO_ICMP:
        return 8;
    default:
        return 0;
    }
}

static u8 transport_number(const Packet *p, bool v6) {
    switch (p->protocol) {
    case PROTO_TCP:
        return IPP_TCP;
    case PROTO_UDP:
        return IPP_UDP;
    case PROTO_ICMP:
        return v6 ? IPP_ICMPV6 : IPP_ICMP;
    default:
        return p->ip_proto;
    }
}

usize packet_build(u32 link, const Packet *p, const u8 *payload, usize payload_len, u8 *out,
                   usize cap) {
    usize link_len;
    switch (link) {
    case LINK_ETHERNET:
        link_len = 14;
        break;
    case LINK_NULL:
        link_len = 4;
        break;
    case LINK_RAW:
        link_len = 0;
        break;
    default:
        return 0;
    }
    bool arp = p->protocol == PROTO_ARP;
    if (arp && (link != LINK_ETHERNET || p->src.family != 4 || p->dst.family != 4)) return 0;
    if (!arp && (p->src.family != p->dst.family || (p->src.family != 4 && p->src.family != 6)))
        return 0;
    bool v6 = !arp && p->src.family == 6;
    usize ip_len = arp ? 28 : v6 ? 40 : 20, tr = arp ? 0 : transport_size(p);
    usize total = link_len + ip_len + tr + (arp ? 0 : payload_len);
    if (total > cap || (!v6 && !arp && ip_len + tr + payload_len > 0xffff) ||
        (v6 && tr + payload_len > 0xffff))
        return 0;
    memset(out, 0, total);
    u8 *d = out;
    if (link == LINK_ETHERNET) {
        static const u8 local_src[6] = {0x02, 0x00, 0x5e, 0x10, 0x00, 0x01},
                        local_dst[6] = {0x02, 0x00, 0x5e, 0x10, 0x00, 0x02};
        memcpy(d, p->has_mac ? p->dst_mac : local_dst, 6);
        memcpy(d + 6, p->has_mac ? p->src_mac : local_src, 6);
        put16(d + 12, arp ? ETH_ARP : v6 ? ETH_IPV6 : ETH_IPV4);
    } else if (link == LINK_NULL) {
        u32 family = v6 ? 30 : 2; // as macOS writes it, little-endian
        d[0] = (u8)family, d[1] = d[2] = d[3] = 0;
    }
    d += link_len;
    if (arp) {
        put16(d, 1);
        put16(d + 2, ETH_IPV4);
        d[4] = 6, d[5] = 4;
        put16(d + 6, p->arp_op ? p->arp_op : ARP_REQUEST);
        memcpy(d + 8, out + 6, 6);
        memcpy(d + 14, p->src.bytes, 4);
        if (p->arp_op == ARP_REPLY) memcpy(d + 18, out, 6);
        memcpy(d + 24, p->dst.bytes, 4);
        return total;
    }
    u8 proto = transport_number(p, v6);
    usize ip_payload = tr + payload_len;
    if (v6) {
        d[0] = 0x60;
        put16(d + 4, (u16)ip_payload);
        d[6] = proto;
        d[7] = 64;
        memcpy(d + 8, p->src.bytes, 16);
        memcpy(d + 24, p->dst.bytes, 16);
    } else {
        d[0] = 0x45;
        put16(d + 2, (u16)(20 + ip_payload));
        d[6] = 0x40; // don't fragment
        d[8] = 64;
        d[9] = proto;
        memcpy(d + 12, p->src.bytes, 4);
        memcpy(d + 16, p->dst.bytes, 4);
        put16(d + 10, checksum(d, 20));
    }
    u8 *t = d + ip_len;
    switch (p->protocol) {
    case PROTO_TCP:
        put16(t, p->src_port);
        put16(t + 2, p->dst_port);
        put32(t + 4, p->tcp_seq);
        put32(t + 8, p->tcp_ack);
        t[12] = 5 << 4;
        t[13] = p->tcp_flags & 0x3f;
        put16(t + 14, 0xffff);
        break;
    case PROTO_UDP:
        put16(t, p->src_port);
        put16(t + 2, p->dst_port);
        put16(t + 4, (u16)(8 + payload_len));
        break;
    case PROTO_ICMP:
        t[0] = p->icmp_type, t[1] = p->icmp_code;
        break;
    default:
        break;
    }
    if (payload && payload_len) memcpy(t + tr, payload, payload_len);
    return total;
}
