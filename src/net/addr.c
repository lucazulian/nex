#include "net/addr.h"

#include <stdio.h>

IpAddr ip_v4(u8 a, u8 b, u8 c, u8 d) {
    IpAddr ip = {.family = 4};
    ip.bytes[0] = a, ip.bytes[1] = b, ip.bytes[2] = c, ip.bytes[3] = d;
    return ip;
}

IpAddr ip_v6(const u8 bytes[16]) {
    IpAddr ip = {.family = 6};
    memcpy(ip.bytes, bytes, 16);
    return ip;
}

static bool parse_v4(Str s, u8 out[4]) {
    usize i = 0;
    for (int part = 0; part < 4; part++) {
        if (part > 0) {
            if (i >= s.len || s.ptr[i] != '.') return false;
            i++;
        }
        usize start = i;
        u32 v = 0;
        while (i < s.len && s.ptr[i] >= '0' && s.ptr[i] <= '9' && i - start < 3)
            v = v * 10 + (u32)(s.ptr[i++] - '0');
        usize n = i - start;
        if (n == 0 || v > 255) return false;
        if (n > 1 && s.ptr[start] == '0') return false; // "01" could be read as octal
        out[part] = (u8)v;
    }
    return i == s.len;
}

static int hex_value(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static bool parse_v6(Str s, u8 out[16]) {
    u16 groups[8] = {0};
    int count = 0, gap = -1; // where "::" was, in groups
    usize i = 0;
    if (s.len >= 2 && s.ptr[0] == ':' && s.ptr[1] == ':') {
        gap = 0;
        i = 2;
        if (i == s.len) {
            memset(out, 0, 16);
            return true;
        }
    } else if (s.len && s.ptr[0] == ':') {
        return false;
    }
    while (i < s.len) {
        if (count == 8) return false;
        // An IPv4 tail: a dot in this group, which is then the last.
        Str rest = str_sub(s, i, s.len);
        usize dot = str_find_char(rest, '.'), colon = str_find_char(rest, ':');
        if (dot != STR_NPOS && (colon == STR_NPOS || dot < colon)) {
            u8 v4[4];
            if (count > 6 || !parse_v4(str_sub(s, i, s.len), v4)) return false;
            groups[count++] = (u16)(v4[0] << 8 | v4[1]);
            groups[count++] = (u16)(v4[2] << 8 | v4[3]);
            i = s.len;
            break;
        }
        u32 v = 0;
        usize start = i;
        while (i < s.len && hex_value(s.ptr[i]) >= 0 && i - start < 4)
            v = v << 4 | (u32)hex_value(s.ptr[i++]);
        if (i == start) return false;
        groups[count++] = (u16)v;
        if (i == s.len) break;
        if (s.ptr[i] != ':') return false;
        i++;
        if (i < s.len && s.ptr[i] == ':') {
            if (gap >= 0) return false; // a second "::"
            gap = count;
            i++;
            if (i == s.len) break;
        } else if (i == s.len) {
            return false; // ends with a single ':'
        }
    }
    if (gap < 0 && count != 8) return false;
    if (gap >= 0 && count > 7) return false;
    u16 full[8] = {0};
    if (gap < 0) {
        memcpy(full, groups, sizeof full);
    } else {
        int tail = count - gap;
        for (int k = 0; k < gap; k++) full[k] = groups[k];
        for (int k = 0; k < tail; k++) full[8 - tail + k] = groups[gap + k];
    }
    for (int k = 0; k < 8; k++) {
        out[2 * k] = (u8)(full[k] >> 8);
        out[2 * k + 1] = (u8)full[k];
    }
    return true;
}

bool ip_parse(Str s, IpAddr *out) {
    IpAddr ip = {0};
    if (str_find_char(s, ':') != STR_NPOS) {
        if (!parse_v6(s, ip.bytes)) return false;
        ip.family = 6;
    } else {
        if (!parse_v4(s, ip.bytes)) return false;
        ip.family = 4;
    }
    *out = ip;
    return true;
}

usize ip_format(IpAddr a, char *out, usize cap) {
    if (!cap) return 0;
    out[0] = 0;
    if (a.family == 4) {
        int n = snprintf(out, cap, "%u.%u.%u.%u", a.bytes[0], a.bytes[1], a.bytes[2], a.bytes[3]);
        return n < 0 ? 0 : MIN((usize)n, cap - 1);
    }
    if (a.family != 6) return 0;
    u16 g[8];
    for (int k = 0; k < 8; k++) g[k] = (u16)(a.bytes[2 * k] << 8 | a.bytes[2 * k + 1]);
    // ::ffff:a.b.c.d
    bool mapped = !g[0] && !g[1] && !g[2] && !g[3] && !g[4] && g[5] == 0xffff;
    if (mapped) {
        int n = snprintf(out, cap, "::ffff:%u.%u.%u.%u", a.bytes[12], a.bytes[13], a.bytes[14],
                         a.bytes[15]);
        return n < 0 ? 0 : MIN((usize)n, cap - 1);
    }
    // The longest run of zero groups, the first one on a tie, of at least two groups.
    int best = -1, best_len = 0;
    for (int k = 0; k < 8;) {
        if (g[k]) {
            k++;
            continue;
        }
        int start = k;
        while (k < 8 && !g[k]) k++;
        if (k - start > best_len) best = start, best_len = k - start;
    }
    if (best_len < 2) best = -1;
    usize n = 0;
    char tmp[IP_TEXT_MAX];
    for (int k = 0; k < 8; k++) {
        if (k == best) {
            n += (usize)snprintf(tmp + n, sizeof tmp - n, "::");
            k += best_len - 1;
            continue;
        }
        if (k > 0 && k != best + best_len) n += (usize)snprintf(tmp + n, sizeof tmp - n, ":");
        n += (usize)snprintf(tmp + n, sizeof tmp - n, "%x", g[k]);
    }
    n = MIN(n, cap - 1);
    memcpy(out, tmp, n);
    out[n] = 0;
    return n;
}

bool ip_eq(IpAddr a, IpAddr b) {
    return a.family == b.family && !memcmp(a.bytes, b.bytes, 16);
}

int ip_cmp(IpAddr a, IpAddr b) {
    if (a.family != b.family) return a.family < b.family ? -1 : 1;
    int c = memcmp(a.bytes, b.bytes, 16);
    return c < 0 ? -1 : c > 0;
}

u64 ip_hash(IpAddr a) {
    u64 h = 1469598103934665603ull ^ a.family;
    for (int i = 0; i < 16; i++) h = (h ^ a.bytes[i]) * 1099511628211ull;
    return hash_u64(h);
}

bool ip_in_prefix(IpAddr a, IpAddr net, u32 bits) {
    if (a.family != net.family || !a.family) return false;
    u32 max = a.family == 4 ? 32 : 128;
    if (bits > max) return false;
    u32 whole = bits / 8, rest = bits % 8;
    if (memcmp(a.bytes, net.bytes, whole)) return false;
    if (!rest) return true;
    u8 mask = (u8)(0xff << (8 - rest));
    return (a.bytes[whole] & mask) == (net.bytes[whole] & mask);
}

static bool in4(IpAddr a, u8 b0, u8 b1, u32 bits) {
    return ip_in_prefix(a, ip_v4(b0, b1, 0, 0), bits);
}

IpScope ip_scope(IpAddr a) {
    if (a.family == 4) {
        static const u8 zero[4] = {0}, ones[4] = {255, 255, 255, 255};
        if (!memcmp(a.bytes, zero, 4)) return IP_SCOPE_UNSPECIFIED;
        if (!memcmp(a.bytes, ones, 4)) return IP_SCOPE_BROADCAST;
        if (in4(a, 127, 0, 8)) return IP_SCOPE_LOOPBACK;
        if (in4(a, 169, 254, 16)) return IP_SCOPE_LINK_LOCAL;
        if (in4(a, 224, 0, 4)) return IP_SCOPE_MULTICAST;
        if (in4(a, 10, 0, 8) || in4(a, 172, 16, 12) || in4(a, 192, 168, 16) || in4(a, 100, 64, 10))
            return IP_SCOPE_PRIVATE;
        return IP_SCOPE_GLOBAL;
    }
    if (a.family == 6) {
        static const u8 zero[16] = {0};
        u8 one[16] = {0};
        one[15] = 1;
        if (!memcmp(a.bytes, zero, 16)) return IP_SCOPE_UNSPECIFIED;
        if (!memcmp(a.bytes, one, 16)) return IP_SCOPE_LOOPBACK;
        if (a.bytes[0] == 0xff) return IP_SCOPE_MULTICAST;
        if (a.bytes[0] == 0xfe && (a.bytes[1] & 0xc0) == 0x80) return IP_SCOPE_LINK_LOCAL;
        if ((a.bytes[0] & 0xfe) == 0xfc) return IP_SCOPE_PRIVATE;
        // An IPv4-mapped address is what its IPv4 part is.
        static const u8 mapped[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff};
        if (!memcmp(a.bytes, mapped, 12))
            return ip_scope(ip_v4(a.bytes[12], a.bytes[13], a.bytes[14], a.bytes[15]));
        return IP_SCOPE_GLOBAL;
    }
    return IP_SCOPE_UNSPECIFIED;
}

const char *ip_scope_name(IpScope scope) {
    static const char *const names[IP_SCOPE_COUNT] = {
        "global", "private", "loopback", "link-local", "multicast", "broadcast", "unspecified"};
    return (u32)scope < IP_SCOPE_COUNT ? names[scope] : "unknown";
}

bool ip_parse_prefix(Str s, IpAddr *net, u32 *bits) {
    usize slash = str_find_char(s, '/');
    IpAddr ip;
    if (!ip_parse(str_sub(s, 0, slash), &ip)) return false;
    u32 max = ip.family == 4 ? 32 : 128, b = max;
    if (slash != STR_NPOS) {
        Str digits = str_sub(s, slash + 1, s.len);
        if (!digits.len || digits.len > 3) return false;
        b = 0;
        for (usize i = 0; i < digits.len; i++) {
            if (digits.ptr[i] < '0' || digits.ptr[i] > '9') return false;
            b = b * 10 + (u32)(digits.ptr[i] - '0');
        }
        if (b > max) return false;
    }
    *net = ip;
    *bits = b;
    return true;
}

usize mac_format(const u8 mac[6], char *out, usize cap) {
    int n = snprintf(out, cap, "%02x:%02x:%02x:%02x:%02x:%02x", mac[0], mac[1], mac[2], mac[3],
                     mac[4], mac[5]);
    return n < 0 || !cap ? 0 : MIN((usize)n, cap - 1);
}
