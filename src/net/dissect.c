#include "net/dissect.h"

#include "net/addr.h"

#include <stdio.h>

const char *app_proto_name(AppProto p) {
    static const char *const names[APP_COUNT] = {"", "DNS", "HTTP", "TLS", "QUIC"};
    return (u32)p < APP_COUNT ? names[p] : "";
}

static u16 be16(const u8 *p) {
    return (u16)(p[0] << 8 | p[1]);
}

static void clear(Dissection *out) {
    memset(out, 0, sizeof *out);
}

// Copies text that comes from the network, keeping printable ASCII and replacing the rest, so
// what is shown is never a control character or broken UTF-8.
static usize copy_text(char *out, usize cap, const u8 *s, usize n) {
    ASSERT(cap > 0);
    usize k = 0;
    for (usize i = 0; i < n && k + 1 < cap; i++)
        out[k++] = s[i] >= 0x20 && s[i] < 0x7f ? (char)s[i] : '?';
    out[k] = 0;
    return k;
}

// --- DNS ------------------------------------------------------------------------------------

// Reads a name at *at into out ("api.example.com"), following compression pointers a bounded
// number of times; *at moves past the name where it was written. False when malformed.
static bool dns_name(const u8 *d, usize len, usize *at, char *out, usize cap) {
    usize pos = *at, written = 0;
    bool jumped = false;
    out[0] = 0; // mutate: ignore (only read when the name is good, and then written over)
    for (int hops = 0; hops < 32; hops++) {
        if (pos >= len) return false;
        u8 n = d[pos];
        if (n == 0) {
            if (!jumped) *at = pos + 1;
            if (!written) snprintf(out, cap, "."); // the root
            return true;
        }
        if ((n & 0xc0) == 0xc0) {
            if (pos + 1 >= len) return false;
            usize target = (usize)(n & 0x3f) << 8 | d[pos + 1];
            if (!jumped) *at = pos + 2;
            jumped = true;
            // Pointers go backwards, so they cannot loop. (One to itself would, until the hops
            // run out: refused either way.)
            if (target >= pos) return false; // mutate: ignore (as above)
            pos = target;
            continue;
        }
        if (n & 0xc0) return false;
        // A label ending exactly at the end has no terminator after it: refused one hop later.
        if (pos + 1 + n > len) return false; // mutate: ignore (as above)
        if (written && written + 1 < cap) out[written++] = '.';
        written += copy_text(out + written, cap - written, d + pos + 1, n);
        pos += 1 + n;
    }
    return false;
}

static const char *dns_type_name(u16 t, char *buf, usize cap) {
    switch (t) {
    case 1:
        return "A";
    case 2:
        return "NS";
    case 5:
        return "CNAME";
    case 6:
        return "SOA";
    case 12:
        return "PTR";
    case 15:
        return "MX";
    case 16:
        return "TXT";
    case 28:
        return "AAAA";
    case 33:
        return "SRV";
    case 64:
        return "SVCB";
    case 65:
        return "HTTPS";
    case 255:
        return "ANY";
    default:
        snprintf(buf, cap, "TYPE%u", t);
        return buf;
    }
}

static void append(char *out, usize cap, const char *s) {
    usize n = strlen(out);
    // out is terminated inside cap, so n < cap always: the test only documents it.
    if (n < cap) snprintf(out + n, cap - n, "%s", s); // mutate: ignore (as above)
}

bool dissect_dns(const u8 *d, usize len, Dissection *out) {
    clear(out);
    if (len < 12) return false;
    u16 flags = be16(d + 2), qd = be16(d + 4), an = be16(d + 6);
    bool response = (flags & 0x8000) != 0;
    u8 rcode = flags & 0xf;
    // Bit 0 of the opcode does not decide "more than 5": masking it off changes nothing.
    u8 opcode = (flags >> 11) & 0xf; // mutate: ignore (as above)
    if (opcode > 5 || qd > 32 || an > 256) return false;
    usize at = 12;
    char qname[128] = "";
    char tbuf[16]; // mutate: ignore (any size that holds "TYPE65535")
    u16 qtype = 0;
    for (u16 i = 0; i < qd; i++) {
        char name[128];
        if (!dns_name(d, len, &at, name, sizeof name) || at + 4 > len) return false;
        if (i == 0) {
            snprintf(qname, sizeof qname, "%s", name);
            qtype = be16(d + at);
        }
        at += 4;
    }
    out->proto = APP_DNS;
    out->request = !response;
    snprintf(out->host, sizeof out->host, "%s", qname);
    const char *tname = dns_type_name(qtype, tbuf, sizeof tbuf);
    if (!response) {
        snprintf(out->summary, sizeof out->summary, "query %s %s", tname, qd ? qname : "(none)");
        return true;
    }
    if (rcode == 3) {
        snprintf(out->summary, sizeof out->summary, "answer %s %s: no such name", tname, qname);
        return true;
    }
    if (rcode) {
        snprintf(out->summary, sizeof out->summary, "answer %s %s: error %u", tname, qname, rcode);
        return true;
    }
    snprintf(out->summary, sizeof out->summary, "answer %s %s:", tname, qname);
    u32 shown = 0;
    for (u16 i = 0; i < an; i++) {
        char name[128];
        if (!dns_name(d, len, &at, name, sizeof name)) break;
        // A record ending right after its fixed part has no data to show: stopping there or
        // not is the same.
        if (at + 10 > len) break; // mutate: ignore (as above)
        u16 type = be16(d + at), rdlen = be16(d + at + 8);
        at += 10;
        if (at + rdlen > len) break;
        char value[140] = "";
        if (type == 1 && rdlen == 4) {
            ip_format(ip_v4(d[at], d[at + 1], d[at + 2], d[at + 3]), value, sizeof value);
        } else if (type == 28 && rdlen == 16) {
            ip_format(ip_v6(d + at), value, sizeof value);
        } else if (type == 5 || type == 12 || type == 2) {
            usize p = at;
            char target[128];
            if (dns_name(d, len, &p, target, sizeof target))
                snprintf(value, sizeof value, "%s %s", dns_type_name(type, tbuf, sizeof tbuf),
                         target);
        }
        at += rdlen;
        if (!value[0]) continue; // mutate: ignore (a value is never one character long)
        if (shown == 3) {
            append(out->summary, sizeof out->summary, " …");
            break;
        }
        append(out->summary, sizeof out->summary, shown ? ", " : " ");
        append(out->summary, sizeof out->summary, value);
        shown++;
    }
    if (!shown) append(out->summary, sizeof out->summary, " no address");
    return true;
}

// --- HTTP -----------------------------------------------------------------------------------

static const char *const k_methods[] = {"GET",   "POST",     "PUT",    "DELETE",
                                        "HEAD",  "OPTIONS",  "PATCH",  "CONNECT",
                                        "TRACE", "M-SEARCH", "NOTIFY", "SUBSCRIBE"};

// The line at *at, without its CR LF; false when there is no whole line.
static bool http_line(const u8 *d, usize len, usize *at, usize *start, usize *n) {
    usize i = *at;
    while (i < len && d[i] != '\n') i++;
    if (i >= len) return false;
    *start = *at;
    *n = i - *at;
    // An empty line follows a '\n' (or is the first): the && only keeps d[-1] from being read.
    if (*n && d[*start + *n - 1] == '\r') (*n)--; // mutate: ignore (as above)
    *at = i + 1;
    return true;
}

static bool starts(const u8 *d, usize len, const char *s) {
    usize n = strlen(s);
    return len >= n && !memcmp(d, s, n);
}

bool dissect_http(const u8 *d, usize len, Dissection *out) {
    clear(out);
    const char *method = NULL;
    for (usize i = 0; i < ARRAY_LEN(k_methods) && !method; i++) {
        usize n = strlen(k_methods[i]);
        if (len > n && !memcmp(d, k_methods[i], n) && d[n] == ' ') method = k_methods[i];
    }
    bool response = starts(d, len, "HTTP/1.");
    if (!method && !response) return false;
    usize at = 0, ls, ln;
    // The first line, whole or as far as the bytes go (and then there are no headers: no line
    // ends).
    if (!http_line(d, len, &at, &ls, &ln)) ln = len;
    out->proto = APP_HTTP;
    out->request = method != NULL;
    char line[160];
    copy_text(line, sizeof line, d, ln);
    if (method) {
        // "GET /path HTTP/1.1": the method and the target.
        char *end = strstr(line, " HTTP/");
        if (end) *end = 0;
        snprintf(out->summary, sizeof out->summary, "%s", line);
    } else {
        snprintf(out->summary, sizeof out->summary, "%s", line);
    }
    // Headers: Host for a request, Content-Type for a response.
    while (http_line(d, len, &at, &ls, &ln) && ln) {
        const u8 *h = d + ls;
        if (ln > 5 && (h[0] == 'H' || h[0] == 'h') && (h[1] == 'o' || h[1] == 'O') &&
            (h[2] == 's' || h[2] == 'S') && (h[3] == 't' || h[3] == 'T') && h[4] == ':') {
            usize v = 5;
            while (v < ln && h[v] == ' ') v++; // mutate: ignore (h[ln] is '\r' or '\n')
            copy_text(out->host, sizeof out->host, h + v, ln - v);
        }
        if (!method && ln > 13 && !memcmp(h, "Content-Type:", 13)) {
            char type[64];
            usize v = 13;
            while (v < ln && h[v] == ' ') v++; // mutate: ignore (h[ln] is '\r' or '\n')
            copy_text(type, sizeof type, h + v, ln - v);
            char *semi = strchr(type, ';');
            if (semi) *semi = 0;
            append(out->summary, sizeof out->summary, " · ");
            append(out->summary, sizeof out->summary, type);
        }
    }
    if (method && out->host[0]) {
        append(out->summary, sizeof out->summary, " · ");
        append(out->summary, sizeof out->summary, out->host);
    }
    return true;
}

// --- TLS ------------------------------------------------------------------------------------

static const char *tls_version_name(u16 v) {
    switch (v) {
    case 0x0304:
        return "TLS 1.3";
    case 0x0303:
        return "TLS 1.2";
    case 0x0302:
        return "TLS 1.1";
    case 0x0301:
        return "TLS 1.0";
    default:
        return "TLS";
    }
}

// The ALPN extension's list, "h2, http/1.1".
static void tls_alpn(const u8 *e, usize n, char *out, usize cap) {
    // With 2 bytes the list is empty: refusing it changes nothing.
    if (n < 2) return; // mutate: ignore (as above)
    usize list = be16(e), at = 2;
    usize room = n - 2;
    if (list > room) list = room; // mutate: ignore (equal or not, the same list)
    while (at < 2 + list) {
        usize l = e[at++];
        if (at + l > 2 + list) break;
        char proto[32];
        copy_text(proto, sizeof proto, e + at, l);
        if (out[0]) append(out, cap, ", ");
        append(out, cap, proto);
        at += l;
    }
}

bool dissect_tls(const u8 *d, usize len, Dissection *out) {
    clear(out);
    if (len < 9 || d[0] != 22 || d[1] != 3) return false;
    // The handshake message, as far as the bytes go: it may run past the first record.
    const u8 *h = d + 5;
    usize hl = len - 5;
    u8 type = h[0];
    if (type != 1 && type != 2) return false;
    usize msg = (usize)h[1] << 16 | (usize)h[2] << 8 | h[3];
    usize end = MIN(hl, 4 + msg);
    out->proto = APP_TLS;
    out->request = type == 1;
    usize at = 4 + 2 + 32; // version, random
    if (at >= end) goto done;
    at += 1 + h[at]; // session id
    if (type == 1) {
        // Exactly 2 bytes left: no suites after them, and the next check stops it.
        if (at + 2 > end) goto done; // mutate: ignore (as above)
        at += 2 + be16(h + at);      // cipher suites
        if (at >= end) goto done;
        at += 1 + h[at]; // compression methods
    } else {
        at += 2 + 1; // the cipher and the compression chosen
    }
    if (at + 2 > end) goto done;
    {
        usize ext_end = MIN(end, at + 2 + be16(h + at));
        at += 2;
        u16 version = 0;
        // An empty extension at the very end says nothing: reading it or not is the same.
        while (at + 4 <= ext_end) { // mutate: ignore (as above)
            u16 et = be16(h + at), el = be16(h + at + 2);
            const u8 *e = h + at + 4;
            usize avail = MIN((usize)el, ext_end - (at + 4));
            if (et == 0 && type == 1 && avail >= 5) {
                // server_name: a list of (type, name); the host name is type 0.
                usize nl = be16(e + 3);
                if (e[2] == 0 && 5 + nl <= avail) copy_text(out->host, sizeof out->host, e + 5, nl);
            } else if (et == 16) {
                tls_alpn(e, avail, out->alpn, sizeof out->alpn);
            } else if (et == 43 && type == 2 && avail >= 2) {
                version = be16(e);
            }
            at += 4 + el;
        }
        if (type == 2)
            snprintf(out->summary, sizeof out->summary, "ServerHello %s",
                     tls_version_name(version ? version : be16(h + 4)));
    }
done:
    if (type == 1)
        snprintf(out->summary, sizeof out->summary, "ClientHello %s",
                 out->host[0] ? out->host : "(no server name)");
    else if (!out->summary[0]) // mutate: ignore (a summary is never one character long)
        snprintf(out->summary, sizeof out->summary, "ServerHello");
    if (out->alpn[0]) {
        append(out->summary, sizeof out->summary, " · ");
        append(out->summary, sizeof out->summary, out->alpn);
    }
    return true;
}

// --- QUIC -----------------------------------------------------------------------------------

bool dissect_quic(const u8 *d, usize len, Dissection *out) {
    clear(out);
    if (len < 1 || !(d[0] & 0x40)) return false; // the fixed bit
    out->proto = APP_QUIC;
    if (!(d[0] & 0x80)) {
        snprintf(out->summary, sizeof out->summary, "QUIC 1-RTT (encrypted)");
        return true;
    }
    if (len < 5) return false;
    u32 version = (u32)d[1] << 24 | (u32)d[2] << 16 | (u32)d[3] << 8 | d[4];
    if (version == 0) {
        snprintf(out->summary, sizeof out->summary, "QUIC version negotiation");
        return true;
    }
    static const char *const kinds[4] = {"Initial", "0-RTT", "Handshake", "Retry"};
    u32 kind = (d[0] >> 4) & 3;
    if (version == 0x6b3343cf) kind = (kind + 3) % 4; // version 2 numbers its kinds otherwise
    const char *vname = version == 1 ? "v1" : version == 0x6b3343cf ? "v2" : "draft";
    out->request = kind == 0;
    snprintf(out->summary, sizeof out->summary, "QUIC %s %s", kinds[kind], vname);
    return true;
}

// --- choosing -------------------------------------------------------------------------------

static bool either(u16 a, u16 b, u16 port) {
    return a == port || b == port;
}

bool dissect(Protocol proto, u16 sp, u16 dp, const u8 *d, usize len, Dissection *out) {
    clear(out);
    if (!len) return false;
    if (proto == PROTO_UDP) {
        if (either(sp, dp, 53) || either(sp, dp, 5353) || either(sp, dp, 5355))
            return dissect_dns(d, len, out);
        if (either(sp, dp, 443) && dissect_quic(d, len, out)) return true;
        return dissect_http(d, len, out); // SSDP and other HTTP over UDP
    }
    if (proto != PROTO_TCP) return false;
    if (either(sp, dp, 53)) {
        // Fewer than 2 bytes after the length is no message at all, whatever the bound.
        if (len <= 2) return false; // mutate: ignore (as above)
        usize n = be16(d);
        return dissect_dns(d + 2, MIN(n, len - 2), out);
    }
    if (dissect_tls(d, len, out)) return true;
    return dissect_http(d, len, out);
}
