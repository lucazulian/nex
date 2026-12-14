#include "net/craft.h"

#include <stdio.h>

typedef struct W {
    u8 *out;
    usize cap, n;
    bool overflow;
} W;

static void put(W *w, const void *p, usize n) {
    if (w->n + n > w->cap) {
        w->overflow = true;
        return;
    }
    memcpy(w->out + w->n, p, n);
    w->n += n;
}
static void u8_(W *w, u8 v) {
    put(w, &v, 1);
}
static void u16_(W *w, u16 v) {
    u8 b[2] = {(u8)(v >> 8), (u8)v};
    put(w, b, 2);
}
static void u24_(W *w, u32 v) {
    u8 b[3] = {(u8)(v >> 16), (u8)(v >> 8), (u8)v};
    put(w, b, 3);
}
static void u32_(W *w, u32 v) {
    u8 b[4] = {(u8)(v >> 24), (u8)(v >> 16), (u8)(v >> 8), (u8)v};
    put(w, b, 4);
}
// Writes a 16- or 24-bit length at `at` for what was written after it.
static void patch16(W *w, usize at) {
    if (w->overflow) return;
    usize n = w->n - at - 2;
    w->out[at] = (u8)(n >> 8), w->out[at + 1] = (u8)n;
}
static void patch24(W *w, usize at) {
    if (w->overflow) return;
    usize n = w->n - at - 3;
    w->out[at] = (u8)(n >> 16), w->out[at + 1] = (u8)(n >> 8), w->out[at + 2] = (u8)n;
}
static usize done(W *w) {
    return w->overflow ? 0 : w->n;
}

static void dns_name(W *w, const char *name) {
    const char *p = name;
    while (*p) {
        const char *dot = strchr(p, '.');
        usize n = dot ? (usize)(dot - p) : strlen(p);
        if (n > 63) n = 63;
        u8_(w, (u8)n);
        put(w, p, n);
        p += n;
        if (*p == '.') p++;
    }
    u8_(w, 0);
}

usize craft_dns_query(u8 *out, usize cap, u16 id, const char *name, u16 type) {
    W w = {out, cap, 0, false};
    u16_(&w, id);
    u16_(&w, 0x0100); // a standard query, recursion desired
    u16_(&w, 1), u16_(&w, 0), u16_(&w, 0), u16_(&w, 0);
    dns_name(&w, name);
    u16_(&w, type), u16_(&w, 1);
    return done(&w);
}

usize craft_dns_answer(u8 *out, usize cap, u16 id, const char *name, u16 type, const char *cname,
                       const IpAddr *addrs, u32 count, u8 rcode) {
    W w = {out, cap, 0, false};
    u16_(&w, id);
    u16_(&w, (u16)(0x8180 | (rcode & 0xf)));
    u16_(&w, 1), u16_(&w, (u16)(count + (cname ? 1 : 0))), u16_(&w, 0), u16_(&w, 0);
    dns_name(&w, name);
    u16_(&w, type), u16_(&w, 1);
    // Answers name the question through a pointer to it, at offset 12, as servers do.
    if (cname) {
        u16_(&w, 0xc00c), u16_(&w, 5), u16_(&w, 1), u32_(&w, 300);
        usize len_at = w.n;
        u16_(&w, 0);
        dns_name(&w, cname);
        patch16(&w, len_at);
    }
    for (u32 i = 0; i < count; i++) {
        bool v6 = addrs[i].family == 6;
        u16_(&w, 0xc00c), u16_(&w, v6 ? 28 : 1), u16_(&w, 1), u32_(&w, 60);
        u16_(&w, v6 ? 16 : 4);
        put(&w, addrs[i].bytes, v6 ? 16 : 4);
    }
    return done(&w);
}

usize craft_tls_client_hello(u8 *out, usize cap, const char *server_name, const char *alpn,
                             usize pad) {
    W w = {out, cap, 0, false};
    u8_(&w, 22), u16_(&w, 0x0301);
    usize record = w.n;
    u16_(&w, 0);
    u8_(&w, 1);
    usize hs = w.n;
    u24_(&w, 0);
    u16_(&w, 0x0303);
    for (int i = 0; i < 32; i++) u8_(&w, (u8)(i * 7 + 1)); // the random
    u8_(&w, 32);
    for (int i = 0; i < 32; i++) u8_(&w, (u8)(i * 3)); // a session id, as browsers send
    static const u16 suites[] = {0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f};
    u16_(&w, (u16)(2 * ARRAY_LEN(suites)));
    for (usize i = 0; i < ARRAY_LEN(suites); i++) u16_(&w, suites[i]);
    u8_(&w, 1), u8_(&w, 0);
    usize exts = w.n;
    u16_(&w, 0);
    // server_name
    usize n = strlen(server_name);
    u16_(&w, 0), u16_(&w, (u16)(n + 5)), u16_(&w, (u16)(n + 3)), u8_(&w, 0), u16_(&w, (u16)n);
    put(&w, server_name, n);
    // supported_versions: TLS 1.3, 1.2
    u16_(&w, 43), u16_(&w, 5), u8_(&w, 4), u16_(&w, 0x0304), u16_(&w, 0x0303);
    // ALPN
    if (alpn && *alpn) {
        u16_(&w, 16);
        usize ext = w.n;
        u16_(&w, 0);
        usize list = w.n;
        u16_(&w, 0);
        for (const char *p = alpn; *p;) {
            const char *comma = strchr(p, ',');
            usize l = comma ? (usize)(comma - p) : strlen(p);
            u8_(&w, (u8)l);
            put(&w, p, l);
            p += l + (comma ? 1 : 0);
        }
        patch16(&w, list);
        patch16(&w, ext);
    }
    // padding
    if (pad) {
        u16_(&w, 21), u16_(&w, (u16)pad);
        for (usize i = 0; i < pad; i++) u8_(&w, 0);
    }
    patch16(&w, exts);
    patch24(&w, hs);
    patch16(&w, record);
    return done(&w);
}

usize craft_tls_server_hello(u8 *out, usize cap, const char *alpn) {
    W w = {out, cap, 0, false};
    u8_(&w, 22), u16_(&w, 0x0303);
    usize record = w.n;
    u16_(&w, 0);
    u8_(&w, 2);
    usize hs = w.n;
    u24_(&w, 0);
    u16_(&w, 0x0303);
    for (int i = 0; i < 32; i++) u8_(&w, (u8)(255 - i));
    u8_(&w, 32);
    for (int i = 0; i < 32; i++) u8_(&w, (u8)(i * 3));
    u16_(&w, 0x1301), u8_(&w, 0);
    usize exts = w.n;
    u16_(&w, 0);
    u16_(&w, 43), u16_(&w, 2), u16_(&w, 0x0304);
    if (alpn && *alpn) {
        usize l = strlen(alpn);
        u16_(&w, 16), u16_(&w, (u16)(l + 3)), u16_(&w, (u16)(l + 1)), u8_(&w, (u8)l);
        put(&w, alpn, l);
    }
    patch16(&w, exts);
    patch24(&w, hs);
    patch16(&w, record);
    // What follows in TLS 1.3 is encrypted: a record of application data.
    u8_(&w, 23), u16_(&w, 0x0303), u16_(&w, 64);
    for (int i = 0; i < 64; i++) u8_(&w, (u8)(i * 37 + 11));
    return done(&w);
}

usize craft_http_request(u8 *out, usize cap, const char *method, const char *path,
                         const char *host) {
    int n = snprintf((char *)out, cap,
                     "%s %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: nex-demo/1.0\r\n"
                     "Accept: */*\r\nConnection: keep-alive\r\n\r\n",
                     method, path, host);
    return n < 0 || (usize)n >= cap ? 0 : (usize)n;
}

usize craft_http_response(u8 *out, usize cap, u16 status, const char *reason, const char *type,
                          const char *body) {
    usize blen = strlen(body);
    int n = snprintf((char *)out, cap,
                     "HTTP/1.1 %u %s\r\nContent-Type: %s\r\nContent-Length: %zu\r\n"
                     "Server: example\r\n\r\n%s",
                     status, reason, type, blen, body);
    return n < 0 || (usize)n >= cap ? 0 : (usize)n;
}
