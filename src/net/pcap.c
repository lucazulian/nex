#include "net/pcap.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

enum {
    PCAP_MAGIC_US = 0xa1b2c3d4u,
    PCAP_MAGIC_NS = 0xa1b23c4du,
    PCAPNG_SHB = 0x0a0d0d0au,
    PCAPNG_BOM = 0x1a2b3c4du,
    PCAPNG_IDB = 1,
    PCAPNG_PB = 2, // obsolete packet block
    PCAPNG_SPB = 3,
    PCAPNG_EPB = 6,
};

static u32 swap32(u32 v) {
    return (v >> 24) | ((v >> 8) & 0xff00) | ((v << 8) & 0xff0000) | (v << 24);
}
static u16 swap16(u16 v) {
    return (u16)(v >> 8 | v << 8);
}
static u32 rd32(const CapReader *r, const u8 *p) {
    u32 v;
    memcpy(&v, p, 4);
    return r->swapped ? swap32(v) : v;
}
static u16 rd16(const CapReader *r, const u8 *p) {
    u16 v;
    memcpy(&v, p, 2);
    return r->swapped ? swap16(v) : v;
}

static long fail(CapReader *r, const char *why) {
    snprintf(r->error, sizeof r->error, "%s", why);
    return -1;
}

void capfile_reader_init(CapReader *r) {
    memset(r, 0, sizeof *r);
}

// ticks of 1/units seconds, in nanoseconds, without overflowing for any count of ticks a
// file can hold.
static u64 ticks_to_ns(u64 ticks, u64 units) {
    if (!units) return 0;
    return (u64)((u128)ticks * 1000000000u / units);
}

static long classic_header(CapReader *r, const u8 *d, usize len, CapRecord *rec) {
    if (len < 24) return 0;
    u32 magic;
    memcpy(&magic, d, 4);
    if (magic == PCAP_MAGIC_US || magic == PCAP_MAGIC_NS) {
        r->swapped = false;
    } else if (swap32(magic) == PCAP_MAGIC_US || swap32(magic) == PCAP_MAGIC_NS) {
        r->swapped = true;
        magic = swap32(magic);
    } else {
        return fail(r, "not a capture file");
    }
    r->nanos = magic == PCAP_MAGIC_NS;
    if (rd16(r, d + 4) != 2) return fail(r, "unsupported pcap version");
    r->snaplen = rd32(r, d + 16);
    r->link = rd32(r, d + 20) & 0x03ffffff; // the high bits say how FCS is kept
    r->format = CAPFILE_PCAP;
    memset(rec, 0, sizeof *rec);
    return 24;
}

static long classic_record(CapReader *r, const u8 *d, usize len, CapRecord *rec) {
    if (len < 16) return 0;
    u32 sec = rd32(r, d), frac = rd32(r, d + 4), caplen = rd32(r, d + 8), wire = rd32(r, d + 12);
    if (caplen > CAPFILE_MAX_RECORD) return fail(r, "a record is larger than any frame");
    if (len < 16 + (usize)caplen) return 0;
    if (frac >= (r->nanos ? 1000000000u : 1000000u)) return fail(r, "a timestamp is malformed");
    rec->ts_ns = (u64)sec * 1000000000u + (r->nanos ? frac : (u64)frac * 1000u);
    rec->link = r->link;
    rec->caplen = caplen;
    rec->wire_len = MAX(wire, caplen);
    rec->data = d + 16;
    return 16 + (long)caplen;
}

static u64 tsresol_units(u8 v) {
    u32 exp = v & 0x7f;
    if (v & 0x80) return exp < 64 ? (u64)1 << exp : 0;
    if (exp > 19) return 0;
    u64 units = 1;
    while (exp--) units *= 10;
    return units;
}

static bool idb(CapReader *r, const u8 *body, usize len) {
    if (len < 8) return false;
    if (r->iface_count == CAPFILE_MAX_INTERFACES) return false;
    u32 i = r->iface_count++;
    r->ifaces[i].link = rd16(r, body);
    r->ifaces[i].units_per_s = 1000000;
    // Options: code, length, value padded to 4 bytes; code 0 ends them.
    for (usize at = 8; at + 4 <= len;) {
        u16 code = rd16(r, body + at), olen = rd16(r, body + at + 2);
        at += 4;
        if (code == 0) break;
        if (at + olen > len) return false;
        if (code == 9 && olen >= 1) {
            u64 units = tsresol_units(body[at]);
            if (!units) return false;
            r->ifaces[i].units_per_s = units;
        }
        at += ALIGN_UP((usize)olen, 4);
    }
    return true;
}

static long ng_block(CapReader *r, const u8 *d, usize len, CapRecord *rec) {
    if (len < 12) return 0;
    u32 type;
    memcpy(&type, d, 4); // the section header's type reads the same in both orders
    if (type == PCAPNG_SHB) {
        u32 bom;
        memcpy(&bom, d + 8, 4);
        if (bom == PCAPNG_BOM)
            r->swapped = false;
        else if (swap32(bom) == PCAPNG_BOM)
            r->swapped = true;
        else
            return fail(r, "a pcapng section has no byte-order mark");
    } else {
        type = rd32(r, d);
    }
    u32 total = rd32(r, d + 4);
    if (total < 12 || total % 4 || total > CAPFILE_MAX_RECORD + 64)
        return fail(r, "a pcapng block has an impossible length");
    if (len < total) return 0;
    if (rd32(r, d + total - 4) != total) return fail(r, "a pcapng block's lengths disagree");
    const u8 *body = d + 8;
    usize blen = total - 12;
    memset(rec, 0, sizeof *rec);
    switch (type) {
    case PCAPNG_SHB:
        if (blen < 16 || rd16(r, body + 4) != 1) return fail(r, "unsupported pcapng version");
        r->iface_count = 0; // interfaces belong to their section
        r->format = CAPFILE_PCAPNG;
        break;
    case PCAPNG_IDB:
        if (!idb(r, body, blen)) return fail(r, "a pcapng interface is malformed");
        break;
    case PCAPNG_EPB:
    case PCAPNG_PB: {
        if (blen < 20) return fail(r, "a pcapng packet block is too short");
        u32 iface = type == PCAPNG_EPB ? rd32(r, body) : rd16(r, body);
        if (iface >= r->iface_count) return fail(r, "a packet names an unknown interface");
        u64 ticks = (u64)rd32(r, body + 4) << 32 | rd32(r, body + 8);
        u32 caplen = rd32(r, body + 12), wire = rd32(r, body + 16);
        if (caplen > blen - 20) return fail(r, "a packet is longer than its block");
        rec->ts_ns = ticks_to_ns(ticks, r->ifaces[iface].units_per_s);
        rec->link = r->ifaces[iface].link;
        rec->caplen = caplen;
        rec->wire_len = MAX(wire, caplen);
        rec->data = body + 20;
        break;
    }
    case PCAPNG_SPB: {
        if (blen < 4) return fail(r, "a pcapng packet block is too short");
        if (!r->iface_count) return fail(r, "a packet names an unknown interface");
        u32 wire = rd32(r, body);
        u32 caplen = (u32)MIN((usize)wire, blen - 4);
        rec->link = r->ifaces[0].link;
        rec->caplen = caplen;
        rec->wire_len = wire;
        rec->data = body + 4;
        break;
    }
    default:
        break; // statistics, name resolution, custom blocks: nothing to show
    }
    return (long)total;
}

long capfile_next(CapReader *r, const u8 *d, usize len, CapRecord *rec) {
    if (r->error[0]) return -1;
    if (r->format == CAPFILE_UNKNOWN) {
        if (len < 4) return 0;
        u32 type;
        memcpy(&type, d, 4);
        if (type == PCAPNG_SHB) return ng_block(r, d, len, rec);
        return classic_header(r, d, len, rec);
    }
    if (r->format == CAPFILE_PCAP) return classic_record(r, d, len, rec);
    return ng_block(r, d, len, rec);
}

bool capfile_open(CapFile *cf, const char *path, char *error, usize cap) {
    memset(cf, 0, sizeof *cf);
    capfile_reader_init(&cf->reader);
    cf->f = fopen(path, "rb");
    if (!cf->f) {
        snprintf(error, cap, "%s", strerror(errno));
        return false;
    }
    struct stat st;
    if (fstat(fileno(cf->f), &st) == 0) cf->size = (u64)st.st_size;
    cf->cap = 1u << 20;
    cf->buf = malloc(cf->cap);
    ASSERT(cf->buf);
    // Read the start now, so a file that is not a capture is refused at once.
    CapRecord rec;
    cf->len = fread(cf->buf, 1, cf->cap, cf->f);
    cf->read = cf->len;
    cf->eof = cf->len < cf->cap;
    long n = capfile_next(&cf->reader, cf->buf, cf->len, &rec);
    if (n <= 0) {
        snprintf(error, cap, "%s", n < 0 ? cf->reader.error : "the file is too short");
        capfile_close(cf);
        return false;
    }
    cf->at = (usize)n;
    return true;
}

bool capfile_read(CapFile *cf, CapRecord *rec) {
    for (;;) {
        long n = capfile_next(&cf->reader, cf->buf + cf->at, cf->len - cf->at, rec);
        if (n < 0) return false;
        if (n > 0) {
            cf->at += (usize)n;
            if (rec->data) return true;
            continue;
        }
        if (cf->eof) {
            if (cf->at < cf->len)
                snprintf(cf->reader.error, sizeof cf->reader.error,
                         "the file ends in the middle of a record");
            return false;
        }
        memmove(cf->buf, cf->buf + cf->at, cf->len - cf->at);
        cf->len -= cf->at;
        cf->at = 0;
        usize got = fread(cf->buf + cf->len, 1, cf->cap - cf->len, cf->f);
        cf->len += got;
        cf->read += got;
        if (cf->len < cf->cap) cf->eof = feof(cf->f) || ferror(cf->f) || !got;
    }
}

void capfile_close(CapFile *cf) {
    if (cf->f) fclose(cf->f);
    free(cf->buf);
    memset(cf, 0, sizeof *cf);
}

static void put_u32(ByteBuf *out, u32 v) {
    array_append(out, (u8 *)&v, 4);
}
static void put_u16(ByteBuf *out, u16 v) {
    array_append(out, (u8 *)&v, 2);
}

void pcap_write_header(ByteBuf *out, u32 link, u32 snaplen) {
    put_u32(out, PCAP_MAGIC_US);
    put_u16(out, 2);
    put_u16(out, 4);
    put_u32(out, 0); // thiszone
    put_u32(out, 0); // sigfigs
    put_u32(out, snaplen);
    put_u32(out, link);
}

void pcap_write_record(ByteBuf *out, u64 ts_ns, const u8 *data, u32 caplen, u32 wire_len) {
    put_u32(out, (u32)(ts_ns / 1000000000u));
    put_u32(out, (u32)(ts_ns % 1000000000u / 1000u));
    put_u32(out, caplen);
    put_u32(out, MAX(wire_len, caplen));
    array_append(out, data, (usize)caplen);
}

bool pcap_writer_open(PcapWriter *w, const char *path, u32 link, u32 snaplen) {
    memset(w, 0, sizeof *w);
    w->f = fopen(path, "wb");
    if (!w->f) return false;
    ByteBuf b = {0};
    pcap_write_header(&b, link, snaplen);
    w->failed = fwrite(b.items, 1, b.len, w->f) != b.len;
    array_free(&b);
    return !w->failed;
}

void pcap_writer_add(PcapWriter *w, u64 ts_ns, const u8 *data, u32 caplen, u32 wire_len) {
    if (!w->f || w->failed) return;
    u8 header[16];
    u32 v[4] = {(u32)(ts_ns / 1000000000u), (u32)(ts_ns % 1000000000u / 1000u), caplen,
                MAX(wire_len, caplen)};
    memcpy(header, v, 16);
    if (fwrite(header, 1, 16, w->f) != 16 || fwrite(data, 1, caplen, w->f) != caplen)
        w->failed = true;
    w->records++;
}

bool pcap_writer_close(PcapWriter *w) {
    if (!w->f) return false;
    bool ok = !w->failed;
    if (fclose(w->f) != 0) ok = false;
    w->f = NULL;
    return ok;
}
