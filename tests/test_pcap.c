#include "test.h"

#include "net/packet.h"
#include "net/pcap.h"
#include "platform/os.h"

#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

static void put32(ByteBuf *b, u32 v) {
    array_append(b, (u8 *)&v, 4);
}
static void put16(ByteBuf *b, u16 v) {
    array_append(b, (u8 *)&v, 2);
}

// Reads every record of an in-memory file; returns how many, -1 on an error.
static int read_all(const ByteBuf *b, CapRecord *recs, int cap, CapReader *r) {
    capfile_reader_init(r);
    usize at = 0;
    int count = 0;
    for (;;) {
        CapRecord rec;
        long n = capfile_next(r, b->items + at, b->len - at, &rec);
        if (n < 0) return -1;
        if (n == 0) return count;
        at += (usize)n;
        if (rec.data && count < cap) recs[count++] = rec;
    }
}

TEST(pcap_round_trip_in_memory) {
    ByteBuf b = {0};
    pcap_write_header(&b, LINK_ETHERNET, 65535);
    u8 frame[] = {1, 2, 3, 4, 5};
    pcap_write_record(&b, 1700000000123456000ull, frame, 5, 60);
    pcap_write_record(&b, 1700000001000000000ull, frame, 3, 3);
    CapReader r;
    CapRecord recs[4];
    CHECK_EQ(read_all(&b, recs, 4, &r), 2);
    CHECK_EQ(r.format, CAPFILE_PCAP);
    CHECK_EQ(r.link, LINK_ETHERNET);
    CHECK_EQ(recs[0].ts_ns, 1700000000123456000ull);
    CHECK_EQ(recs[0].caplen, 5);
    CHECK_EQ(recs[0].wire_len, 60);
    CHECK(!memcmp(recs[0].data, frame, 5));
    CHECK_EQ(recs[1].caplen, 3);
    array_free(&b);
}

TEST(pcap_reads_the_other_byte_order_and_nanoseconds) {
    ByteBuf b = {0};
    // A big-endian file with nanosecond timestamps, written by hand.
    static const u8 header[] = {0xa1, 0xb2, 0x3c, 0x4d, 0, 2, 0,    4,    0, 0, 0, 0,
                                0,    0,    0,    0,    0, 0, 0xff, 0xff, 0, 0, 0, 101};
    array_append(&b, header, sizeof header);
    static const u8 rec[] = {0, 0, 0, 10, 0, 0, 0, 7, 0, 0, 0, 2, 0, 0, 0, 2, 0x45, 0};
    array_append(&b, rec, sizeof rec);
    CapReader r;
    CapRecord recs[2];
    CHECK_EQ(read_all(&b, recs, 2, &r), 1);
    u16 one = 1;
    u8 first;
    memcpy(&first, &one, 1);
    CHECK(r.swapped == (first == 1)); // swapped on a little-endian machine
    CHECK(r.nanos);
    CHECK_EQ(r.link, LINK_RAW);
    CHECK_EQ(recs[0].ts_ns, 10000000007ull);
    array_free(&b);
}

TEST(pcap_refuses_what_is_not_a_capture) {
    ByteBuf b = {0};
    array_append(&b, (const u8 *)"GIF89a this is not a capture file", 33);
    CapReader r;
    CapRecord recs[1];
    CHECK_EQ(read_all(&b, recs, 1, &r), -1);
    CHECK(strstr(r.error, "not a capture") != NULL);
    array_free(&b);
}

TEST(pcap_refuses_a_record_larger_than_any_frame) {
    ByteBuf b = {0};
    pcap_write_header(&b, LINK_ETHERNET, 65535);
    put32(&b, 0), put32(&b, 0), put32(&b, 0x7fffffff), put32(&b, 0x7fffffff);
    CapReader r;
    CapRecord recs[1];
    CHECK_EQ(read_all(&b, recs, 1, &r), -1);
    array_free(&b);
}

// A pcapng section with two interfaces, the second in nanoseconds, an enhanced packet on
// each, a simple packet, and a block of a kind the reader skips.
static void pcapng_sample(ByteBuf *b) {
    put32(b, 0x0a0d0d0a), put32(b, 28), put32(b, 0x1a2b3c4d), put16(b, 1), put16(b, 0);
    put32(b, 0xffffffff), put32(b, 0xffffffff), put32(b, 28);
    put32(b, 1), put32(b, 20), put16(b, LINK_ETHERNET), put16(b, 0), put32(b, 65535), put32(b, 20);
    // Interface 1: raw IP, if_tsresol 9 (nanoseconds).
    put32(b, 1), put32(b, 32), put16(b, LINK_RAW), put16(b, 0), put32(b, 65535);
    put16(b, 9), put16(b, 1), put32(b, 9), put16(b, 0), put16(b, 0), put32(b, 32);
    // An enhanced packet on interface 0: 3 bytes, padded to 4.
    put32(b, 6), put32(b, 36), put32(b, 0), put32(b, 0), put32(b, 1500000), put32(b, 3),
        put32(b, 3);
    put32(b, 0x00030201), put32(b, 36);
    // On interface 1, in nanoseconds.
    put32(b, 6), put32(b, 36), put32(b, 1), put32(b, 0), put32(b, 1500000), put32(b, 4),
        put32(b, 4);
    put32(b, 0x04030201), put32(b, 36);
    // A name resolution block, skipped.
    put32(b, 4), put32(b, 16), put32(b, 0), put32(b, 16);
    // A simple packet: interface 0, no timestamp.
    put32(b, 3), put32(b, 20), put32(b, 2), put32(b, 0x0000aaaa), put32(b, 20);
}

TEST(pcapng_reads_interfaces_and_their_resolutions) {
    ByteBuf b = {0};
    pcapng_sample(&b);
    CapReader r;
    CapRecord recs[8];
    CHECK_EQ(read_all(&b, recs, 8, &r), 3);
    CHECK_EQ(r.format, CAPFILE_PCAPNG);
    CHECK_EQ(r.iface_count, 2);
    CHECK_EQ(recs[0].link, LINK_ETHERNET);
    CHECK_EQ(recs[0].ts_ns, 1500000000ull); // 1.5 s in microseconds
    CHECK_EQ(recs[0].caplen, 3);
    CHECK_EQ(recs[1].link, LINK_RAW);
    CHECK_EQ(recs[1].ts_ns, 1500000ull);
    CHECK_EQ(recs[2].caplen, 2);
    CHECK_EQ(recs[2].wire_len, 2);
    array_free(&b);
}

TEST(pcapng_refuses_a_packet_of_an_unknown_interface) {
    ByteBuf b = {0};
    put32(&b, 0x0a0d0d0a), put32(&b, 28), put32(&b, 0x1a2b3c4d), put16(&b, 1), put16(&b, 0);
    put32(&b, 0xffffffff), put32(&b, 0xffffffff), put32(&b, 28);
    put32(&b, 6), put32(&b, 32), put32(&b, 3), put32(&b, 0), put32(&b, 0), put32(&b, 0),
        put32(&b, 0), put32(&b, 32);
    CapReader r;
    CapRecord recs[1];
    CHECK_EQ(read_all(&b, recs, 1, &r), -1);
    CHECK(strstr(r.error, "unknown interface") != NULL);
    array_free(&b);
}

TEST(pcapng_refuses_lengths_that_disagree) {
    ByteBuf b = {0};
    put32(&b, 0x0a0d0d0a), put32(&b, 28), put32(&b, 0x1a2b3c4d), put16(&b, 1), put16(&b, 0);
    put32(&b, 0xffffffff), put32(&b, 0xffffffff), put32(&b, 24);
    CapReader r;
    CapRecord recs[1];
    CHECK_EQ(read_all(&b, recs, 1, &r), -1);
    array_free(&b);
}

TEST(capfile_reads_a_file_in_pieces_and_tells_it_is_cut) {
    char path[] = "/tmp/nex-test-XXXXXX";
    CHECK(os_temp_file(path));
    PcapWriter w;
    CHECK(pcap_writer_open(&w, path, LINK_RAW, 65535));
    u8 *big = calloc(1, 200000);
    // More than the reader's first block, so it has to read again.
    for (int i = 0; i < 12; i++) pcap_writer_add(&w, (u64)i * 1000000000u, big, 150000, 150000);
    CHECK_EQ(w.records, 12);
    CHECK(pcap_writer_close(&w));
    CapFile cf;
    char error[128];
    CHECK(capfile_open(&cf, path, error, sizeof error));
    CHECK_EQ(cf.size, 24 + 12 * (16 + 150000));
    CapRecord rec;
    int n = 0;
    while (capfile_read(&cf, &rec)) {
        CHECK_EQ(rec.ts_ns, (u64)n * 1000000000u);
        n++;
    }
    CHECK_EQ(n, 12);
    CHECK(!cf.reader.error[0]);
    capfile_close(&cf);
    // Cut in the middle of the last record.
    FILE *f = fopen(path, "r+b");
    CHECK(f != NULL);
    if (f) {
        CHECK(ftruncate(fileno(f), 24 + 2 * (16 + 150000) - 10) == 0);
        fclose(f);
    }
    CHECK(capfile_open(&cf, path, error, sizeof error));
    n = 0;
    while (capfile_read(&cf, &rec)) n++;
    CHECK_EQ(n, 1);
    CHECK(strstr(cf.reader.error, "middle of a record") != NULL);
    capfile_close(&cf);
    free(big);
    os_remove_file(path);
}

TEST(capfile_open_refuses_a_missing_file) {
    CapFile cf;
    char error[128];
    CHECK(!capfile_open(&cf, "/nonexistent/nex/capture.pcap", error, sizeof error));
    CHECK(error[0] != 0);
}
