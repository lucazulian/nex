#include "test.h"

#include "traffic/stream.h"

// The bytes of one direction, gaps left out, as one string.
static Str side_text(const Stream *s, u8 dir, char *buf, usize cap) {
    usize n = 0;
    for (usize i = 0; i < s->chunks.len; i++) {
        const StreamChunk *c = &s->chunks.items[i];
        if (c->dir != dir || c->gap) continue;
        usize k = MIN((usize)c->len, cap - n);
        memcpy(buf + n, s->data.items + c->at, k);
        n += k;
    }
    return (Str){buf, n};
}

#define ROOM ((usize)1 << 30)

TEST(stream_puts_segments_in_order) {
    Stream s;
    stream_init(&s, 1 << 20);
    stream_tcp(&s, 1, 1000, 2, NULL, 0, 1, ROOM);                 // SYN: data starts at 1001
    stream_tcp(&s, 1, 1007, 16, (const u8 *)"world", 5, 3, ROOM); // ahead: waits
    CHECK_EQ(s.data.len, 0);
    stream_tcp(&s, 1, 1001, 16, (const u8 *)"hello ", 6, 2, ROOM);
    stream_tcp(&s, 1, 1001, 16, (const u8 *)"hello ", 6, 4, ROOM); // a retransmission
    stream_tcp(&s, 0, 5000, 16, (const u8 *)"OK", 2, 5, ROOM);     // the other side, mid-stream
    char buf[64];
    CHECK_STR(side_text(&s, 1, buf, sizeof buf), S("hello world"));
    CHECK_STR(side_text(&s, 0, buf, sizeof buf), S("OK"));
    CHECK_EQ(s.chunks.len, 2);
    CHECK_EQ(s.chunks.items[0].dir, 1);
    CHECK_EQ(s.chunks.items[0].ts_ns, 2);
    CHECK_EQ(s.side[1].seen, 11);
    CHECK_EQ(s.gaps, 0);
    stream_free(&s);
}

TEST(stream_overlaps_keep_the_new_bytes_only) {
    Stream s;
    stream_init(&s, 1 << 20);
    stream_tcp(&s, 0, 0, 0, (const u8 *)"abcdef", 6, 1, ROOM);
    stream_tcp(&s, 0, 3, 0, (const u8 *)"defghi", 6, 2, ROOM);
    char buf[64];
    CHECK_STR(side_text(&s, 0, buf, sizeof buf), S("abcdefghi"));
    stream_free(&s);
}

TEST(stream_records_a_gap_when_it_cannot_wait) {
    Stream s;
    stream_init(&s, 1 << 20);
    stream_tcp(&s, 0, 0, 0, (const u8 *)"a", 1, 1, ROOM);
    // Byte 1 never comes; segments after it fill the waiting room.
    for (u32 i = 0; i <= STREAM_PENDING; i++)
        stream_tcp(&s, 0, 2 + i, 0, (const u8 *)"x", 1, 2 + i, ROOM);
    CHECK_EQ(s.gaps, 1);
    char buf[64];
    Str t = side_text(&s, 0, buf, sizeof buf);
    CHECK_EQ(t.len, 2 + STREAM_PENDING);
    CHECK(s.chunks.items[1].gap && s.chunks.items[1].len == 1);
    // Too far ahead: a gap at once.
    stream_tcp(&s, 0, 100000000u, 0, (const u8 *)"z", 1, 99, ROOM);
    CHECK_EQ(s.gaps, 2);
    stream_free(&s);
}

TEST(stream_keeps_within_its_limits) {
    Stream s;
    stream_init(&s, 8);
    CHECK_EQ(stream_tcp(&s, 0, 0, 0, (const u8 *)"0123456789", 10, 1, ROOM), 8);
    CHECK(s.side[0].cut);
    CHECK_EQ(s.side[0].seen, 10);
    CHECK_EQ(stream_tcp(&s, 1, 0, 0, (const u8 *)"abc", 3, 1, 2), 2); // the caller's budget
    CHECK(s.side[1].cut);
    stream_free(&s);
}

TEST(stream_datagrams_are_chunks_of_their_own) {
    Stream s;
    stream_init(&s, 1 << 20);
    stream_datagram(&s, 1, (const u8 *)"q1", 2, 1, ROOM);
    stream_datagram(&s, 1, (const u8 *)"q2", 2, 2, ROOM);
    stream_datagram(&s, 0, (const u8 *)"a", 1, 3, ROOM);
    CHECK_EQ(s.chunks.len, 3);
    CHECK_EQ(stream_memory(&s), 5 + 3 * sizeof(StreamChunk));
    stream_free(&s);
}

TEST(stream_handles_sequence_numbers_that_wrap) {
    Stream s;
    stream_init(&s, 1 << 20);
    stream_tcp(&s, 0, 0xfffffffdu, 0, (const u8 *)"abc", 3, 1, ROOM);
    stream_tcp(&s, 0, 0x00000001u, 0, (const u8 *)"ef", 2, 3, ROOM); // waits for byte 0
    stream_tcp(&s, 0, 0x00000000u, 0, (const u8 *)"d", 1, 2, ROOM);
    char buf[16];
    CHECK_STR(side_text(&s, 0, buf, sizeof buf), S("abcdef"));
    stream_free(&s);
}

// What each call says it added, against what the stream holds afterwards.
TEST(stream_counts_what_it_adds) {
    Stream s;
    stream_init(&s, 1 << 20);
    CHECK_EQ(stream_tcp(&s, 1, 1000, 2, NULL, 0, 1, ROOM), 0);              // SYN
    CHECK_EQ(stream_tcp(&s, 1, 1001, 16, NULL, 0, 1, ROOM), 0);             // a bare ACK
    CHECK_EQ(stream_tcp(&s, 1, 1004, 16, (const u8 *)"de", 2, 3, ROOM), 0); // waits
    CHECK_EQ(stream_tcp(&s, 1, 1006, 16, (const u8 *)"f", 1, 4, ROOM), 0);  // waits too
    CHECK_EQ(stream_memory(&s), 3);
    CHECK_EQ(stream_tcp(&s, 1, 1001, 16, (const u8 *)"abc", 3, 2, ROOM), 6);     // and drains
    CHECK_EQ(stream_tcp(&s, 1, 1001, 16, (const u8 *)"abcdefg", 7, 5, ROOM), 1); // only "g" is new
    CHECK_EQ(stream_memory(&s), 7 + sizeof(StreamChunk));
    CHECK_EQ(s.side[1].kept, 7);
    CHECK_EQ(s.side[1].seen, 7);
    CHECK_EQ(stream_datagram(&s, 0, (const u8 *)"xy", 2, 6, ROOM), 2);
    CHECK_EQ(stream_datagram(&s, 0, NULL, 0, 7, ROOM), 0);
    stream_free(&s);
    CHECK_EQ(s.data.len, 0);
    CHECK_EQ(s.chunks.len, 0);
    CHECK_EQ(s.side[1].pending_count, 0);
}

TEST(stream_drains_several_waiting_segments_in_order) {
    // Waiting segments arrive in any order; the swap that removes one must not skip another.
    Stream s;
    stream_init(&s, 1 << 20);
    stream_tcp(&s, 0, 0, 0, (const u8 *)"a", 1, 1, ROOM);
    stream_tcp(&s, 0, 4, 0, (const u8 *)"e", 1, 2, ROOM);
    stream_tcp(&s, 0, 2, 0, (const u8 *)"c", 1, 3, ROOM);
    stream_tcp(&s, 0, 3, 0, (const u8 *)"d", 1, 4, ROOM);
    CHECK_EQ(s.side[0].pending_count, 3);
    CHECK_EQ(stream_tcp(&s, 0, 1, 0, (const u8 *)"b", 1, 5, ROOM), 4);
    CHECK_EQ(s.side[0].pending_count, 0);
    char buf[16];
    CHECK_STR(side_text(&s, 0, buf, sizeof buf), S("abcde"));
    stream_free(&s);
}

TEST(stream_gives_up_on_the_earliest_hole) {
    // Waiting segments are not in order of arrival: the gap is the one before the earliest.
    Stream s;
    stream_init(&s, 1 << 20);
    stream_tcp(&s, 0, 100, 0, (const u8 *)"a", 1, 1, ROOM); // starts here: next is 101
    for (u32 i = 0; i < STREAM_PENDING; i++)
        stream_tcp(&s, 0, 200 - i * 2, 0, (const u8 *)"x", 1, 10 + i, ROOM);
    // The earliest waiting is 200 - 2 * 31 = 138: a gap of 37 bytes before it.
    CHECK_EQ(stream_tcp(&s, 0, 300, 0, (const u8 *)"z", 1, 99, ROOM), 1);
    CHECK_EQ(s.gaps, 1);
    CHECK(s.chunks.items[1].gap);
    CHECK_EQ(s.chunks.items[1].len, 37);
    CHECK_EQ(s.chunks.items[1].ts_ns, 10 + STREAM_PENDING - 1); // the time of the one after it
    CHECK_EQ(s.side[0].seen, 1 + 37 + 1);
    // The segment after it waits in its turn, with its own time.
    CHECK_EQ(s.side[0].pending_count, STREAM_PENDING);
    stream_free(&s);
}

TEST(stream_limits_are_exact) {
    Stream s;
    stream_init(&s, 4);
    CHECK_EQ(stream_tcp(&s, 0, 0, 0, (const u8 *)"abcd", 4, 1, ROOM), 4); // exactly the limit
    CHECK(!s.side[0].cut);
    CHECK_EQ(stream_tcp(&s, 0, 4, 0, (const u8 *)"e", 1, 2, ROOM), 0);
    CHECK(s.side[0].cut);
    CHECK_EQ(s.side[0].kept, 4);
    CHECK_EQ(s.side[0].seen, 5);
    CHECK_EQ(stream_tcp(&s, 1, 0, 0, (const u8 *)"ab", 2, 3, 2), 2); // exactly the room
    CHECK(!s.side[1].cut);
    CHECK_EQ(stream_tcp(&s, 1, 2, 0, (const u8 *)"cd", 2, 4, 1), 1);
    CHECK(s.side[1].cut);
    CHECK_EQ(stream_tcp(&s, 1, 4, 0, (const u8 *)"e", 1, 5, 0), 0);
    stream_free(&s);
}

TEST(stream_syn_with_data_and_a_syn_again) {
    // TCP Fast Open: data in the SYN starts after the SYN's own number.
    Stream s;
    stream_init(&s, 1 << 20);
    CHECK_EQ(stream_tcp(&s, 1, 999, 2, (const u8 *)"GET", 3, 1, ROOM), 3);
    CHECK_EQ(s.side[1].next_seq, 1003);
    // A SYN again, retransmitted, after data: the stream does not start over.
    CHECK_EQ(stream_tcp(&s, 1, 999, 2, (const u8 *)"GET", 3, 2, ROOM), 0);
    CHECK_EQ(stream_tcp(&s, 1, 1003, 16, (const u8 *)" /", 2, 3, ROOM), 2);
    char buf[16];
    CHECK_STR(side_text(&s, 1, buf, sizeof buf), S("GET /"));
    stream_free(&s);
}

TEST(stream_far_ahead_and_the_window_edge) {
    Stream s;
    stream_init(&s, 1 << 20);
    stream_tcp(&s, 0, 0, 0, (const u8 *)"a", 1, 1, ROOM);
    // Exactly the window ahead still waits; one byte more is a gap at once.
    CHECK_EQ(stream_tcp(&s, 0, 1 + (4u << 20), 0, (const u8 *)"w", 1, 2, ROOM), 0);
    CHECK_EQ(s.gaps, 0);
    CHECK_EQ(stream_tcp(&s, 0, 2 + (4u << 20), 0, (const u8 *)"x", 1, 3, ROOM), 2);
    CHECK_EQ(s.gaps, 1);
    // What follows the gap goes on from there.
    CHECK_EQ(stream_tcp(&s, 0, 3 + (4u << 20), 0, (const u8 *)"y", 1, 4, ROOM), 1);
    char buf[16];
    CHECK_STR(side_text(&s, 0, buf, sizeof buf), S("awxy"));
    stream_free(&s);
}

TEST(stream_keeps_one_copy_of_a_waiting_segment) {
    Stream s;
    stream_init(&s, 1 << 20);
    stream_tcp(&s, 0, 0, 0, (const u8 *)"a", 1, 1, ROOM);
    stream_tcp(&s, 0, 5, 0, (const u8 *)"fg", 2, 7, ROOM);
    stream_tcp(&s, 0, 5, 0, (const u8 *)"fg", 2, 8, ROOM); // the same, again
    stream_tcp(&s, 0, 5, 0, (const u8 *)"f", 1, 9, ROOM);  // a part of it
    CHECK_EQ(s.side[0].pending_count, 1);
    CHECK_EQ(stream_memory(&s), 1 + sizeof(StreamChunk) + 2);
    // A longer one with the same start waits too, and both drain to the same text.
    stream_tcp(&s, 0, 5, 0, (const u8 *)"fgh", 3, 10, ROOM);
    CHECK_EQ(s.side[0].pending_count, 2);
    stream_tcp(&s, 0, 1, 0, (const u8 *)"bcde", 4, 11, ROOM);
    char buf[16];
    CHECK_STR(side_text(&s, 0, buf, sizeof buf), S("abcdefgh"));
    CHECK_EQ(s.chunks.items[0].ts_ns, 1);
    stream_free(&s);
}

TEST(stream_directions_are_masked) {
    // Only the low bit is the direction.
    Stream s;
    stream_init(&s, 1 << 20);
    CHECK_EQ(stream_tcp(&s, 3, 0, 0, (const u8 *)"a", 1, 1, ROOM), 1);
    CHECK_EQ(stream_datagram(&s, 2, (const u8 *)"b", 1, 2, ROOM), 1);
    CHECK_EQ(stream_datagram(&s, 3, (const u8 *)"c", 1, 3, ROOM), 1);
    CHECK_EQ(s.chunks.items[0].dir, 1);
    CHECK_EQ(s.chunks.items[1].dir, 0);
    CHECK_EQ(s.chunks.items[2].dir, 1);
    CHECK_EQ(s.side[1].kept, 2);
    CHECK_EQ(s.side[0].kept, 1);
    stream_free(&s);
}

TEST(stream_limit_cuts_in_the_middle_of_a_segment) {
    Stream s;
    stream_init(&s, 4);
    CHECK_EQ(stream_tcp(&s, 0, 0, 0, (const u8 *)"ab", 2, 1, ROOM), 2);
    CHECK_EQ(stream_tcp(&s, 0, 2, 0, (const u8 *)"cdefg", 5, 2, ROOM), 2);
    char buf[16];
    CHECK_STR(side_text(&s, 0, buf, sizeof buf), S("abcd"));
    stream_free(&s);
    // The caller's room is shared by what a call places and what it drains.
    stream_init(&s, 1 << 20);
    stream_tcp(&s, 0, 0, 0, (const u8 *)"a", 1, 1, ROOM);
    stream_tcp(&s, 0, 3, 0, (const u8 *)"de", 2, 2, ROOM);
    CHECK_EQ(stream_tcp(&s, 0, 1, 0, (const u8 *)"bc", 2, 3, 3), 3); // "bc", then "d" of "de"
    CHECK_STR(side_text(&s, 0, buf, sizeof buf), S("abcd"));
    stream_free(&s);
}

TEST(stream_free_forgets_what_waits) {
    Stream s;
    stream_init(&s, 1 << 20);
    stream_tcp(&s, 0, 0, 0, (const u8 *)"a", 1, 1, ROOM);
    stream_tcp(&s, 0, 5, 0, (const u8 *)"f", 1, 2, ROOM);
    CHECK_EQ(s.side[0].pending_count, 1);
    stream_free(&s);
    CHECK_EQ(s.side[0].pending_count, 0);
    CHECK_EQ(s.limit, 0);
    CHECK_EQ(stream_memory(&s), 0);
}

TEST(stream_a_late_syn_sets_where_data_starts) {
    // A bare ACK first, from the middle; then the SYN, delivered late: data begins after it.
    Stream s;
    stream_init(&s, 1 << 20);
    stream_tcp(&s, 1, 5000, 16, NULL, 0, 1, ROOM);
    stream_tcp(&s, 1, 999, 2, NULL, 0, 2, ROOM);
    CHECK_EQ(stream_tcp(&s, 1, 1000, 16, (const u8 *)"hi", 2, 3, ROOM), 2);
    CHECK_EQ(s.gaps, 0);
    stream_free(&s);
}

TEST(stream_far_ahead_after_waiting_ones_leaves_a_small_gap) {
    Stream s;
    stream_init(&s, 1 << 20);
    stream_tcp(&s, 0, 0, 0, (const u8 *)"a", 1, 1, ROOM);
    stream_tcp(&s, 0, 1 + (4u << 20), 0, (const u8 *)"w", 1, 2, ROOM); // waits, at the edge
    // Far ahead of "a", one byte past "w": a gap before "w", then one of 1 byte.
    CHECK_EQ(stream_tcp(&s, 0, 3 + (4u << 20), 0, (const u8 *)"x", 1, 3, ROOM), 2);
    CHECK_EQ(s.gaps, 2);
    const StreamChunk *last_gap = &s.chunks.items[s.chunks.len - 2];
    CHECK(last_gap->gap);
    CHECK_EQ(last_gap->len, 1);
    CHECK_EQ(stream_tcp(&s, 0, 4 + (4u << 20), 0, (const u8 *)"y", 1, 4, ROOM), 1);
    char buf[16];
    CHECK_STR(side_text(&s, 0, buf, sizeof buf), S("awxy"));
    stream_free(&s);
}

TEST(stream_a_full_waiting_room_then_an_earlier_segment) {
    Stream s;
    stream_init(&s, 1 << 20);
    stream_tcp(&s, 0, 0, 0, (const u8 *)"a", 1, 1, ROOM);
    for (u32 i = 0; i < STREAM_PENDING; i++)
        stream_tcp(&s, 0, 10 + i, 0, (const u8 *)"x", 1, 2 + i, ROOM);
    // Room is full: the earliest gives up (a gap of 9), all drain, then this long one's new end.
    u8 long_one[50];
    memset(long_one, 'y', sizeof long_one);
    CHECK_EQ(stream_tcp(&s, 0, 5, 0, long_one, sizeof long_one, 99, ROOM), STREAM_PENDING + 13);
    CHECK_EQ(s.gaps, 1);
    stream_free(&s);
}

TEST(stream_duplicates_of_any_waiting_segment) {
    Stream s;
    stream_init(&s, 1 << 20);
    stream_tcp(&s, 0, 0, 0, (const u8 *)"a", 1, 1, ROOM);
    stream_tcp(&s, 0, 5, 0, (const u8 *)"f", 1, 2, ROOM);
    stream_tcp(&s, 0, 8, 0, (const u8 *)"ij", 2, 3, ROOM);
    CHECK_EQ(stream_tcp(&s, 0, 8, 0, (const u8 *)"ij", 2, 4, ROOM), 0); // the second, again
    CHECK_EQ(s.side[0].pending_count, 2);
    stream_free(&s);
}

TEST(stream_a_segment_that_fills_the_hole_between_two_waiting_runs) {
    // 32 wait in two runs, 10..19 and 25..46. One from 5 to 29 comes: the first run gives up
    // (a gap 1..9) and drains, the new one adds 20..29, and the second run drains after it.
    Stream s;
    stream_init(&s, 1 << 20);
    stream_tcp(&s, 0, 0, 0, (const u8 *)"a", 1, 1, ROOM);
    for (u32 i = 10; i < 20; i++) stream_tcp(&s, 0, i, 0, (const u8 *)"x", 1, i, ROOM);
    for (u32 i = 25; i < 47; i++) stream_tcp(&s, 0, i, 0, (const u8 *)"z", 1, i, ROOM);
    CHECK_EQ(s.side[0].pending_count, STREAM_PENDING);
    u8 fill[25];
    memset(fill, 'y', sizeof fill);
    CHECK_EQ(stream_tcp(&s, 0, 5, 0, fill, sizeof fill, 50, ROOM), 10 + 10 + 17);
    CHECK_EQ(s.side[0].pending_count, 0);
    CHECK_EQ(s.side[0].next_seq, 47);
    stream_free(&s);
}
