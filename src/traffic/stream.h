// traffic/stream: a connection's conversation put back together, as a person reads it: what
// each side sent, in the order it was sent, whatever order the segments arrived in.
//
// TCP: each direction's bytes are placed by their sequence numbers. A retransmission adds
// nothing; a segment that arrives before the bytes ahead of it waits (up to STREAM_PENDING of
// them); when the bytes it waits for never come, the stream records a gap of that many bytes and
// goes on. UDP: each datagram is a chunk of its own.
//
// What is kept is bounded: at most `limit` bytes for each direction, and the caller's budget
// across all streams (the `room` given with each segment). Bytes past either are counted, not
// kept, and the stream says it was cut.
#ifndef NEX_STREAM_H
#define NEX_STREAM_H

#include "base/array.h"
#include "base/base.h"

#define STREAM_PENDING 32

typedef struct StreamChunk {
    u8 dir;   // Dir: 0 in, 1 out
    bool gap; // bytes that were never seen: `len` of them, none in `data`
    u64 ts_ns;
    u32 at, len; // in Stream.data (gap: at is where it would be)
} StreamChunk;

typedef struct StreamPending {
    u32 seq, len;
    u64 ts_ns;
    u8 *bytes;
} StreamPending;

typedef struct StreamSide {
    bool started;
    u32 next_seq;   // the sequence number of the next byte expected
    u64 kept, seen; // bytes kept, bytes sent (retransmissions not counted)
    bool cut;       // bytes were dropped for want of room
    StreamPending pending[STREAM_PENDING];
    u32 pending_count;
} StreamSide;

typedef struct Stream {
    ByteBuf data;
    Array(StreamChunk) chunks;
    StreamSide side[2];
    u32 limit; // bytes kept for each direction
    u32 gaps;
} Stream;

void stream_init(Stream *s, u32 limit);
void stream_free(Stream *s);
// A TCP segment of direction `dir`. At most `room` bytes may be added to the stream's data;
// segments waiting for a hole to fill are held apart, STREAM_PENDING at most a direction.
// Returns the bytes added to the data.
usize stream_tcp(Stream *s, u8 dir, u32 seq, u8 tcp_flags, const u8 *payload, usize len, u64 ts_ns,
                 usize room);
// A datagram, whole, as a chunk of its own.
usize stream_datagram(Stream *s, u8 dir, const u8 *payload, usize len, u64 ts_ns, usize room);
// Bytes the stream holds, the waiting segments included.
usize stream_memory(const Stream *s);

#endif
