#include "traffic/stream.h"

#include <stdlib.h>

enum { SYN = 2 };

// A segment further ahead than this is not waited for: the bytes before it are a gap.
#define STREAM_WINDOW (4u << 20)

void stream_init(Stream *s, u32 limit) {
    memset(s, 0, sizeof *s);
    s->limit = limit;
}

// What it frees shows only as a leak, and LeakSanitizer does not run on macOS, where mutation
// runs are made: its lines are not mutated. The Linux CI's ASan catches a leak here.
void stream_free(Stream *s) {
    for (int d = 0; d < 2; d++)                            // mutate: ignore (only a leak shows it)
        for (u32 i = 0; i < s->side[d].pending_count; i++) // mutate: ignore (as above)
            free(s->side[d].pending[i].bytes);             // mutate: ignore (as above)
    array_free(&s->data);                                  // mutate: ignore (as above)
    array_free(&s->chunks);                                // mutate: ignore (as above)
    memset(s, 0, sizeof *s);
}

usize stream_memory(const Stream *s) {
    usize n = s->data.len + s->chunks.len * sizeof(StreamChunk);
    for (int d = 0; d < 2; d++)
        for (u32 i = 0; i < s->side[d].pending_count; i++) n += s->side[d].pending[i].len;
    return n;
}

// Appends bytes of one direction, extending the last chunk when it is of the same direction.
static usize keep(Stream *s, u8 dir, const u8 *p, usize n, u64 ts, usize *room, bool merge) {
    StreamSide *side = &s->side[dir];
    side->seen += n;
    usize allowed = MIN(n, *room);
    usize left = (usize)(s->limit - MIN(side->kept, (u64)s->limit)); // what the limit leaves
    if (allowed > left) allowed = left; // mutate: ignore (> and >= agree when they are equal)
    if (allowed < n) side->cut = true;
    if (!allowed) return 0;
    StreamChunk *last = s->chunks.len ? &array_last(&s->chunks) : NULL;
    if (merge && last && last->dir == dir && !last->gap && last->at + last->len == s->data.len) {
        last->len += (u32)allowed;
    } else {
        StreamChunk c = {.dir = dir, .ts_ns = ts, .at = (u32)s->data.len, .len = (u32)allowed};
        array_push(&s->chunks, c);
    }
    array_append(&s->data, p, allowed);
    side->kept += allowed;
    *room -= allowed;
    return allowed;
}

static void gap(Stream *s, u8 dir, u32 n, u64 ts) {
    StreamChunk c = {.dir = dir, .gap = true, .ts_ns = ts, .at = (u32)s->data.len, .len = n};
    array_push(&s->chunks, c);
    s->side[dir].seen += n;
    s->gaps++;
}

// The bytes of a segment from sequence number `seq` that come at or after next_seq.
static usize place(Stream *s, u8 dir, u32 seq, const u8 *p, usize n, u64 ts, usize *room) {
    StreamSide *side = &s->side[dir];
    i32 rel = (i32)(seq - side->next_seq);
    if (rel < 0) { // mutate: ignore (at 0 nothing is old: both branches keep it whole)
        // Bytes already had: a retransmission, or a segment overlapping them.
        usize old = (usize)(-(i64)rel);
        if (old >= n) return 0; // mutate: ignore (old == n leaves nothing to keep either way)
        p += old, n -= old;
    }
    usize added = keep(s, dir, p, n, ts, room, true);
    side->next_seq += (u32)n;
    return added;
}

// Segments that waited and can now be placed, in order.
static usize drain(Stream *s, u8 dir, usize *room) {
    StreamSide *side = &s->side[dir];
    usize added = 0;
    for (bool progress = true; progress;) {
        progress = false;
        for (u32 i = 0; i < side->pending_count; i++) {
            StreamPending *w = &side->pending[i];
            i32 rel = (i32)(w->seq - side->next_seq);
            if (rel > 0) continue;
            added += place(s, dir, w->seq, w->bytes, w->len, w->ts_ns, room);
            free(w->bytes); // mutate: ignore (only a leak shows it)
            side->pending[i] = side->pending[--side->pending_count];
            progress = true;
            break; // mutate: ignore (the outer loop starts again anyway: only speed)
        }
    }
    return added;
}

// No more room to wait: the earliest waiting segment goes in after a gap.
static usize give_up(Stream *s, u8 dir, usize *room) {
    StreamSide *side = &s->side[dir];
    u32 best = 0;
    // Starting from 0, or choosing among equal starts, gives the same earliest start.
    for (u32 i = 1; i < side->pending_count; i++) // mutate: ignore (0 compares best with itself)
        if ((i32)(side->pending[i].seq - side->pending[best].seq) < 0) // mutate: ignore (as above)
            best = i;
    StreamPending *w = &side->pending[best];
    gap(s, dir, w->seq - side->next_seq, w->ts_ns);
    side->next_seq = w->seq;
    return drain(s, dir, room);
}

usize stream_tcp(Stream *s, u8 dir, u32 seq, u8 tcp_flags, const u8 *payload, usize len, u64 ts_ns,
                 usize room) {
    dir &= 1;
    StreamSide *side = &s->side[dir];
    if (tcp_flags & SYN) {
        // The first byte of data comes after the SYN's own number.
        if (!side->started || !side->kept) {
            side->started = true;
            side->next_seq = seq + 1;
        }
        seq += 1;
    } else if (!side->started) {
        // Seen from the middle: this is where it begins for us.
        side->started = true;
        side->next_seq = seq;
    }
    if (!len) return 0;
    i32 rel = (i32)(seq - side->next_seq);
    usize added = 0;
    if (rel <= 0) { // mutate: ignore (at 0 the waiting path places it at once too)
        added += place(s, dir, seq, payload, len, ts_ns, &room);
        added += drain(s, dir, &room);
        return added;
    }
    if ((u32)rel > STREAM_WINDOW) {
        // Too far ahead to wait for: those waiting go in first, each after its own gap, then
        // what is between them and this one is lost.
        while (side->pending_count) added += give_up(s, dir, &room);
        rel = (i32)(seq - side->next_seq);
        if (rel > 0) {
            gap(s, dir, (u32)rel, ts_ns);
            side->next_seq = seq;
        }
        added += place(s, dir, seq, payload, len, ts_ns, &room);
        // Nothing waits any more: drain adds nothing here, kept for the shape of the others.
        return added + drain(s, dir, &room); // mutate: ignore (nothing waits)
    }
    // Ahead of a hole: it waits, unless one with the same start already does.
    for (u32 i = 0; i < side->pending_count; i++)
        if (side->pending[i].seq == seq && side->pending[i].len >= len) return 0;
    if (side->pending_count == STREAM_PENDING) added += give_up(s, dir, &room);
    rel = (i32)(seq - side->next_seq);
    if (rel <= 0) {
        added += place(s, dir, seq, payload, len, ts_ns, &room);
        return added + drain(s, dir, &room);
    }
    StreamPending *w = &side->pending[side->pending_count++];
    w->seq = seq;
    w->len = (u32)len;
    w->ts_ns = ts_ns;
    w->bytes = malloc(len);
    ASSERT(w->bytes);
    memcpy(w->bytes, payload, len);
    return added;
}

usize stream_datagram(Stream *s, u8 dir, const u8 *payload, usize len, u64 ts_ns, usize room) {
    dir &= 1;
    if (!len) return 0;
    // A datagram is its own chunk, even after one of the same direction.
    usize added = keep(s, dir, payload, len, ts_ns, &room, false);
    return added;
}
