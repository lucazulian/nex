#include "traffic/engine.h"

#include "base/arena.h"
#include "net/filter.h"
#include "net/pcap.h"
#include "platform/capture.h"
#include "traffic/demo.h"

#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include <unistd.h>

// Packets that may wait for the main thread. A live source past it drops; a file waits.
#define QUEUE_LIVE_MAX 2000000
#define QUEUE_FILE_MAX 300000
#define LOCAL_BATCH 2048
// The bytes of payloads that may wait, live or from a file, before a file waits or a live
// source drops.
#define QUEUE_BYTES_MAX (64u << 20)

const char *source_kind_name(SourceKind k) {
    switch (k) {
    case SOURCE_DEVICE:
        return "adapter";
    case SOURCE_FILE:
        return "file";
    case SOURCE_DEMO:
        return "demo";
    }
    return "?";
}

struct Engine {
    EngineOptions opt;
    pthread_t thread;
    bool has_thread;
    pthread_mutex_t mu;
    pthread_cond_t room;
    atomic_bool stop;

    Arena *arena;
    Filter *filter;
    LiveCapture *live;
    CapFile file;
    bool file_open;
    Demo demo;
    PcapWriter rec;
    bool recording;
    // A change of recording asked for by the main thread, done by the reading side (under mu).
    bool record_change;
    char record_next[512];
    bool record_failed;

    // Filled by the reading side alone, then moved to the queue under the lock.
    EngineBatch local;
    // Under mu.
    EngineBatch queue;
    EngineStatus status;
    u64 last_wake_ns;
};

static u64 wall_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    return (u64)ts.tv_sec * 1000000000u + (u64)ts.tv_nsec;
}

static void on_frame(void *user, const u8 *data, u32 caplen, u32 wire_len, u64 ts_ns) {
    Engine *e = user;
    EnginePacket ep;
    if (!packet_decode(e->status.link, data, caplen, wire_len, ts_ns, &ep.packet)) {
        e->local.undecoded++;
        return;
    }
    ep.kept = filter_match(e->filter, &ep.packet);
    if (ep.kept && e->recording)
        pcap_writer_add(&e->rec, ts_ns, data, MIN(caplen, e->opt.snaplen), wire_len);
    // The payload, as much of it as the main thread asked for and the capture has.
    const Packet *p = &ep.packet;
    usize have = p->payload_len && p->payload_off < caplen ? caplen - p->payload_off : 0;
    usize n = ep.kept ? MIN(MIN(have, (usize)p->payload_len), (usize)e->opt.payload_copy) : 0;
    ep.bytes_at = (u32)e->local.bytes.len;
    ep.bytes_len = (u16)n;
    if (n) array_append(&e->local.bytes, data + p->payload_off, n);
    array_push(&e->local.packets, ep);
}

static void on_demo(void *user, const u8 *frame, u32 len, u64 ts_ns) {
    on_frame(user, frame, len, len, ts_ns);
}

// Finishes the recording, if any, and starts the one asked for. Under mu, on the reading side.
static void apply_record_change(Engine *e) {
    if (!e->record_change) return;
    e->record_change = false;
    if (e->recording) pcap_writer_close(&e->rec);
    e->recording = false;
    e->record_failed = false;
    if (e->record_next[0]) {
        e->recording = pcap_writer_open(&e->rec, e->record_next, e->status.link, e->opt.snaplen);
        e->record_failed = !e->recording;
    }
    e->status.recording = e->recording;
    e->status.recorded = 0;
}

// Moves the local batch to the queue; a file waits for room, a live source drops.
static void flush(Engine *e, u64 frames) {
    pthread_mutex_lock(&e->mu);
    apply_record_change(e);
    e->status.frames += frames;
    if (e->opt.kind == SOURCE_FILE && !e->opt.synchronous) {
        while ((e->queue.packets.len >= QUEUE_FILE_MAX || e->queue.bytes.len >= QUEUE_BYTES_MAX) &&
               !atomic_load(&e->stop))
            pthread_cond_wait(&e->room, &e->mu);
    }
    usize room = e->queue.packets.len < QUEUE_LIVE_MAX ? QUEUE_LIVE_MAX - e->queue.packets.len : 0;
    if (e->queue.bytes.len >= QUEUE_BYTES_MAX) room = 0;
    usize n = e->opt.kind == SOURCE_FILE ? e->local.packets.len : MIN(room, e->local.packets.len);
    // Their payloads follow them, moved to where the queue's bytes end.
    usize base = e->queue.bytes.len, bytes_end = 0;
    for (usize i = 0; i < n; i++) {
        EnginePacket ep = e->local.packets.items[i];
        bytes_end = (usize)ep.bytes_at + ep.bytes_len;
        ep.bytes_at += (u32)base;
        array_push(&e->queue.packets, ep);
    }
    array_append(&e->queue.bytes, e->local.bytes.items, bytes_end);
    e->status.queue_dropped += e->local.packets.len - n;
    e->queue.undecoded += e->local.undecoded;
    if (e->recording) e->status.recorded = e->rec.records;
    if (e->file_open) e->status.file_read = e->file.read - (e->file.len - e->file.at);
    pthread_mutex_unlock(&e->mu);
    array_clear(&e->local.packets);
    array_clear(&e->local.bytes);
    e->local.undecoded = 0;
    // Not a wake for every frame: the main thread drains at its own pace.
    u64 now = wall_ns();
    if (e->opt.wake && (n || now - e->last_wake_ns > 250000000u) &&
        now - e->last_wake_ns > 15000000u) {
        e->last_wake_ns = now;
        e->opt.wake(e->opt.wake_user);
    }
}

static void set_state(Engine *e, EngineState state, const char *error) {
    pthread_mutex_lock(&e->mu);
    if (e->status.state == ENGINE_RUNNING) {
        e->status.state = state;
        if (error) snprintf(e->status.error, sizeof e->status.error, "%s", error);
    }
    pthread_mutex_unlock(&e->mu);
    if (e->opt.wake) e->opt.wake(e->opt.wake_user);
}

// Reads up to `max` records of the file. False at its end.
static bool read_file(Engine *e, u32 max) {
    u64 frames = 0;
    CapRecord rec;
    bool more = true;
    while (frames < max) {
        if (!capfile_read(&e->file, &rec)) {
            more = false;
            break;
        }
        frames++;
        if (rec.link != e->status.link) {
            // pcapng: an interface of another kind. Frames of a kind Nex cannot read are not
            // decoded, but counted.
            if (!link_supported(rec.link)) {
                e->local.undecoded++;
                continue;
            }
            e->status.link = rec.link;
        }
        on_frame(e, rec.data, rec.caplen, rec.wire_len, rec.ts_ns);
    }
    flush(e, frames);
    if (!more) {
        const char *err = e->file.reader.error[0] ? e->file.reader.error : NULL;
        pthread_mutex_lock(&e->mu);
        e->status.file_read = e->status.file_size;
        pthread_mutex_unlock(&e->mu);
        // A file cut short (a capture killed while it wrote) is still read as far as it goes.
        bool cut = err && !strcmp(err, "the file ends in the middle of a record");
        set_state(e, err && !cut ? ENGINE_FAILED : ENGINE_FINISHED, err);
    }
    return more;
}

static void *run(void *arg) {
    Engine *e = arg;
    u64 last_stats = 0;
    while (!atomic_load(&e->stop)) {
        switch (e->opt.kind) {
        case SOURCE_DEVICE: {
            char error[160];
            int n = capture_read(e->live, 100, on_frame, e, error, sizeof error);
            if (n < 0) {
                flush(e, 0);
                set_state(e, ENGINE_FAILED, error);
                return NULL;
            }
            u64 now = wall_ns();
            if (now - last_stats > 500000000u) {
                u64 received, dropped;
                capture_stats(e->live, &received, &dropped);
                pthread_mutex_lock(&e->mu);
                e->status.system_received = received;
                e->status.system_dropped = dropped;
                pthread_mutex_unlock(&e->mu);
                last_stats = now;
            }
            flush(e, (u64)n);
            break;
        }
        case SOURCE_FILE:
            if (!read_file(e, 4096)) return NULL;
            break;
        case SOURCE_DEMO: {
            u64 now = wall_ns();
            // A long sleep (a laptop's lid closed) is not made up for all at once.
            if (now > e->demo.slot_ns + 10000000000ull) demo_skip(&e->demo, now - 1000000000u);
            u32 n = demo_run(&e->demo, now, on_demo, e);
            flush(e, n);
            usleep(50000);
            break;
        }
        }
    }
    return NULL;
}

static void locals_of_device(Engine *e) {
    CaptureDevice devices[64];
    u32 n = capture_devices(devices, 64);
    for (u32 i = 0; i < n; i++) {
        if (strcmp(devices[i].name, e->opt.name)) continue;
        for (u32 k = 0; k < devices[i].addr_count && e->status.local_count < TRAFFIC_LOCALS; k++) {
            IpAddr ip = {.family = devices[i].addrs[k].family};
            memcpy(ip.bytes, devices[i].addrs[k].bytes, 16);
            e->status.locals[e->status.local_count++] = ip;
        }
    }
}

Engine *engine_start(const EngineOptions *options, char *error, usize cap) {
    Engine *e = calloc(1, sizeof *e);
    ASSERT(e);
    e->opt = *options;
    if (!e->opt.snaplen) e->opt.snaplen = 262144;
    e->arena = arena_new(0);
    Str why;
    e->filter = filter_compile(e->arena, str_from_cstr(e->opt.filter), &why);
    if (!e->filter) {
        snprintf(error, cap, "filter: %.*s", STR_ARG(why));
        arena_free(e->arena);
        free(e);
        return NULL;
    }
    switch (e->opt.kind) {
    case SOURCE_DEVICE:
        if (e->opt.synchronous) {
            snprintf(error, cap, "an adapter cannot be read synchronously");
            break;
        }
        e->live = capture_open(e->opt.name, e->opt.promiscuous, e->opt.snaplen, &e->status.link,
                               error, cap);
        if (e->live && !link_supported(e->status.link)) {
            snprintf(error, cap, "%s has link type %u, which Nex cannot read", e->opt.name,
                     e->status.link);
            capture_close(e->live);
            e->live = NULL;
        }
        if (e->live) locals_of_device(e);
        break;
    case SOURCE_FILE: {
        e->file_open = capfile_open(&e->file, e->opt.name, error, cap);
        if (!e->file_open) break;
        e->status.file_size = e->file.size;
        // The link of the first interface; pcapng may have others later.
        CapReader *r = &e->file.reader;
        e->status.link = r->format == CAPFILE_PCAP ? r->link : LINK_ETHERNET;
        if (r->format == CAPFILE_PCAP && !link_supported(r->link)) {
            snprintf(error, cap, "the file's link type %u is not one Nex can read", r->link);
            capfile_close(&e->file);
            e->file_open = false;
        }
        break;
    }
    case SOURCE_DEMO:
        demo_init(&e->demo, e->opt.demo_seed, options->synchronous ? 0 : wall_ns());
        e->status.link = LINK_ETHERNET;
        e->status.local_count = demo_locals(e->status.locals, TRAFFIC_LOCALS);
        break;
    }
    bool opened = e->live || e->file_open || e->opt.kind == SOURCE_DEMO;
    if (!opened) {
        arena_free(e->arena);
        free(e);
        return NULL;
    }
    if (e->opt.record[0]) {
        if (!pcap_writer_open(&e->rec, e->opt.record, e->status.link, e->opt.snaplen)) {
            snprintf(error, cap, "cannot write %s", e->opt.record);
            if (e->live) capture_close(e->live);
            if (e->file_open) capfile_close(&e->file);
            arena_free(e->arena);
            free(e);
            return NULL;
        }
        e->recording = true;
        e->status.recording = true;
    }
    pthread_mutex_init(&e->mu, NULL);
    pthread_cond_init(&e->room, NULL);
    e->status.state = ENGINE_RUNNING;
    if (!e->opt.synchronous) {
        e->has_thread = pthread_create(&e->thread, NULL, run, e) == 0;
        ASSERT(e->has_thread);
    }
    return e;
}

void engine_take(Engine *e, EngineBatch *batch, u32 max, u64 now_ns) {
    if (e->opt.synchronous && e->status.state == ENGINE_RUNNING) {
        if (e->opt.kind == SOURCE_DEMO) {
            if (!e->demo.slot_ns) demo_init(&e->demo, e->opt.demo_seed, now_ns);
            flush(e, demo_run(&e->demo, now_ns, on_demo, e));
        } else if (e->opt.kind == SOURCE_FILE) {
            read_file(e, max);
        }
    }
    array_clear(&batch->packets);
    array_clear(&batch->bytes);
    batch->undecoded = 0;
    pthread_mutex_lock(&e->mu);
    usize n = MIN((usize)max, e->queue.packets.len);
    if (n == e->queue.packets.len) {
        EngineBatch swap = *batch;
        batch->packets = e->queue.packets;
        batch->bytes = e->queue.bytes;
        e->queue.packets = swap.packets;
        e->queue.bytes = swap.bytes;
    } else {
        // The first n packets, and the bytes before the first of the others.
        usize split = e->queue.packets.items[n].bytes_at;
        array_append(&batch->packets, e->queue.packets.items, n);
        memmove(e->queue.packets.items, e->queue.packets.items + n,
                (e->queue.packets.len - n) * sizeof *e->queue.packets.items);
        e->queue.packets.len -= n;
        // With no payloads kept the byte array was never allocated: its items are NULL, and
        // even NULL + 0 is undefined in C, so nothing is computed from them then.
        if (split) {
            array_append(&batch->bytes, e->queue.bytes.items, split);
            memmove(e->queue.bytes.items, e->queue.bytes.items + split, e->queue.bytes.len - split);
            e->queue.bytes.len -= split;
            for (usize i = 0; i < e->queue.packets.len; i++)
                e->queue.packets.items[i].bytes_at -= (u32)split;
        }
    }
    batch->undecoded = e->queue.undecoded;
    e->queue.undecoded = 0;
    pthread_cond_signal(&e->room);
    pthread_mutex_unlock(&e->mu);
}

bool engine_record(Engine *e, const char *path, char *error, usize cap) {
    pthread_mutex_lock(&e->mu);
    snprintf(e->record_next, sizeof e->record_next, "%s", path);
    e->record_change = true;
    // Without a thread reading, or once the source has ended, the change is made here.
    bool now = e->opt.synchronous || e->status.state != ENGINE_RUNNING;
    if (now) apply_record_change(e);
    bool failed = now && e->record_failed;
    pthread_mutex_unlock(&e->mu);
    if (failed) snprintf(error, cap, "cannot write %s", path);
    return !failed;
}

bool engine_pending(Engine *e) {
    pthread_mutex_lock(&e->mu);
    bool pending = e->queue.packets.len || e->queue.undecoded;
    pthread_mutex_unlock(&e->mu);
    return pending;
}

EngineStatus engine_status(Engine *e) {
    pthread_mutex_lock(&e->mu);
    EngineStatus s = e->status;
    pthread_mutex_unlock(&e->mu);
    return s;
}

void engine_stop(Engine *e) {
    if (!e) return;
    atomic_store(&e->stop, true);
    pthread_mutex_lock(&e->mu);
    pthread_cond_broadcast(&e->room);
    pthread_mutex_unlock(&e->mu);
    if (e->has_thread) pthread_join(e->thread, NULL);
    if (e->live) capture_close(e->live);
    if (e->file_open) capfile_close(&e->file);
    if (e->recording) pcap_writer_close(&e->rec);
    pthread_mutex_destroy(&e->mu);
    pthread_cond_destroy(&e->room);
    engine_batch_free(&e->local);
    engine_batch_free(&e->queue);
    arena_free(e->arena);
    free(e);
}

void engine_batch_free(EngineBatch *batch) {
    array_free(&batch->packets);
    array_free(&batch->bytes);
    batch->undecoded = 0;
}
