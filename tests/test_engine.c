#include "test.h"

#include "net/pcap.h"
#include "platform/os.h"
#include "traffic/demo.h"
#include "traffic/engine.h"

#include <stdio.h>
#include <unistd.h>

#define SEC 1000000000ull
#define T0 (1700000000ull * SEC)

static void to_writer(void *user, const u8 *frame, u32 len, u64 ts) {
    pcap_writer_add(user, ts, frame, len, len);
}

// A capture file of the demo's traffic; returns how many frames it holds.
static u64 write_demo_capture(const char *path, u32 seconds) {
    PcapWriter w;
    CHECK(pcap_writer_open(&w, path, LINK_ETHERNET, 65535));
    Demo d;
    demo_init(&d, 3, T0);
    demo_run(&d, T0 + seconds * SEC, to_writer, &w);
    u64 n = w.records;
    CHECK(pcap_writer_close(&w));
    return n;
}

// Takes everything a synchronous engine has into a Traffic, until it finishes.
static void drain(Engine *e, Traffic *t, u64 now) {
    EngineBatch batch = {0};
    for (int i = 0; i < 1000; i++) {
        engine_take(e, &batch, 5000, now);
        for (usize k = 0; k < batch.packets.len; k++)
            traffic_add(t, &batch.packets.items[k].packet, batch.packets.items[k].kept);
        for (u64 k = 0; k < batch.undecoded; k++) traffic_add_undecoded(t);
        if (engine_status(e).state != ENGINE_RUNNING && !engine_pending(e)) break;
    }
    engine_batch_free(&batch);
}

TEST(engine_reads_a_capture_file_to_its_end) {
    char path[] = "/tmp/nex-engine-XXXXXX";
    CHECK(os_temp_file(path));
    u64 frames = write_demo_capture(path, 20);
    EngineOptions o = {.kind = SOURCE_FILE, .synchronous = true};
    snprintf(o.name, sizeof o.name, "%s", path);
    char error[200];
    Engine *e = engine_start(&o, error, sizeof error);
    CHECK(e != NULL);
    if (!e) return;
    Traffic t;
    traffic_init(&t);
    drain(e, &t, 0);
    EngineStatus st = engine_status(e);
    CHECK_EQ(st.state, ENGINE_FINISHED);
    CHECK_EQ(st.frames, frames);
    CHECK_EQ(t.seen_packets, frames);
    CHECK_EQ(st.file_read, st.file_size);
    engine_stop(e);
    traffic_free(&t);
    os_remove_file(path);
}

TEST(engine_filters_and_records) {
    char path[] = "/tmp/nex-engine-XXXXXX", rec[] = "/tmp/nex-record-XXXXXX";
    CHECK(os_temp_file(path));
    CHECK(os_temp_file(rec));
    write_demo_capture(path, 10);
    EngineOptions o = {.kind = SOURCE_FILE, .synchronous = true};
    snprintf(o.name, sizeof o.name, "%s", path);
    snprintf(o.filter, sizeof o.filter, "udp port 443");
    snprintf(o.record, sizeof o.record, "%s", rec);
    char error[200];
    Engine *e = engine_start(&o, error, sizeof error);
    CHECK(e != NULL);
    if (!e) return;
    Traffic t;
    traffic_init(&t);
    drain(e, &t, 0);
    u64 kept = counts_packets(t.total);
    CHECK(kept > 0);
    CHECK(kept < t.seen_packets);
    for (usize i = 0; i < t.conns.len; i++) CHECK_EQ(t.conns.items[i].protocol, PROTO_UDP);
    EngineStatus st = engine_status(e);
    CHECK_EQ(st.recorded, kept);
    engine_stop(e);
    // The recording holds what the filter kept, and reads back.
    CapFile cf;
    CHECK(capfile_open(&cf, rec, error, sizeof error));
    CapRecord r;
    u64 n = 0;
    while (capfile_read(&cf, &r)) n++;
    CHECK_EQ(n, kept);
    capfile_close(&cf);
    traffic_free(&t);
    os_remove_file(path);
    os_remove_file(rec);
}

TEST(engine_refuses_a_bad_filter_and_a_missing_file) {
    EngineOptions o = {.kind = SOURCE_DEMO, .synchronous = true};
    snprintf(o.filter, sizeof o.filter, "port nope-nope");
    char error[200];
    CHECK(engine_start(&o, error, sizeof error) == NULL);
    CHECK(str_starts_with(str_from_cstr(error), S("filter: column 6")));
    EngineOptions f = {.kind = SOURCE_FILE, .synchronous = true};
    snprintf(f.name, sizeof f.name, "/nonexistent/nex.pcap");
    CHECK(engine_start(&f, error, sizeof error) == NULL);
    EngineOptions d = {.kind = SOURCE_DEVICE, .synchronous = true};
    snprintf(d.name, sizeof d.name, "lo0");
    CHECK(engine_start(&d, error, sizeof error) == NULL);
}

TEST(engine_runs_the_demo_against_a_given_clock) {
    EngineOptions o = {.kind = SOURCE_DEMO, .synchronous = true, .demo_seed = 1};
    char error[200];
    Engine *e = engine_start(&o, error, sizeof error);
    CHECK(e != NULL);
    if (!e) return;
    EngineStatus st = engine_status(e);
    CHECK_EQ(st.local_count, 2);
    Traffic t;
    traffic_init(&t);
    traffic_set_locals(&t, st.locals, st.local_count);
    EngineBatch batch = {0};
    engine_take(e, &batch, 100000, T0);
    CHECK_EQ(batch.packets.len, 0); // the clock starts here
    engine_take(e, &batch, 100000, T0 + 5 * SEC);
    CHECK(batch.packets.len > 50);
    usize first = batch.packets.len;
    // Taking less than there is leaves the rest for later. No payloads are kept here, so the
    // queue's bytes were never allocated: splitting them must not compute NULL + 0, which
    // UBSan reports (AppleClang 17 in CI does; not every clang version does).
    engine_take(e, &batch, 10, T0 + 10 * SEC);
    CHECK_EQ(batch.packets.len, 10);
    CHECK_EQ(batch.bytes.len, 0);
    CHECK(engine_pending(e));
    CHECK(first > 0);
    engine_batch_free(&batch);
    engine_stop(e);
    traffic_free(&t);
}

static void wake(void *user) {
    (*(int *)user)++;
}

TEST(engine_runs_the_demo_on_its_thread) {
    int wakes = 0;
    EngineOptions o = {.kind = SOURCE_DEMO, .wake = wake, .wake_user = &wakes};
    char error[200];
    Engine *e = engine_start(&o, error, sizeof error);
    CHECK(e != NULL);
    if (!e) return;
    EngineBatch batch = {0};
    usize got = 0;
    for (int i = 0; i < 100 && !got; i++) {
        usleep(30000);
        engine_take(e, &batch, 100000, 0);
        got += batch.packets.len;
    }
    CHECK(got > 0);
    engine_stop(e);
    engine_batch_free(&batch);
}

TEST(engine_records_from_when_it_is_asked) {
    char rec[] = "/tmp/nex-record-XXXXXX";
    CHECK(os_temp_file(rec));
    EngineOptions o = {.kind = SOURCE_DEMO, .synchronous = true, .demo_seed = 2};
    char error[200];
    Engine *e = engine_start(&o, error, sizeof error);
    CHECK(e != NULL);
    if (!e) return;
    EngineBatch batch = {0};
    engine_take(e, &batch, 100000, T0);
    engine_take(e, &batch, 100000, T0 + 2 * SEC); // not recorded
    CHECK(engine_record(e, rec, error, sizeof error));
    CHECK(engine_status(e).recording);
    engine_take(e, &batch, 100000, T0 + 4 * SEC);
    u64 taken = batch.packets.len;
    EngineStatus st = engine_status(e);
    CHECK_EQ(st.recorded, taken);
    CHECK(engine_record(e, "", error, sizeof error));
    CHECK(!engine_status(e).recording);
    engine_take(e, &batch, 100000, T0 + 6 * SEC); // not recorded either
    CHECK(!engine_record(e, "/nonexistent/nex/x.pcap", error, sizeof error));
    engine_stop(e);
    engine_batch_free(&batch);
    CapFile cf;
    CHECK(capfile_open(&cf, rec, error, sizeof error));
    CapRecord r;
    u64 n = 0;
    while (capfile_read(&cf, &r)) n++;
    CHECK_EQ(n, taken);
    capfile_close(&cf);
    os_remove_file(rec);
}
