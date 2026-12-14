// traffic/engine: a capture running: frames read from a source on a thread of their own,
// decoded, judged by the filter, recorded when asked, and handed to the main thread in
// batches, which adds them to its Traffic.
//
// Three sources:
//   - an adapter (platform/capture.h), live, for as long as it runs;
//   - a capture file (pcap or pcapng), read as fast as it can be, to its end;
//   - the demo (traffic/demo.h), live, made up as the clock moves.
//
// With `synchronous` set there is no thread: frames are made or read in engine_take, on the
// caller's thread, against the clock it gives. The application tests run that way, so what
// they see depends only on their own clock.
#ifndef NEX_ENGINE_H
#define NEX_ENGINE_H

#include "base/array.h"
#include "base/base.h"
#include "net/addr.h"
#include "net/packet.h"
#include "traffic/traffic.h"

typedef enum SourceKind { SOURCE_DEVICE, SOURCE_FILE, SOURCE_DEMO } SourceKind;
const char *source_kind_name(SourceKind k);

typedef struct EngineOptions {
    SourceKind kind;
    char name[512]; // the adapter, or the file's path
    char filter[512];
    bool promiscuous;
    u32 snaplen;
    char record[512]; // a pcap file the frames the filter keeps are written to; "" for none
    bool synchronous;
    u64 demo_seed;
    u32 payload_copy;         // bytes of each packet's payload handed over with it, 0..65535
    void (*wake)(void *user); // called from the capture thread when a batch is ready
    void *wake_user;
} EngineOptions;

typedef enum EngineState {
    ENGINE_RUNNING,
    ENGINE_FINISHED, // the file was read to its end
    ENGINE_FAILED,   // the source failed: see error
    ENGINE_STOPPED,
} EngineState;

typedef struct EngineStatus {
    EngineState state;
    char error[160];
    u32 link;
    u64 frames;          // read from the source
    u64 system_received; // as the system counts them (live captures)
    u64 system_dropped;  // dropped by the system before Nex could read them
    u64 queue_dropped;   // dropped by Nex because the main thread fell behind
    u64 recorded;
    bool recording;
    u64 file_read, file_size; // bytes, for the progress of a file
    IpAddr locals[TRAFFIC_LOCALS];
    u32 local_count;
} EngineStatus;

typedef struct EnginePacket {
    Packet packet;
    bool kept;     // by the filter
    u16 bytes_len; // of its payload, in the batch's bytes from bytes_at
    u32 bytes_at;
} EnginePacket;

typedef struct EngineBatch {
    Array(EnginePacket) packets;
    ByteBuf bytes; // the packets' payloads, as far as payload_copy asks, in their order
    u64 undecoded;
} EngineBatch;

typedef struct Engine Engine;

// NULL with the reason when the source cannot be opened or the filter does not compile.
Engine *engine_start(const EngineOptions *options, char *error, usize cap);
// Moves what was captured since the last call into *batch (emptied first), at most `max`
// packets: the rest waits for the next call. A synchronous engine reads or makes it now,
// with now_ns as the clock (the demo's clock; ignored otherwise).
void engine_take(Engine *e, EngineBatch *batch, u32 max, u64 now_ns);
// Whether packets wait to be taken.
bool engine_pending(Engine *e);
EngineStatus engine_status(Engine *e);
// Starts recording to a pcap file what the filter keeps from now on, or stops (path ""). The
// file a recording was going to is finished first. False when the file cannot be written.
bool engine_record(Engine *e, const char *path, char *error, usize cap);
// Stops the source, finishes the recording and frees the engine.
void engine_stop(Engine *e);

void engine_batch_free(EngineBatch *batch);

#endif
