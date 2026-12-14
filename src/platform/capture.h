// platform/capture: frames as a network adapter sees them, and the adapters there are.
//
// Written against the system directly, with no capture library: on macOS and the BSDs a BPF
// device (/dev/bpf*), on Linux a packet socket (AF_PACKET). Both need a privilege: on macOS
// read access to /dev/bpf* (the group access_bpf that Wireshark's ChmodBPF sets up, or root),
// on Linux CAP_NET_RAW (`setcap cap_net_raw,cap_net_admin=eip nex`, or root). Without it,
// capture_open fails and says so.
//
// A live capture is read on a thread of its own (traffic/engine.c); the functions here block
// only for the timeout given.
#ifndef NEX_CAPTURE_H
#define NEX_CAPTURE_H

#include "base/base.h"

#define CAPTURE_NAME_MAX 64
#define CAPTURE_ADDRS_MAX 8

typedef struct CaptureAddr {
    u8 family; // 4 or 6
    u8 bytes[16];
} CaptureAddr;

typedef struct CaptureDevice {
    char name[CAPTURE_NAME_MAX]; // "en0", "eth0", "lo0"
    CaptureAddr addrs[CAPTURE_ADDRS_MAX];
    u32 addr_count;
    bool up, running, loopback;
} CaptureDevice;

// The adapters, up ones with addresses first, at most cap of them. Returns how many.
u32 capture_devices(CaptureDevice *out, u32 cap);
// The adapter whose traffic most likely leaves the machine: the first up one, not loopback,
// with an IPv4 address. False when there is none.
bool capture_default_device(char *out, usize cap);

typedef struct LiveCapture LiveCapture;

// Starts capturing on a device. *link is its link type (packet.h's LINK_*). NULL with the
// reason in error when the device cannot be opened (no privilege, no such device).
LiveCapture *capture_open(const char *device, bool promiscuous, u32 snaplen, u32 *link, char *error,
                          usize cap);

typedef void (*CaptureFrame)(void *user, const u8 *data, u32 caplen, u32 wire_len, u64 ts_ns);
// Waits up to timeout_ms for frames and hands each to fn. Returns how many, or -1 when the
// device went away or failed (the reason in error).
int capture_read(LiveCapture *c, u32 timeout_ms, CaptureFrame fn, void *user, char *error,
                 usize cap);
// Frames the system received for this capture, and those it dropped for want of room.
void capture_stats(LiveCapture *c, u64 *received, u64 *dropped);
void capture_close(LiveCapture *c);

// The name of an address, from the system's resolver (reverse DNS, /etc/hosts). Blocks:
// call it from a pool thread. False when it has none.
bool capture_reverse_name(const CaptureAddr *addr, char *out, usize cap);

#endif
