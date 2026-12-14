// traffic/demo: traffic made up on the spot, for trying Nex without the privilege a capture
// needs, for its screenshots and for its application tests. A small household: a laptop on a
// home network talking to an API, a CDN with bursts of downloads, DNS, QUIC over IPv6, ssh,
// NTP, mail, multicast discovery, DHCP broadcasts, ARP and pings.
//
// Every address is in the ranges set apart for documentation (192.0.2.0/24, 198.51.100.0/24,
// 203.0.113.0/24, 2001:db8::/32) or private: nothing here is anybody's real host. The demo
// names its hosts and places them itself (demo_name, demo_geo), as reverse DNS and the
// databases would.
//
// The frames are real Ethernet frames, built with packet_build and decoded like captured
// ones, and the same seed and clock give the same frames. They carry what such traffic does:
// TCP conversations that begin with their handshake and go on in sequence, TLS hellos with the
// server's name, DNS questions and answers, HTTP in clear to the tracker, SSH banners, QUIC
// Initials, mDNS, SSDP and NTP; what TLS and QUIC encrypt is random bytes.
#ifndef NEX_DEMO_H
#define NEX_DEMO_H

#include "base/base.h"
#include "base/rng.h"
#include "net/addr.h"
#include "net/mmdb.h"

// A conversation the demo keeps going: its sequence numbers, and whether it began.
typedef struct DemoFlow {
    u8 host, proto;
    u16 lport, rport;
    u32 seq_out, seq_in;
    bool open;
    u32 sent; // messages sent, for those whose first ones differ (QUIC's Initial)
} DemoFlow;

#define DEMO_FLOWS 64

typedef struct Demo {
    Rng rng;
    u64 slot_ns; // the start of the next 100 ms slot to fill
    u32 slots;   // filled so far
    u16 next_port;
    u16 dns_id;
    DemoFlow flows[DEMO_FLOWS]; // a ring: the oldest goes for a new one
    u32 flow_count;
} Demo;

void demo_init(Demo *d, u64 seed, u64 start_ns);
typedef void (*DemoFrame)(void *user, const u8 *frame, u32 len, u64 ts_ns);
// The frames of the slots that end before now_ns, through fn. Returns how many. Every slot
// since the last call is filled: a caller that slept long skips ahead with demo_skip.
u32 demo_run(Demo *d, u64 now_ns, DemoFrame fn, void *user);
// Moves the clock on to now_ns, leaving the slots before it empty.
void demo_skip(Demo *d, u64 now_ns);

// The laptop's own addresses.
u32 demo_locals(IpAddr *out, u32 cap);
bool demo_name(IpAddr ip, char *out, usize cap);
bool demo_geo(IpAddr ip, GeoInfo *out);

#endif
