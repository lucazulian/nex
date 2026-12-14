// nex_sample PATH [SECONDS] [SEED]: writes a pcap file of the demo's traffic, as a capture of
// a real adapter would be. The smoke test and the documentation's examples read it, and so
// can anyone who wants a capture to open without capturing.
#include "net/packet.h"
#include "net/pcap.h"
#include "traffic/demo.h"

#include <stdio.h>
#include <stdlib.h>

static void to_writer(void *user, const u8 *frame, u32 len, u64 ts) {
    pcap_writer_add(user, ts, frame, len, len);
}

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "usage: nex_sample PATH [SECONDS] [SEED]\n");
        return 2;
    }
    u32 seconds = argc > 2 ? (u32)atoi(argv[2]) : 120;
    u64 seed = argc > 3 ? (u64)atoll(argv[3]) : 1;
    PcapWriter w;
    if (!pcap_writer_open(&w, argv[1], LINK_ETHERNET, 65535)) {
        fprintf(stderr, "nex_sample: cannot write %s\n", argv[1]);
        return 1;
    }
    // A fixed start, so the same arguments give the same file.
    u64 start = 1765000000ull * 1000000000ull;
    Demo d;
    demo_init(&d, seed, start);
    demo_run(&d, start + (u64)seconds * 1000000000ull, to_writer, &w);
    u64 n = w.records;
    if (!pcap_writer_close(&w)) {
        fprintf(stderr, "nex_sample: writing %s failed\n", argv[1]);
        return 1;
    }
    printf("%llu frames written to %s\n", (unsigned long long)n, argv[1]);
    return 0;
}
