// Frames of every link type Nex reads: decoding never reads past the frame nor asserts.
#include "net/packet.h"

int LLVMFuzzerTestOneInput(const u8 *data, usize size);
int LLVMFuzzerTestOneInput(const u8 *data, usize size) {
    static const u32 links[] = {LINK_NULL,      LINK_ETHERNET, LINK_RAW,  LINK_LOOP,
                                LINK_LINUX_SLL, LINK_IPV4,     LINK_IPV6, LINK_LINUX_SLL2};
    if (!size) return 0;
    u32 link = links[data[0] % ARRAY_LEN(links)];
    Packet p;
    if (packet_decode(link, data + 1, size - 1, (u32)size, 0, &p)) {
        ASSERT(p.protocol < PROTO_COUNT);
        ASSERT(p.wire_len >= size - 1 || p.wire_len == size);
        // What decoded writes again, and decodes the same.
        u8 frame[2048];
        if (p.protocol != PROTO_ARP || p.ip_version == 4) {
            usize n = packet_build(p.protocol == PROTO_ARP ? LINK_ETHERNET : LINK_RAW, &p, NULL, 0,
                                   frame, sizeof frame);
            Packet q;
            if (n && packet_decode(p.protocol == PROTO_ARP ? LINK_ETHERNET : LINK_RAW, frame, n,
                                   (u32)n, 0, &q)) {
                ASSERT(q.protocol == p.protocol || p.protocol == PROTO_OTHER ||
                       q.protocol == PROTO_OTHER);
                ASSERT(ip_eq(q.src, p.src) && ip_eq(q.dst, p.dst));
            }
        }
    }
    return 0;
}
