// net/packet: what a captured frame says, decoded from its bytes. The link layers a capture
// gives (Ethernet with VLAN tags, BSD loopback, Linux cooked captures, raw IP), then IPv4 or
// IPv6 (with its extension headers), then TCP, UDP, ICMP, ICMPv6, or ARP beside IP.
//
// Frames come from the network and from files: they are hostile. packet_decode reads only
// inside the bytes it is given and returns false for what it cannot make sense of; it never
// asserts on input (fuzz/fuzz_packet.c).
//
// packet_build is the inverse, for the demo traffic, tests and fuzz seeds: it writes a frame
// that decodes back to the same Packet.
#ifndef NEX_PACKET_H
#define NEX_PACKET_H

#include "base/base.h"
#include "net/addr.h"

// Link types, as pcap files number them (LINKTYPE_*).
enum {
    LINK_NULL = 0, // BSD loopback: a 4-byte family in the host's byte order
    LINK_ETHERNET = 1,
    LINK_RAW = 101,       // an IP packet, version in its first nibble
    LINK_LOOP = 108,      // OpenBSD loopback: the family in network byte order
    LINK_LINUX_SLL = 113, // Linux "cooked" capture, version 1
    LINK_IPV4 = 228,
    LINK_IPV6 = 229,
    LINK_LINUX_SLL2 = 276,
};
bool link_supported(u32 link);
const char *link_name(u32 link);

typedef enum Protocol {
    PROTO_OTHER,
    PROTO_TCP,
    PROTO_UDP,
    PROTO_ICMP, // ICMP or ICMPv6
    PROTO_ARP,
    PROTO_COUNT
} Protocol;
const char *protocol_name(Protocol p);

enum { TCP_FIN = 1, TCP_SYN = 2, TCP_RST = 4, TCP_PSH = 8, TCP_ACK = 16, TCP_URG = 32 };
enum { ARP_REQUEST = 1, ARP_REPLY = 2 };

typedef struct Packet {
    u64 ts_ns;     // capture time, nanoseconds since the Unix epoch
    u32 wire_len;  // the frame's length on the wire, which a snapshot length may have cut
    u8 ip_version; // 4 or 6; for ARP the version of the addresses (4), 0 when there are none
    u8 protocol;   // Protocol
    u8 ip_proto;   // the IP protocol number (6, 17, 1, 58...); 0 for ARP
    u8 tcp_flags;
    IpAddr src, dst;
    u16 src_port, dst_port; // 0 when the protocol has none
    u8 icmp_type, icmp_code;
    u16 arp_op;
    bool has_mac;
    u8 src_mac[6], dst_mac[6];
    u16 payload_len;      // bytes after the transport header, as far as the capture has them
    u16 payload_off;      // where they start in the frame (when payload_len > 0)
    u32 tcp_seq, tcp_ack; // TCP's sequence and acknowledgment numbers
} Packet;

// False when the frame is not IP nor ARP, or is cut or malformed before its addresses.
// A transport header that is cut leaves the ports 0 and the protocol known.
bool packet_decode(u32 link, const u8 *data, usize len, u32 wire_len, u64 ts_ns, Packet *out);

// Writes a frame of link type LINK_ETHERNET, LINK_RAW or LINK_NULL carrying what `p` says
// (TCP's sequence and acknowledgment numbers included),
// followed by `payload_len` bytes of payload (zeros when payload is NULL). IPv4 headers get
// their checksum. Returns the length, or 0 when it does not fit in cap or `p` cannot be
// written (an unsupported link, ARP over IPv6, ARP without Ethernet).
usize packet_build(u32 link, const Packet *p, const u8 *payload, usize payload_len, u8 *out,
                   usize cap);

#endif
