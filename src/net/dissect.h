// net/dissect: what the start of an application's message says, in one line. The protocols
// whose first bytes say something readable:
//
//   DNS (and mDNS, LLMNR)  the question and the answers: "query A api.example.com",
//                          "answer A api.example.com: 192.0.2.10"
//   HTTP/1.x (and SSDP)    the request line and Host, or the status line: "GET /index.html"
//   TLS                    the ClientHello's server name (SNI) and the protocols it offers
//                          (ALPN), the ServerHello's version and choice: what an HTTPS
//                          connection goes to, though the rest is encrypted
//   QUIC                   the kind of packet and the version; its server name is inside the
//                          encrypted Initial and is not read
//
// Input is hostile: every read is checked against the bytes given, names are bounded, and a
// message that is cut or malformed gives what could be read, or nothing (fuzz/fuzz_dissect.c).
#ifndef NEX_DISSECT_H
#define NEX_DISSECT_H

#include "base/base.h"
#include "net/packet.h"

typedef enum AppProto { APP_NONE, APP_DNS, APP_HTTP, APP_TLS, APP_QUIC, APP_COUNT } AppProto;
const char *app_proto_name(AppProto p);

typedef struct Dissection {
    u8 proto;          // AppProto
    bool request;      // a query, a request, a ClientHello: what the client sends
    char summary[160]; // one line
    char host[128];    // the name it is about: the DNS question, HTTP's Host, TLS's server name
    char alpn[48];     // TLS: the protocols offered, or the one chosen ("h2, http/1.1")
} Dissection;

// A DNS message (for DNS over TCP, without its length prefix).
bool dissect_dns(const u8 *d, usize len, Dissection *out);
// The start of an HTTP/1.x request or response.
bool dissect_http(const u8 *d, usize len, Dissection *out);
// The start of a TLS stream: a handshake record with a ClientHello or a ServerHello.
bool dissect_tls(const u8 *d, usize len, Dissection *out);
// A QUIC packet.
bool dissect_quic(const u8 *d, usize len, Dissection *out);

// What the transport and the ports suggest, then what the bytes look like. For TCP, `d` is
// the start of a stream (or of a segment that begins a message).
bool dissect(Protocol proto, u16 src_port, u16 dst_port, const u8 *d, usize len, Dissection *out);

#endif
