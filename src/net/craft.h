// net/craft: application messages written out, the inverse of net/dissect: a DNS query and its
// answer, a TLS ClientHello and ServerHello, HTTP requests and responses. For the demo, whose
// traffic carries them as a real network would, and for the tests. Each returns the bytes
// written, 0 when they do not fit in cap.
#ifndef NEX_CRAFT_H
#define NEX_CRAFT_H

#include "base/base.h"
#include "net/addr.h"

usize craft_dns_query(u8 *out, usize cap, u16 id, const char *name, u16 type);
// An answer to that query with `count` addresses (A for IPv4, AAAA for IPv6), and a CNAME
// first when cname is not NULL. rcode 3 (no such name) with no addresses.
usize craft_dns_answer(u8 *out, usize cap, u16 id, const char *name, u16 type, const char *cname,
                       const IpAddr *addrs, u32 count, u8 rcode);
// A TLS 1.3 ClientHello in its record: the server name, then ALPN ("h2,http/1.1"), and `pad`
// bytes of padding extension (a large hello spans several segments).
usize craft_tls_client_hello(u8 *out, usize cap, const char *server_name, const char *alpn,
                             usize pad);
usize craft_tls_server_hello(u8 *out, usize cap, const char *alpn);
// "GET /path HTTP/1.1" with Host and User-Agent; a response with its status, Content-Type and
// a body of `body` bytes.
usize craft_http_request(u8 *out, usize cap, const char *method, const char *path,
                         const char *host);
usize craft_http_response(u8 *out, usize cap, u16 status, const char *reason, const char *type,
                          const char *body);

#endif
