// net/services: the service a port is known for ("https", "dns"...), from a table of the
// ports IANA assigns and those common practice gives a meaning to. A connection's service is
// that of its server's port: the side whose port has a name, the lower one when both do.
#ifndef NEX_SERVICES_H
#define NEX_SERVICES_H

#include "base/base.h"
#include "base/str.h"
#include "net/packet.h"

// The name of `port` for a transport (PROTO_TCP or PROTO_UDP); NULL when it has none.
const char *service_name(u16 port, Protocol protocol);
// A connection's service, and in *port the port it was found on. "ICMP", "ARP" for those
// protocols; NULL (and *port 0) when neither port has a name.
const char *service_of(u16 src_port, u16 dst_port, Protocol protocol, u16 *port);
// The port a service's name stands for ("https" is 443), ignoring case; 0 for none.
u16 service_port(Str name);
// Entries in the table, for tests.
u32 service_count(void);

#endif
