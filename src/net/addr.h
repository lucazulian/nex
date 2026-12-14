// net/addr: IPv4 and IPv6 addresses as values: parsing, the text form, what kind of address
// one is, and prefixes. An address is 17 bytes, copied freely; IPv4 lives in the first four
// bytes of the array and the rest are zero, so two equal addresses are equal byte for byte.
#ifndef NEX_ADDR_H
#define NEX_ADDR_H

#include "base/base.h"
#include "base/str.h"

typedef struct IpAddr {
    u8 family; // 4, 6, or 0 for none
    u8 bytes[16];
} IpAddr;

// Long enough for any address's text, with its terminator.
#define IP_TEXT_MAX 46

IpAddr ip_v4(u8 a, u8 b, u8 c, u8 d);
IpAddr ip_v6(const u8 bytes[16]);
// "192.0.2.1", "2001:db8::1", "::ffff:192.0.2.1". Strict: no leading zeros in IPv4 parts, no
// zone ("%en0"), no brackets. False on anything else.
bool ip_parse(Str s, IpAddr *out);
// The text form; IPv6 as RFC 5952 says (lower case, the longest run of zeros as "::", an
// IPv4-mapped address with its IPv4 part dotted). Returns the length; "" for no address.
usize ip_format(IpAddr a, char *out, usize cap);
bool ip_eq(IpAddr a, IpAddr b);
// IPv4 before IPv6, then byte order.
int ip_cmp(IpAddr a, IpAddr b);
u64 ip_hash(IpAddr a);

typedef enum IpScope {
    IP_SCOPE_GLOBAL,
    IP_SCOPE_PRIVATE,     // 10/8, 172.16/12, 192.168/16, 100.64/10, fc00::/7
    IP_SCOPE_LOOPBACK,    // 127/8, ::1
    IP_SCOPE_LINK_LOCAL,  // 169.254/16, fe80::/10
    IP_SCOPE_MULTICAST,   // 224/4, ff00::/8
    IP_SCOPE_BROADCAST,   // 255.255.255.255
    IP_SCOPE_UNSPECIFIED, // 0.0.0.0, ::
    IP_SCOPE_COUNT
} IpScope;
IpScope ip_scope(IpAddr a);
const char *ip_scope_name(IpScope scope);

// Whether `a` is in the network `net`/`bits` (same family; bits beyond the family's are false).
bool ip_in_prefix(IpAddr a, IpAddr net, u32 bits);
// "10.0.0.0/8", "2001:db8::/32", or a bare address (all its bits). False when the bits are
// more than the family has.
bool ip_parse_prefix(Str s, IpAddr *net, u32 *bits);

// "aa:bb:cc:dd:ee:ff".
usize mac_format(const u8 mac[6], char *out, usize cap);

#endif
