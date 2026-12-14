// net/filter: which packets a capture keeps, written as pcap filters are ("tcp port 443",
// "host 192.0.2.1 and not udp", "src net 10.0.0.0/8 or ip6"). A subset of that language,
// evaluated on a decoded Packet instead of compiled to BPF:
//
//   expr      := and ("or" | "||") and ...
//   and       := not ("and" | "&&") not ...
//   not       := ("not" | "!") not | primary
//   primary   := "(" expr ")" | [proto] [dir] what | proto
//   proto     := "ip" | "ip6" | "tcp" | "udp" | "icmp" | "icmp6" | "arp"
//   dir       := "src" | "dst" | "src or dst" | "src and dst"
//   what      := "host" ADDR | "net" ADDR/BITS | "port" N | "portrange" N-M
//              | ADDR | ADDR/BITS | N             (the kind told by its form)
//   primary   := "less" N | "greater" N           (the frame's length on the wire)
//
// "tcp port 80" is "tcp and port 80". Words are case-insensitive; a port may be a service's
// name ("port https"). The text comes from a person, and from settings files: a mistake is an
// error message with its column, never an assertion (fuzz/fuzz_filter.c).
#ifndef NEX_FILTER_H
#define NEX_FILTER_H

#include "base/arena.h"
#include "base/str.h"
#include "net/packet.h"

typedef struct Filter Filter;

// The filter in the arena; NULL with *error ("column 5: expected a port") on a mistake.
// An empty or blank text is a filter that keeps everything.
Filter *filter_compile(Arena *arena, Str text, Str *error);
bool filter_match(const Filter *f, const Packet *p);
// Whether the filter keeps everything (it was empty).
bool filter_is_all(const Filter *f);
// The filter written again in its canonical form: lower case, every operator spelled out, the
// qualifiers made explicit, parentheses where the grouping needs them. Compiling it gives a
// filter that keeps the same packets, and writes the same text.
Str filter_format(Arena *arena, const Filter *f);

#endif
