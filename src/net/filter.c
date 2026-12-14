#include "net/filter.h"

#include "base/array.h"
#include "net/services.h"

#include <stdio.h>

typedef enum NodeKind {
    N_ALL,
    N_OR,
    N_AND,
    N_NOT,
    N_PROTO,
    N_HOST,
    N_NET,
    N_PORT,
    N_LESS,
    N_GREATER,
} NodeKind;

typedef enum FProto { FP_IP, FP_IP6, FP_TCP, FP_UDP, FP_ICMP, FP_ICMP6, FP_ARP, FP_COUNT } FProto;
static const char *const k_protos[FP_COUNT] = {"ip", "ip6", "tcp", "udp", "icmp", "icmp6", "arp"};

typedef enum FDir { FD_ANY, FD_SRC, FD_DST, FD_BOTH } FDir;

typedef struct Node Node;
struct Node {
    NodeKind kind;
    Node *a, *b;
    u8 proto, dir;
    IpAddr addr;
    u32 bits;
    u32 lo, hi; // ports, or the length of less and greater
};

struct Filter {
    Node *root;
};

#define MAX_DEPTH 64

typedef struct Parser {
    Arena *arena;
    Str text;
    usize at;     // where the next token starts
    Str tok;      // the current token, empty at the end
    usize tok_at; // its offset
    Str error;
    u32 depth;
} Parser;

static bool is_word_char(char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' ||
           c == ':' || c == '/' || c == '-' || c == '_';
}

static void advance(Parser *p) {
    Str t = p->text;
    while (p->at < t.len && (t.ptr[p->at] == ' ' || t.ptr[p->at] == '\t' || t.ptr[p->at] == '\n' ||
                             t.ptr[p->at] == '\r'))
        p->at++;
    p->tok_at = p->at;
    if (p->at >= t.len) {
        p->tok =
            (Str){t.ptr + t.len, 0}; // mutate: ignore (an empty token: its pointer is not read)
        return;
    }
    usize start = p->at;
    char c = t.ptr[start];
    // Past the end the token is cut back to the text anyway (str_sub), so this bound only keeps
    // the read of the next byte inside the text.
    bool has_next = start + 1 < t.len; // mutate: ignore (as above)
    if ((c == '&' || c == '|') && has_next && t.ptr[start + 1] == c) {
        p->at += 2;
    } else if (is_word_char(c)) {
        while (p->at < t.len && is_word_char(t.ptr[p->at])) p->at++;
    } else {
        p->at++; // a character of its own: '(', ')', '!', or one that nothing accepts
    }
    p->tok = str_sub(t, start, p->at);
}

static void fail(Parser *p, const char *what) {
    if (!p->error.len) {
        if (p->tok.len)
            p->error = str_fmt(p->arena, "column %zu: %s, not \"%.*s\"", p->tok_at + 1, what,
                               STR_ARG(p->tok));
        else
            p->error = str_fmt(p->arena, "column %zu: %s at the end", p->tok_at + 1, what);
    }
}

static bool word_is(Str tok, const char *word) {
    usize n = strlen(word);
    if (tok.len != n) return false;
    for (usize i = 0; i < n; i++) {
        char c = tok.ptr[i];
        // No word has a 'z', so 'Z' lowered or not compares the same.
        if (c >= 'A' && c <= 'Z') c = (char)(c + 32); // mutate: ignore (as above)
        if (c != word[i]) return false;
    }
    return true;
}

static int proto_word(Str tok) {
    for (int i = 0; i < FP_COUNT; i++)
        if (word_is(tok, k_protos[i])) return i;
    return -1;
}

static Node *node(Parser *p, NodeKind kind) {
    Node *n = arena_alloc(p->arena, Node);
    n->kind = kind;
    return n;
}

static Node *binary(Parser *p, NodeKind kind, Node *a, Node *b) {
    Node *n = node(p, kind);
    n->a = a, n->b = b;
    return n;
}

static bool parse_number(Str s, u32 max, u32 *out) {
    if (!s.len || s.len > 10) return false;
    u64 v = 0;
    for (usize i = 0; i < s.len; i++) {
        if (s.ptr[i] < '0' || s.ptr[i] > '9') return false;
        v = v * 10 + (u64)(s.ptr[i] - '0');
    }
    if (v > max) return false;
    *out = (u32)v;
    return true;
}

static bool parse_port(Str s, u32 *out) {
    if (parse_number(s, 65535, out)) return true;
    u16 port = service_port(s);
    if (!port) return false;
    *out = port;
    return true;
}

static bool is_keyword(Str tok) {
    static const char *const words[] = {"and", "or",   "not",       "src",  "dst",    "host",
                                        "net", "port", "portrange", "less", "greater"};
    for (usize i = 0; i < ARRAY_LEN(words); i++)
        if (word_is(tok, words[i])) return true;
    return proto_word(tok) >= 0;
}

// A token that can only be an address, a prefix or a port: the start of a "what" with its
// kind left out.
static bool is_value(Str tok) {
    return tok.len && is_word_char(tok.ptr[0]) && !is_keyword(tok);
}

static Node *parse_expr(Parser *p);

// [dir] what, with the direction already read into `dir`.
static Node *parse_what(Parser *p, FDir dir) {
    Str tok = p->tok;
    if (word_is(tok, "host")) {
        advance(p);
        Node *n = node(p, N_HOST);
        n->dir = (u8)dir;
        if (!ip_parse(p->tok, &n->addr)) return fail(p, "expected an address"), NULL;
        advance(p);
        return n;
    }
    if (word_is(tok, "net")) {
        advance(p);
        Node *n = node(p, N_NET);
        n->dir = (u8)dir;
        if (!ip_parse_prefix(p->tok, &n->addr, &n->bits))
            return fail(p, "expected a network such as 10.0.0.0/8"), NULL;
        advance(p);
        return n;
    }
    if (word_is(tok, "port")) {
        advance(p);
        Node *n = node(p, N_PORT);
        n->dir = (u8)dir;
        if (!parse_port(p->tok, &n->lo)) return fail(p, "expected a port"), NULL;
        n->hi = n->lo;
        advance(p);
        return n;
    }
    if (word_is(tok, "portrange")) {
        advance(p);
        Node *n = node(p, N_PORT);
        n->dir = (u8)dir;
        usize dash = str_find_char(p->tok, '-');
        if (dash == STR_NPOS || !parse_port(str_sub(p->tok, 0, dash), &n->lo) ||
            !parse_port(str_sub(p->tok, dash + 1, p->tok.len), &n->hi))
            return fail(p, "expected a range of ports such as 6000-6010"), NULL;
        if (n->lo > n->hi) return fail(p, "expected the lower port first"), NULL;
        advance(p);
        return n;
    }
    if (is_value(tok)) {
        Node *n;
        if (str_find_char(tok, '/') != STR_NPOS) {
            n = node(p, N_NET);
            if (!ip_parse_prefix(tok, &n->addr, &n->bits))
                return fail(p, "expected a network such as 10.0.0.0/8"), NULL;
        } else if (str_find_char(tok, '.') != STR_NPOS || str_find_char(tok, ':') != STR_NPOS) {
            n = node(p, N_HOST);
            if (!ip_parse(tok, &n->addr)) return fail(p, "expected an address"), NULL;
        } else {
            n = node(p, N_PORT);
            if (!parse_port(tok, &n->lo)) return fail(p, "expected a port or an address"), NULL;
            n->hi = n->lo;
        }
        n->dir = (u8)dir;
        advance(p);
        return n;
    }
    return fail(p, "expected host, net, port or portrange"), NULL;
}

// "src", "dst", "src or dst", "src and dst", or nothing.
static bool parse_dir(Parser *p, FDir *dir) {
    *dir = FD_ANY;
    bool src = word_is(p->tok, "src"), dst = word_is(p->tok, "dst");
    if (!src && !dst) return false;
    *dir = src ? FD_SRC : FD_DST;
    advance(p);
    // "src or dst host x": look past the operator for the other direction.
    if (word_is(p->tok, "or") || word_is(p->tok, "and")) {
        Parser save = *p;
        bool both = word_is(p->tok, "and");
        advance(p);
        if (word_is(p->tok, src ? "dst" : "src")) {
            *dir = both ? FD_BOTH : FD_ANY;
            advance(p);
        } else {
            *p = save;
        }
    }
    return true;
}

static Node *parse_primary(Parser *p) {
    if (p->tok.len == 1 && p->tok.ptr[0] == '(') {
        if (++p->depth > MAX_DEPTH) return fail(p, "too deeply nested"), NULL;
        advance(p);
        Node *n = parse_expr(p);
        if (!n) return NULL;
        if (!(p->tok.len == 1 && p->tok.ptr[0] == ')')) return fail(p, "expected ')'"), NULL;
        advance(p);
        p->depth--;
        return n;
    }
    if (word_is(p->tok, "less") || word_is(p->tok, "greater")) {
        Node *n = node(p, word_is(p->tok, "less") ? N_LESS : N_GREATER);
        advance(p);
        if (!parse_number(p->tok, 0xffffffffu, &n->lo)) return fail(p, "expected a length"), NULL;
        advance(p);
        return n;
    }
    Node *proto = NULL;
    int pw = proto_word(p->tok);
    if (pw >= 0) {
        proto = node(p, N_PROTO);
        proto->proto = (u8)pw;
        advance(p);
    }
    FDir dir;
    bool has_dir = parse_dir(p, &dir);
    bool what = has_dir || word_is(p->tok, "host") || word_is(p->tok, "net") ||
                word_is(p->tok, "port") || word_is(p->tok, "portrange") || is_value(p->tok);
    if (!what) {
        if (proto) return proto;
        return fail(p, "expected a protocol, host, net or port"), NULL;
    }
    Node *w = parse_what(p, dir);
    if (!w) return NULL;
    return proto ? binary(p, N_AND, proto, w) : w;
}

static Node *parse_not(Parser *p) {
    if (word_is(p->tok, "not") || (p->tok.len == 1 && p->tok.ptr[0] == '!')) {
        if (++p->depth > MAX_DEPTH) return fail(p, "too deeply nested"), NULL;
        advance(p);
        Node *inner = parse_not(p);
        p->depth--;
        if (!inner) return NULL;
        Node *n = node(p, N_NOT);
        n->a = inner;
        return n;
    }
    return parse_primary(p);
}

static Node *parse_and(Parser *p) {
    Node *left = parse_not(p);
    while (left && (word_is(p->tok, "and") || str_eq(p->tok, S("&&")))) {
        advance(p);
        Node *right = parse_not(p);
        if (!right) return NULL;
        left = binary(p, N_AND, left, right);
    }
    return left;
}

static Node *parse_expr(Parser *p) {
    Node *left = parse_and(p);
    while (left && (word_is(p->tok, "or") || str_eq(p->tok, S("||")))) {
        advance(p);
        Node *right = parse_and(p);
        if (!right) return NULL;
        left = binary(p, N_OR, left, right);
    }
    return left;
}

Filter *filter_compile(Arena *arena, Str text, Str *error) {
    Parser p = {.arena = arena, .text = text};
    if (error) *error = (Str){0};
    Filter *f = arena_alloc(arena, Filter);
    advance(&p);
    if (!p.tok.len) {
        f->root = node(&p, N_ALL);
        return f;
    }
    f->root = parse_expr(&p);
    if (f->root && p.tok.len) {
        fail(&p, "expected and, or, or the end");
        f->root = NULL;
    }
    if (!f->root) {
        if (error) *error = p.error;
        return NULL;
    }
    return f;
}

static bool match_addr(const Node *n, const Packet *pk) {
    bool s, d;
    if (n->kind == N_HOST) {
        s = ip_eq(pk->src, n->addr);
        d = ip_eq(pk->dst, n->addr);
    } else {
        s = ip_in_prefix(pk->src, n->addr, n->bits);
        d = ip_in_prefix(pk->dst, n->addr, n->bits);
    }
    switch (n->dir) {
    case FD_SRC:
        return s;
    case FD_DST:
        return d;
    case FD_BOTH:
        return s && d;
    default:
        return s || d;
    }
}

static bool match(const Node *n, const Packet *pk) {
    switch (n->kind) {
    case N_ALL:
        return true;
    case N_OR:
        return match(n->a, pk) || match(n->b, pk);
    case N_AND:
        return match(n->a, pk) && match(n->b, pk);
    case N_NOT:
        return !match(n->a, pk);
    case N_PROTO:
        switch (n->proto) {
        case FP_IP:
            return pk->ip_version == 4 && pk->protocol != PROTO_ARP;
        case FP_IP6:
            return pk->ip_version == 6;
        case FP_TCP:
            return pk->protocol == PROTO_TCP;
        case FP_UDP:
            return pk->protocol == PROTO_UDP;
        case FP_ICMP:
            return pk->protocol == PROTO_ICMP && pk->ip_version == 4;
        case FP_ICMP6:
            return pk->protocol == PROTO_ICMP && pk->ip_version == 6;
        case FP_ARP:
            return pk->protocol == PROTO_ARP;
        default:
            return false; // mutate: ignore (the parser makes no other protocol)
        }
    case N_HOST:
    case N_NET:
        return match_addr(n, pk);
    case N_PORT: {
        if (pk->protocol != PROTO_TCP && pk->protocol != PROTO_UDP) return false;
        bool s = pk->src_port >= n->lo && pk->src_port <= n->hi;
        bool d = pk->dst_port >= n->lo && pk->dst_port <= n->hi;
        return n->dir == FD_SRC ? s : n->dir == FD_DST ? d : n->dir == FD_BOTH ? s && d : s || d;
    }
    case N_LESS:
        return pk->wire_len <= n->lo;
    case N_GREATER:
        return pk->wire_len >= n->lo;
    }
    return false; // mutate: ignore (every kind returns above)
}

bool filter_match(const Filter *f, const Packet *p) {
    return match(f->root, p);
}

bool filter_is_all(const Filter *f) {
    return f->root->kind == N_ALL;
}

static void put(ByteBuf *out, const char *s) {
    array_append(out, (const u8 *)s, strlen(s));
}

static void write_node(ByteBuf *out, const Node *n, NodeKind parent) {
    char buf[96];
    static const char *const dirs[] = {"", "src ", "dst ", "src and dst "};
    switch (n->kind) {
    case N_ALL:
        break;
    case N_OR:
    case N_AND: {
        // An or inside an and needs its parentheses; so does any binary node under a not.
        bool paren = (n->kind == N_OR && parent == N_AND) || parent == N_NOT;
        if (paren) put(out, "(");
        write_node(out, n->a, n->kind);
        put(out, n->kind == N_OR ? " or " : " and ");
        write_node(out, n->b, n->kind);
        if (paren) put(out, ")");
        break;
    }
    case N_NOT:
        put(out, "not ");
        write_node(out, n->a, N_NOT);
        break;
    case N_PROTO:
        put(out, k_protos[n->proto]);
        break;
    case N_HOST:
    case N_NET: {
        char addr[IP_TEXT_MAX];
        ip_format(n->addr, addr, sizeof addr);
        if (n->kind == N_HOST)
            snprintf(buf, sizeof buf, "%shost %s", dirs[n->dir], addr);
        else
            snprintf(buf, sizeof buf, "%snet %s/%u", dirs[n->dir], addr, n->bits);
        put(out, buf);
        break;
    }
    case N_PORT:
        if (n->lo == n->hi)
            snprintf(buf, sizeof buf, "%sport %u", dirs[n->dir], n->lo);
        else
            snprintf(buf, sizeof buf, "%sportrange %u-%u", dirs[n->dir], n->lo, n->hi);
        put(out, buf);
        break;
    case N_LESS:
    case N_GREATER:
        snprintf(buf, sizeof buf, "%s %u", n->kind == N_LESS ? "less" : "greater", n->lo);
        put(out, buf);
        break; // mutate: ignore (the last case)
    }
}

Str filter_format(Arena *arena, const Filter *f) {
    ByteBuf out = {0};
    write_node(&out, f->root, N_ALL);
    Str s = str_dup(arena, (Str){(const char *)out.items, out.len});
    array_free(&out); // mutate: ignore (only a leak shows it)
    return s;
}
