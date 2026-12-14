// Application messages from the network: every dissector reads only inside the bytes given,
// never loops on DNS pointers, and writes only printable text.
#include "net/dissect.h"

static void printable(const char *s) {
    for (; *s; s++) ASSERT((unsigned char)*s >= 0x20);
}

int LLVMFuzzerTestOneInput(const u8 *data, usize size);
int LLVMFuzzerTestOneInput(const u8 *data, usize size) {
    Dissection d;
    bool (*const fns[])(const u8 *, usize, Dissection *) = {dissect_dns, dissect_http, dissect_tls,
                                                            dissect_quic};
    for (usize i = 0; i < ARRAY_LEN(fns); i++) {
        if (fns[i](data, size, &d)) {
            printable(d.host);
            printable(d.alpn);
            ASSERT(d.proto > APP_NONE && d.proto < APP_COUNT);
        }
    }
    static const u16 ports[] = {53, 80, 443, 1900, 5353, 50000};
    if (size >= 2) {
        Protocol proto = data[0] & 1 ? PROTO_TCP : PROTO_UDP;
        dissect(proto, ports[data[1] % ARRAY_LEN(ports)], 50001, data + 2, size - 2, &d);
    }
    return 0;
}
