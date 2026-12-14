// Capture files, pcap and pcapng: reading stops at the first malformed byte, never past the
// input and never with an assertion; every record handed out lies inside the input.
#include "net/pcap.h"

int LLVMFuzzerTestOneInput(const u8 *data, usize size);
int LLVMFuzzerTestOneInput(const u8 *data, usize size) {
    CapReader r;
    capfile_reader_init(&r);
    usize at = 0;
    for (int guard = 0; guard < 100000; guard++) {
        CapRecord rec;
        long n = capfile_next(&r, data + at, size - at, &rec);
        if (n <= 0) break;
        ASSERT((usize)n <= size - at);
        if (rec.data) {
            ASSERT(rec.data >= data + at && rec.data + rec.caplen <= data + at + (usize)n);
            ASSERT(rec.caplen <= CAPFILE_MAX_RECORD);
        }
        at += (usize)n;
    }
    return 0;
}
