// net/pcap: capture files. Reads the classic pcap format (either byte order, microsecond or
// nanosecond timestamps) and pcapng (section, interface, enhanced and simple packet blocks;
// several interfaces, each with its own link type and time resolution). Writes classic pcap,
// which every tool reads.
//
// The reader works on bytes that arrive in pieces: capfile_feed takes what has been read so far
// and hands back whole records, so a file of any size is read a block at a time, and the
// same code reads a file in memory (tests, fuzz/fuzz_pcap.c). Input is hostile: a malformed
// file ends the read with an error, never an assertion.
#ifndef NEX_PCAP_H
#define NEX_PCAP_H

#include "base/array.h"
#include "base/base.h"

#include <stdio.h>

// The largest record either format may hold; a larger one is an error, not an allocation.
#define CAPFILE_MAX_RECORD (256u * 1024u)
#define CAPFILE_MAX_INTERFACES 64

typedef struct CapRecord {
    u64 ts_ns;
    u32 link;
    u32 caplen, wire_len;
    const u8 *data; // caplen bytes, valid until the next call
} CapRecord;

typedef enum CapFormat { CAPFILE_UNKNOWN, CAPFILE_PCAP, CAPFILE_PCAPNG } CapFormat;

typedef struct CapReader {
    CapFormat format;
    bool swapped; // the file's byte order is not this machine's
    bool nanos;   // classic pcap: nanosecond timestamps
    u32 link;     // classic pcap: the link type of every record
    u32 snaplen;
    struct {
        u32 link;
        u64 units_per_s; // pcapng's if_tsresol, 10^6 by default
    } ifaces[CAPFILE_MAX_INTERFACES];
    u32 iface_count;
    char error[96]; // set once the input is found malformed; nothing more is read
} CapReader;

void capfile_reader_init(CapReader *r);
// Reads the next record from `data` (len bytes, the unread part of the input). Returns:
//   > 0  a record was read and that many bytes were used (also for blocks that hold no
//        record in pcapng: *rec is then left with caplen 0 and data NULL)
//   0    more bytes are needed (at the end of the input: the file ends there, or is cut)
//   < 0  the input is malformed; r->error says why
long capfile_next(CapReader *r, const u8 *data, usize len, CapRecord *rec);

// A capture file read from disk a piece at a time.
typedef struct CapFile {
    FILE *f;
    CapReader reader;
    u8 *buf;
    usize len, at, cap;
    bool eof;
    u64 size, read; // bytes in the file, and read so far
} CapFile;
// False with the reason when the file cannot be opened or is not a capture.
bool capfile_open(CapFile *cf, const char *path, char *error, usize cap);
// The next record that holds a frame. False at the end or on an error (cf->reader.error).
bool capfile_read(CapFile *cf, CapRecord *rec);
void capfile_close(CapFile *cf);

// Classic pcap, microsecond timestamps, in this machine's byte order.
void pcap_write_header(ByteBuf *out, u32 link, u32 snaplen);
void pcap_write_record(ByteBuf *out, u64 ts_ns, const u8 *data, u32 caplen, u32 wire_len);

// A pcap file being written: what a capture records while it runs.
typedef struct PcapWriter {
    FILE *f;
    u64 records;
    bool failed;
} PcapWriter;
bool pcap_writer_open(PcapWriter *w, const char *path, u32 link, u32 snaplen);
void pcap_writer_add(PcapWriter *w, u64 ts_ns, const u8 *data, u32 caplen, u32 wire_len);
// False when a write failed at any point.
bool pcap_writer_close(PcapWriter *w);

#endif
