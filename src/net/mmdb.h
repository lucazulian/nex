// net/mmdb: a reader of MaxMind DB files (.mmdb), the format of the free country and ASN
// databases of DB-IP and of MaxMind's GeoLite2. It answers what Nex asks of them: the country
// of an address (its ISO code) and the autonomous system it belongs to (number and
// organisation).
//
// The file is read whole into memory and searched there; nothing is cached. A database comes
// from the internet and is hostile: every offset is checked, pointers and nesting are bounded,
// and a malformed file or record is a failed lookup, never an assertion (fuzz/fuzz_mmdb.c).
#ifndef NEX_MMDB_H
#define NEX_MMDB_H

#include "base/arena.h"
#include "base/array.h"
#include "base/str.h"
#include "net/addr.h"

typedef struct Mmdb {
    const u8 *data; // the whole file, owned by the caller
    usize len;
    u32 node_count;
    u32 record_size; // bits: 24, 28 or 32
    u32 ip_version;  // 4 or 6
    usize tree_size; // bytes of the search tree
    usize data_start;
    u32 ipv4_start; // the node IPv4 addresses start from in an IPv6 tree
    char database_type[64];
} Mmdb;

// Reads the metadata at the end of the file. False with the reason when the bytes are not a
// database this reader knows.
bool mmdb_open(Mmdb *db, const u8 *data, usize len, Str *error, Arena *arena);

// The offset in the data section of what the database says about `ip`, if anything.
bool mmdb_find(const Mmdb *db, IpAddr ip, usize *offset);

typedef enum MmdbType {
    MMDB_NONE,
    MMDB_STRING,
    MMDB_UINT, // uint16, uint32, uint64 (and uint128 cut to 64 bits)
    MMDB_INT,
    MMDB_DOUBLE,
    MMDB_BOOL,
    MMDB_MAP,
    MMDB_ARRAY,
    MMDB_BYTES,
} MmdbType;

typedef struct MmdbValue {
    MmdbType type;
    Str string; // MMDB_STRING, MMDB_BYTES: inside the file's bytes
    u64 uint;
    i64 sint;
    f64 number;
    bool boolean;
    u32 size;    // entries of a map, items of an array
    usize first; // the offset of a map's first key or an array's first item
} MmdbValue;

// The value at a path of map keys from the record at `offset`: {"country", "iso_code"}.
// False when the path is not there or the data is malformed.
bool mmdb_get(const Mmdb *db, usize offset, const char *const *path, u32 depth, MmdbValue *out);

// What Nex shows of a host, as either kind of database has it: country.iso_code
// (falling back to registered_country.iso_code), autonomous_system_number and
// autonomous_system_organization. Fields the database lacks are left as they are.
typedef struct GeoInfo {
    char country[3]; // "IT", or "" when unknown
    u32 asn;
    char as_org[64];
} GeoInfo;
bool mmdb_geo(const Mmdb *db, IpAddr ip, GeoInfo *out);

// Writing, for tests and the demo: a database of prefixes, each with a country and an ASN,
// as the real files are laid out (record size 28, an IPv6 tree with IPv4 under ::/96).
typedef struct MmdbEntry {
    IpAddr net;
    u32 bits;
    const char *country; // NULL for none
    u32 asn;             // 0 for none
    const char *as_org;  // NULL for none
} MmdbEntry;
void mmdb_write(ByteBuf *out, const MmdbEntry *entries, u32 count, const char *database_type);

#endif
