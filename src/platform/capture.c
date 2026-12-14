#include "platform/capture.h"

#include <errno.h>
#include <stddef.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netdb.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#ifdef __linux__
#include <arpa/inet.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <net/if_arp.h>
#include <net/ethernet.h>
#include <poll.h>
#ifndef SOL_PACKET
#define SOL_PACKET 263
#endif
#else
#include <net/bpf.h>
#endif

// Link types as packet.h numbers them; repeated here, below net/, as plain numbers.
enum { LT_NULL = 0, LT_ETHERNET = 1, LT_RAW = 101, LT_LOOP = 108 };

// --- adapters ---------------------------------------------------------------------------

static CaptureDevice *find_or_add(CaptureDevice *out, u32 *count, u32 cap, const char *name) {
    for (u32 i = 0; i < *count; i++)
        if (!strcmp(out[i].name, name)) return &out[i];
    if (*count == cap) return NULL;
    CaptureDevice *d = &out[(*count)++];
    memset(d, 0, sizeof *d);
    snprintf(d->name, sizeof d->name, "%s", name);
    return d;
}

static int device_rank(const CaptureDevice *d) {
    int rank = 0;
    if (!d->up) rank += 8;
    bool v4 = false;
    for (u32 i = 0; i < d->addr_count; i++) v4 |= d->addrs[i].family == 4;
    if (!d->addr_count)
        rank += 3;
    else if (!v4)
        rank += 2;
    if (d->loopback) rank += 1;
    return rank;
}

u32 capture_devices(CaptureDevice *out, u32 cap) {
    struct ifaddrs *list;
    if (getifaddrs(&list) != 0) return 0;
    u32 count = 0;
    for (struct ifaddrs *a = list; a; a = a->ifa_next) {
        if (!a->ifa_name) continue;
        CaptureDevice *d = find_or_add(out, &count, cap, a->ifa_name);
        if (!d) continue;
        d->up = (a->ifa_flags & IFF_UP) != 0;
        d->running = (a->ifa_flags & IFF_RUNNING) != 0;
        d->loopback = (a->ifa_flags & IFF_LOOPBACK) != 0;
        if (!a->ifa_addr || d->addr_count == CAPTURE_ADDRS_MAX) continue;
        CaptureAddr *addr = &d->addrs[d->addr_count];
        memset(addr, 0, sizeof *addr);
        if (a->ifa_addr->sa_family == AF_INET) {
            const struct sockaddr_in *sin = (const struct sockaddr_in *)(const void *)a->ifa_addr;
            addr->family = 4;
            memcpy(addr->bytes, &sin->sin_addr, 4);
            d->addr_count++;
        } else if (a->ifa_addr->sa_family == AF_INET6) {
            const struct sockaddr_in6 *sin6 =
                (const struct sockaddr_in6 *)(const void *)a->ifa_addr;
            addr->family = 6;
            memcpy(addr->bytes, &sin6->sin6_addr, 16);
            // KAME stores the scope inside a link-local address; it is not part of it.
            if (addr->bytes[0] == 0xfe && (addr->bytes[1] & 0xc0) == 0x80)
                addr->bytes[2] = addr->bytes[3] = 0;
            d->addr_count++;
        }
    }
    freeifaddrs(list);
    // A stable order: the likely ones first, then by name.
    for (u32 i = 1; i < count; i++) {
        CaptureDevice key = out[i];
        u32 j = i;
        while (j > 0 && (device_rank(&out[j - 1]) > device_rank(&key) ||
                         (device_rank(&out[j - 1]) == device_rank(&key) &&
                          strcmp(out[j - 1].name, key.name) > 0))) {
            out[j] = out[j - 1];
            j--;
        }
        out[j] = key;
    }
    return count;
}

bool capture_default_device(char *out, usize cap) {
    CaptureDevice devices[64];
    u32 n = capture_devices(devices, 64);
    for (u32 i = 0; i < n; i++) {
        if (!devices[i].up || devices[i].loopback) continue;
        for (u32 k = 0; k < devices[i].addr_count; k++) {
            if (devices[i].addrs[k].family != 4) continue;
            snprintf(out, cap, "%s", devices[i].name);
            return true;
        }
    }
    return false;
}

bool capture_reverse_name(const CaptureAddr *addr, char *out, usize cap) {
    struct sockaddr_storage ss;
    memset(&ss, 0, sizeof ss);
    socklen_t len;
    if (addr->family == 4) {
        struct sockaddr_in *sin = (struct sockaddr_in *)(void *)&ss;
        sin->sin_family = AF_INET;
        memcpy(&sin->sin_addr, addr->bytes, 4);
        len = sizeof *sin;
    } else if (addr->family == 6) {
        struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)(void *)&ss;
        sin6->sin6_family = AF_INET6;
        memcpy(&sin6->sin6_addr, addr->bytes, 16);
        len = sizeof *sin6;
    } else {
        return false;
    }
    char host[NI_MAXHOST];
    if (getnameinfo((struct sockaddr *)&ss, len, host, sizeof host, NULL, 0, NI_NAMEREQD) != 0)
        return false;
    snprintf(out, cap, "%s", host);
    return true;
}

static u64 realtime_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    return (u64)ts.tv_sec * 1000000000u + (u64)ts.tv_nsec;
}

// --- live capture -----------------------------------------------------------------------

struct LiveCapture {
    int fd;
    u8 *buf;
    usize buf_len;
    u32 snaplen;
    u64 received, dropped;
};

#ifdef __linux__

LiveCapture *capture_open(const char *device, bool promiscuous, u32 snaplen, u32 *link, char *error,
                          usize cap) {
    unsigned index = if_nametoindex(device);
    if (!index) {
        snprintf(error, cap, "no adapter named %s", device);
        return NULL;
    }
    // The hardware type says whether frames have an Ethernet header to keep.
    int probe = socket(AF_INET, SOCK_DGRAM, 0);
    struct ifreq ifr;
    memset(&ifr, 0, sizeof ifr);
    snprintf(ifr.ifr_name, sizeof ifr.ifr_name, "%s", device);
    int hw = ARPHRD_ETHER;
    if (probe >= 0 && ioctl(probe, SIOCGIFHWADDR, &ifr) == 0) hw = ifr.ifr_hwaddr.sa_family;
    if (probe >= 0) close(probe);
    bool ether = hw == ARPHRD_ETHER || hw == ARPHRD_LOOPBACK;
    int fd = socket(AF_PACKET, ether ? SOCK_RAW : SOCK_DGRAM, htons(ETH_P_ALL));
    if (fd < 0) {
        snprintf(error, cap, "%s%s", strerror(errno),
                 errno == EPERM ? " (capturing needs CAP_NET_RAW: run as root, or setcap)" : "");
        return NULL;
    }
    struct sockaddr_ll sll;
    memset(&sll, 0, sizeof sll);
    sll.sll_family = AF_PACKET;
    sll.sll_protocol = htons(ETH_P_ALL);
    sll.sll_ifindex = (int)index;
    if (bind(fd, (struct sockaddr *)&sll, sizeof sll) != 0) {
        snprintf(error, cap, "cannot listen on %s: %s", device, strerror(errno));
        close(fd);
        return NULL;
    }
    if (promiscuous) {
        struct packet_mreq mr;
        memset(&mr, 0, sizeof mr);
        mr.mr_ifindex = (int)index;
        mr.mr_type = PACKET_MR_PROMISC;
        setsockopt(fd, SOL_PACKET, PACKET_ADD_MEMBERSHIP, &mr, sizeof mr);
    }
    LiveCapture *c = calloc(1, sizeof *c);
    ASSERT(c);
    c->fd = fd;
    c->snaplen = snaplen;
    c->buf_len = 65536;
    c->buf = malloc(c->buf_len);
    ASSERT(c->buf);
    *link = ether ? LT_ETHERNET : LT_RAW;
    return c;
}

int capture_read(LiveCapture *c, u32 timeout_ms, CaptureFrame fn, void *user, char *error,
                 usize cap) {
    struct pollfd pfd = {.fd = c->fd, .events = POLLIN};
    int r = poll(&pfd, 1, (int)timeout_ms);
    if (r < 0) {
        if (errno == EINTR) return 0;
        snprintf(error, cap, "%s", strerror(errno));
        return -1;
    }
    if (r == 0) return 0;
    if (pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) {
        snprintf(error, cap, "the adapter went away");
        return -1;
    }
    int frames = 0;
    // A bounded batch, so a flood does not keep the thread from noticing a stop.
    for (; frames < 1024; frames++) {
        ssize_t n = recv(c->fd, c->buf, c->buf_len, MSG_DONTWAIT | MSG_TRUNC);
        if (n < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) break;
            snprintf(error, cap, "%s", strerror(errno));
            return -1;
        }
        u32 wire = (u32)n, caplen = (u32)MIN((usize)n, MIN(c->buf_len, (usize)c->snaplen));
        fn(user, c->buf, caplen, wire, realtime_ns());
    }
    struct tpacket_stats st;
    socklen_t len = sizeof st;
    if (getsockopt(c->fd, SOL_PACKET, PACKET_STATISTICS, &st, &len) == 0) {
        c->received += st.tp_packets; // the counters start again at every read of them
        c->dropped += st.tp_drops;
    }
    return frames;
}

void capture_stats(LiveCapture *c, u64 *received, u64 *dropped) {
    *received = c->received;
    *dropped = c->dropped;
}

#else // BPF: macOS and the BSDs

static u32 link_from_dlt(u32 dlt) {
    switch (dlt) {
    case 12: // DLT_RAW on most BSDs
    case 14: // DLT_RAW on OpenBSD
        return LT_RAW;
    default:
        return dlt; // DLT_NULL, DLT_EN10MB and DLT_LOOP have their LINKTYPE numbers
    }
}

LiveCapture *capture_open(const char *device, bool promiscuous, u32 snaplen, u32 *link, char *error,
                          usize cap) {
    int fd = -1, last = 0;
    for (int i = 0; i < 256 && fd < 0; i++) {
        char path[32];
        snprintf(path, sizeof path, "/dev/bpf%d", i);
        fd = open(path, O_RDONLY);
        if (fd < 0) {
            last = errno;
            if (errno == ENOENT) break;
        }
    }
    if (fd < 0) {
        if (last == EACCES || last == EPERM)
            snprintf(error, cap,
                     "no permission to read /dev/bpf*: add yourself to the access_bpf group "
                     "(Wireshark's ChmodBPF does it) or run as root");
        else
            snprintf(error, cap, "no BPF device free: %s", strerror(last));
        return NULL;
    }
    u_int blen = BPF_MAXBUFSIZE;
    ioctl(fd, BIOCSBLEN, &blen); // a smaller default is kept when refused
    struct ifreq ifr;
    memset(&ifr, 0, sizeof ifr);
    snprintf(ifr.ifr_name, sizeof ifr.ifr_name, "%s", device);
    if (ioctl(fd, BIOCSETIF, &ifr) != 0) {
        snprintf(error, cap, "cannot listen on %s: %s", device, strerror(errno));
        close(fd);
        return NULL;
    }
    u_int on = 1;
    ioctl(fd, BIOCIMMEDIATE, &on);
    if (promiscuous) ioctl(fd, BIOCPROMISC, NULL);
    // Reads return at least every 100 ms, so the reading thread notices a stop.
    struct timeval tv = {.tv_sec = 0, .tv_usec = 100000};
    ioctl(fd, BIOCSRTIMEOUT, &tv);
    u_int dlt = 0;
    if (ioctl(fd, BIOCGDLT, &dlt) != 0 || ioctl(fd, BIOCGBLEN, &blen) != 0) {
        snprintf(error, cap, "%s: %s", device, strerror(errno));
        close(fd);
        return NULL;
    }
    LiveCapture *c = calloc(1, sizeof *c);
    ASSERT(c);
    c->fd = fd;
    c->snaplen = snaplen;
    c->buf_len = blen;
    c->buf = malloc(blen);
    ASSERT(c->buf);
    *link = link_from_dlt(dlt);
    return c;
}

int capture_read(LiveCapture *c, u32 timeout_ms, CaptureFrame fn, void *user, char *error,
                 usize cap) {
    UNUSED(timeout_ms); // the device's read timeout, set when it was opened
    ssize_t n = read(c->fd, c->buf, c->buf_len);
    if (n < 0) {
        if (errno == EINTR || errno == EAGAIN) return 0;
        snprintf(error, cap, "%s", errno == ENXIO ? "the adapter went away" : strerror(errno));
        return -1;
    }
    int frames = 0;
    usize at = 0, len = (usize)n;
    while (at + offsetof(struct bpf_hdr, bh_hdrlen) + 2 <= len) {
        struct bpf_hdr h;
        memcpy(&h, c->buf + at, MIN(sizeof h, len - at));
        // The header's own length, 18 on macOS: its struct is padded to 20, the data is not.
        usize least = offsetof(struct bpf_hdr, bh_hdrlen) + sizeof h.bh_hdrlen;
        if (h.bh_hdrlen < least || at + h.bh_hdrlen + h.bh_caplen > len) break;
        u64 ts = (u64)h.bh_tstamp.tv_sec * 1000000000u + (u64)h.bh_tstamp.tv_usec * 1000u;
        u32 caplen = MIN(h.bh_caplen, c->snaplen);
        fn(user, c->buf + at + h.bh_hdrlen, caplen, h.bh_datalen, ts ? ts : realtime_ns());
        frames++;
        at += BPF_WORDALIGN(h.bh_hdrlen + h.bh_caplen);
    }
    return frames;
}

void capture_stats(LiveCapture *c, u64 *received, u64 *dropped) {
    struct bpf_stat st;
    if (ioctl(c->fd, BIOCGSTATS, &st) == 0) {
        c->received = st.bs_recv;
        c->dropped = st.bs_drop;
    }
    *received = c->received;
    *dropped = c->dropped;
}

#endif

void capture_close(LiveCapture *c) {
    if (!c) return;
    close(c->fd);
    free(c->buf);
    free(c);
}
