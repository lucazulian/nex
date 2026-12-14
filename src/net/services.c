#include "net/services.h"

// Which transports a name is for.
enum { T = 1, U = 2, B = 3 };

typedef struct Service {
    u16 port;
    u8 transports;
    const char *name;
} Service;

// Sorted by port, so a lookup is a binary search; test_services checks the order.
// clang-format off
static const Service k_services[] = {
    {7, B, "echo"}, {9, B, "discard"}, {13, B, "daytime"}, {17, B, "qotd"}, {19, B, "chargen"},
    {20, T, "ftp-data"}, {21, T, "ftp"}, {22, B, "ssh"}, {23, T, "telnet"}, {25, T, "smtp"},
    {37, B, "time"}, {43, T, "whois"}, {49, B, "tacacs"}, {53, B, "dns"}, {67, U, "dhcp"},
    {68, U, "dhcp"}, {69, U, "tftp"}, {70, T, "gopher"}, {79, T, "finger"}, {80, B, "http"},
    {88, B, "kerberos"}, {102, T, "iso-tsap"}, {110, T, "pop3"}, {111, B, "rpcbind"},
    {113, T, "ident"}, {119, T, "nntp"}, {123, U, "ntp"}, {135, B, "msrpc"},
    {137, U, "netbios-ns"}, {138, U, "netbios-dgm"}, {139, T, "netbios-ssn"}, {143, T, "imap"},
    {161, U, "snmp"}, {162, U, "snmptrap"}, {177, U, "xdmcp"}, {179, T, "bgp"}, {194, T, "irc"},
    {199, T, "smux"}, {389, B, "ldap"}, {427, B, "svrloc"}, {443, B, "https"},
    {444, T, "snpp"}, {445, T, "microsoft-ds"}, {464, B, "kpasswd"}, {465, T, "smtps"},
    {497, B, "retrospect"}, {500, U, "isakmp"}, {502, T, "modbus"}, {512, T, "rexec"},
    {513, T, "rlogin"}, {514, T, "rsh"}, {514, U, "syslog"}, {515, T, "printer"},
    {520, U, "rip"}, {521, U, "ripng"}, {543, T, "klogin"}, {544, T, "kshell"},
    {546, U, "dhcpv6-client"}, {547, U, "dhcpv6-server"}, {548, T, "afp"}, {554, B, "rtsp"},
    {563, T, "nntps"}, {587, T, "submission"}, {593, T, "http-rpc-epmap"}, {623, U, "ipmi"},
    {631, B, "ipp"}, {636, T, "ldaps"}, {646, B, "ldp"}, {653, B, "repscmd"}, {749, B, "kerberos-adm"},
    {853, B, "dns-over-tls"}, {873, T, "rsync"}, {902, T, "vmware-auth"}, {989, T, "ftps-data"},
    {990, T, "ftps"}, {992, T, "telnets"}, {993, T, "imaps"}, {995, T, "pop3s"},
    {1080, T, "socks"}, {1194, B, "openvpn"}, {1214, T, "kazaa"}, {1241, T, "nessus"},
    {1311, T, "rxmon"}, {1337, T, "waste"}, {1433, T, "ms-sql-s"}, {1434, U, "ms-sql-m"},
    {1521, T, "oracle"}, {1604, U, "citrix-ica"}, {1645, U, "radius"}, {1646, U, "radacct"},
    {1701, U, "l2tp"}, {1723, T, "pptp"}, {1755, B, "mms"}, {1812, U, "radius"},
    {1813, U, "radius-acct"}, {1883, T, "mqtt"}, {1900, U, "ssdp"}, {1935, T, "rtmp"},
    {2000, T, "cisco-sccp"}, {2049, B, "nfs"}, {2082, T, "cpanel"}, {2083, T, "cpanel-ssl"},
    {2100, T, "oracle-xdb"}, {2222, T, "ssh-alt"}, {2375, T, "docker"}, {2376, T, "docker-s"},
    {2379, T, "etcd-client"}, {2380, T, "etcd-server"}, {2483, T, "oracle-db"},
    {2484, T, "oracle-db-ssl"}, {3000, T, "dev-http"}, {3074, B, "xbox-live"},
    {3128, T, "squid-http"}, {3260, T, "iscsi"}, {3268, T, "globalcat-ldap"},
    {3269, T, "globalcat-ldaps"}, {3283, B, "apple-remote-desktop"}, {3306, T, "mysql"},
    {3389, B, "ms-wbt-server"}, {3478, B, "stun"}, {3479, B, "stun"}, {3480, B, "stun"},
    {3481, B, "stun"}, {3544, U, "teredo"}, {3689, T, "daap"}, {3690, T, "svn"},
    {3702, U, "ws-discovery"}, {4000, T, "remoteanything"}, {4070, T, "spotify"},
    {4369, T, "epmd"}, {4433, T, "https-alt"}, {4444, T, "krb524"}, {4500, U, "ipsec-nat-t"},
    {4567, T, "tram"}, {4789, U, "vxlan"}, {5000, T, "upnp"}, {5001, T, "commplex-link"},
    {5004, U, "rtp"}, {5005, U, "rtcp"}, {5037, T, "adb"}, {5060, B, "sip"}, {5061, T, "sips"},
    {5222, T, "xmpp-client"}, {5223, T, "apple-push"}, {5228, T, "google-play"},
    {5269, T, "xmpp-server"}, {5349, B, "stuns"}, {5353, U, "mdns"}, {5355, U, "llmnr"},
    {5432, T, "postgresql"}, {5631, T, "pcanywhere"}, {5671, T, "amqps"}, {5672, T, "amqp"},
    {5683, U, "coap"}, {5684, U, "coaps"}, {5900, T, "vnc"}, {5938, B, "teamviewer"},
    {5984, T, "couchdb"}, {6000, T, "x11"}, {6379, T, "redis"}, {6443, T, "kubernetes-api"},
    {6514, T, "syslog-tls"}, {6566, T, "sane"}, {6660, T, "irc"}, {6667, T, "irc"},
    {6697, T, "ircs"}, {6881, B, "bittorrent"}, {6969, T, "bittorrent-tracker"},
    {7000, T, "afs3"}, {7070, T, "realserver"}, {7443, T, "oracleas-https"},
    {7680, T, "delivery-optimization"}, {8000, T, "http-alt"}, {8008, T, "http-alt"},
    {8009, T, "ajp13"}, {8080, T, "http-proxy"}, {8081, T, "blackice-icecap"},
    {8086, T, "influxdb"}, {8088, T, "radan-http"}, {8200, T, "vault"}, {8443, T, "https-alt"},
    {8500, T, "consul"}, {8883, T, "secure-mqtt"}, {8888, T, "http-alt"}, {9000, T, "cslistener"},
    {9001, T, "tor-orport"}, {9042, T, "cassandra"}, {9090, T, "zeus-admin"},
    {9091, T, "transmission"}, {9092, T, "kafka"}, {9100, T, "jetdirect"}, {9200, T, "elasticsearch"},
    {9300, T, "elasticsearch-transport"}, {9418, T, "git"}, {9443, T, "tungsten-https"},
    {9993, U, "zerotier"}, {9999, T, "abyss"}, {10000, T, "snet-sensor-mgmt"},
    {11211, B, "memcache"}, {11371, T, "pksd"}, {15672, T, "rabbitmq-management"},
    {17500, B, "dropbox-lansync"}, {19302, U, "google-stun"}, {25565, T, "minecraft"},
    {27017, T, "mongodb"}, {27036, B, "steam"}, {32400, T, "plex"}, {41641, U, "tailscale"},
    {50000, T, "ibm-db2"}, {51820, U, "wireguard"},
};
// clang-format on

u32 service_count(void) {
    return (u32)ARRAY_LEN(k_services);
}

const char *service_name(u16 port, Protocol protocol) {
    u8 want = protocol == PROTO_TCP ? T : protocol == PROTO_UDP ? U : 0;
    if (!want) return NULL;
    // The first entry for the port, then the one for the transport among its neighbours.
    usize lo = 0, hi = ARRAY_LEN(k_services);
    while (lo < hi) {
        usize mid = (lo + hi) / 2;
        if (k_services[mid].port < port)
            lo = mid + 1;
        else
            hi = mid;
    }
    for (usize i = lo; i < ARRAY_LEN(k_services) && k_services[i].port == port; i++)
        if (k_services[i].transports & want) return k_services[i].name;
    return NULL;
}

const char *service_of(u16 src_port, u16 dst_port, Protocol protocol, u16 *port) {
    *port = 0;
    if (protocol == PROTO_ICMP) return "ICMP";
    if (protocol == PROTO_ARP) return "ARP";
    const char *a = service_name(src_port, protocol), *b = service_name(dst_port, protocol);
    if (a && (!b || src_port < dst_port)) {
        *port = src_port;
        return a;
    }
    if (b) *port = dst_port;
    return b;
}

u16 service_port(Str name) {
    for (usize i = 0; i < ARRAY_LEN(k_services); i++) {
        const char *n = k_services[i].name;
        usize k = 0;
        while (k < name.len && n[k] &&
               (name.ptr[k] >= 'A' && name.ptr[k] <= 'Z' ? name.ptr[k] + 32 : name.ptr[k]) == n[k])
            k++;
        if (k == name.len && !n[k]) return k_services[i].port;
    }
    return 0;
}
