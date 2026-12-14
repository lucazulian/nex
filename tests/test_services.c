#include "test.h"

#include "net/services.h"

TEST(services_names_well_known_ports) {
    CHECK_STR(str_from_cstr(service_name(443, PROTO_TCP)), S("https"));
    CHECK_STR(str_from_cstr(service_name(443, PROTO_UDP)), S("https"));
    CHECK_STR(str_from_cstr(service_name(53, PROTO_UDP)), S("dns"));
    CHECK_STR(str_from_cstr(service_name(5353, PROTO_UDP)), S("mdns"));
    CHECK(service_name(5353, PROTO_TCP) == NULL);
    CHECK(service_name(0, PROTO_TCP) == NULL);
    CHECK(service_name(80, PROTO_ICMP) == NULL);
    // One port, two transports, two names.
    CHECK_STR(str_from_cstr(service_name(514, PROTO_TCP)), S("rsh"));
    CHECK_STR(str_from_cstr(service_name(514, PROTO_UDP)), S("syslog"));
}

TEST(services_table_is_sorted) {
    u16 last = 0;
    u32 n = service_count();
    CHECK(n > 200);
    // service_port finds the first name of a port; walking every port checks the order.
    for (u32 port = 1; port <= 65535; port++) {
        const char *a = service_name((u16)port, PROTO_TCP), *b = service_name((u16)port, PROTO_UDP);
        if (a || b) {
            CHECK(port > last);
            last = (u16)port;
        }
    }
    CHECK_EQ(last, 51820);
}

TEST(services_picks_the_side_of_the_server) {
    u16 port;
    CHECK_STR(str_from_cstr(service_of(50311, 443, PROTO_TCP, &port)), S("https"));
    CHECK_EQ(port, 443);
    CHECK_STR(str_from_cstr(service_of(443, 50311, PROTO_TCP, &port)), S("https"));
    CHECK_EQ(port, 443);
    // Both named: the lower port.
    CHECK_STR(str_from_cstr(service_of(8080, 22, PROTO_TCP, &port)), S("ssh"));
    CHECK(service_of(50002, 50003, PROTO_TCP, &port) == NULL);
    CHECK_EQ(port, 0);
    CHECK_STR(str_from_cstr(service_of(0, 0, PROTO_ICMP, &port)), S("ICMP"));
    CHECK_STR(str_from_cstr(service_of(0, 0, PROTO_ARP, &port)), S("ARP"));
}

TEST(services_ports_by_name) {
    CHECK_EQ(service_port(S("https")), 443);
    CHECK_EQ(service_port(S("SSH")), 22);
    CHECK_EQ(service_port(S("no-such-service")), 0);
    CHECK_EQ(service_port(S("")), 0);
}
