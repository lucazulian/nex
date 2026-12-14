# Hosts

A host is a remote address of the capture: one per address, made when its first packet is
kept. Nex finds out what it can about each one: its name, by reverse DNS; its country and its
network (autonomous system), from MaxMind DB files you give it; whether you marked it as a
favorite; and whether it is on your blacklist. All of it shows in [Inspect](inspect.md), in the
[Overview](overview.md)'s busiest hosts, in the CSV report, and it feeds the
[notifications](notifications.md).

The settings below are in Settings > HOSTS, and in `settings.json` under `hosts`.

## Names: reverse DNS

Each new host is asked for its name through the system's resolver (`getnameinfo`, which reads
`/etc/hosts` and asks DNS for the address's `PTR` record). The questions run on a pool of four
worker threads, never on the window's; at most eight are outstanding at once, and the others
wait their turn, in the order the hosts were seen. An answer that comes after its capture was
closed is dropped.

| Where | What |
| --- | --- |
| Settings > HOSTS > Look up their names (reverse DNS) | Turns the lookups on or off (`toggle-reverse-dns`) |

Multicast, broadcast and unspecified addresses are never asked about. Private addresses are:
a home router often answers for them. Each host is asked once; a host without a name keeps its
address. The demo, and every scripted run (`--script`), name hosts themselves and ask nothing.

Asking the resolver about an address can tell whoever runs it which addresses you talk to. Turn
reverse DNS off when that matters.

## Countries and networks: MaxMind DB files

Nex reads the `.mmdb` files of the free databases of DB-IP and of MaxMind's GeoLite2. It does
not ship nor download them:

| Database | Where | Files |
| --- | --- | --- |
| DB-IP Lite | db-ip.com, "IP to Country Lite" and "IP to ASN Lite", in the MMDB format. Free, under a Creative Commons Attribution licence; no account | `dbip-country-lite-YYYY-MM.mmdb`, `dbip-asn-lite-YYYY-MM.mmdb` |
| GeoLite2 | maxmind.com, after signing up for a free account | `GeoLite2-Country.mmdb`, `GeoLite2-ASN.mmdb` |

Put the paths in Settings > HOSTS > Country database and ASN database, then Apply (or Enter in
either field; `apply-geo`). Nex reads each file whole into memory and checks it; the status bar
then names the databases (`databases: GeoLite2-Country, GeoLite2-ASN`: the types the files declare), or a message in red
under the fields says what is wrong: `cannot read PATH`, `PATH is empty or too large` (over
512 MB), `PATH: not a MaxMind DB file`, `PATH: the database's metadata is malformed`,
`PATH: format version N is not supported`, `PATH: a record size of N bits is not supported`,
`PATH: the database is neither IPv4 nor IPv6`, `PATH: the database's search tree does not fit in
the file`.

From the files Nex takes `country.iso_code` (or `registered_country.iso_code` when there is no
country), `autonomous_system_number` and `autonomous_system_organization`. Either field may hold
either kind of file: each fills what it has. A City database works as a country database.

A host is looked up when it is first seen; applying the databases looks up every host already
seen again. The databases are read at start too. The country shows as a two-letter code; the
network as `AS64500 Example Cloud` in the detail, and as the organisation in Inspect's Host
column when the host has no name.

## Favorites

A favorite is a host whose traffic you want to hear about: its connections are starred, it can
be shown alone, and it raises a notice when it starts exchanging data (see
[Notifications](notifications.md)).

| Where | What |
| --- | --- |
| Add to favorites in Inspect's detail (`toggle-favorite`) | Makes the host a favorite; the button then reads Favorite, and a second click undoes it |
| The star in Inspect's toolbar (`toggle-favorites-only`) | Only the connections of favorites |
| The sidebar's FAVORITES section | Every favorite, by its name when the capture knows it; a click shows its connections (`show-favorite`). With no capture open, the status bar says `no capture to look in` |

Favorites are kept by address in `hosts.favorites`, at most 64, and stay from one capture to
the next: an address not seen yet is a favorite as soon as it shows up.

## The blacklist

The blacklist is a text file of addresses and networks you do not expect to see. A host on it
has a warning sign in Inspect, `On the blacklist` in red in the detail, and raises a notice when
it is first seen.

```
# Lines like these. '#' starts a comment; blank lines are skipped.
192.0.2.66
198.51.100.0/24        # a whole network
2001:db8:bad::/48
```

One address or network a line, IPv4 or IPv6, a network as `ADDRESS/BITS`. A line that is
neither is skipped, and the status bar says `blacklist: N lines are neither addresses nor
prefixes`.

Put its path in Settings > HOSTS > Blacklist, then Apply (or Enter; `apply-blacklist`). Under
the field, `N addresses and prefixes` says how many lines were taken. The file is read when a
capture starts and when Apply is pressed; the hosts already seen are marked again.

## Settings

```jsonc
"hosts": {
    // Ask the system's resolver for each host's name.
    "reverse_dns": true,
    // MaxMind DB files (DB-IP Lite or GeoLite2); "" for none.
    "country_db": "",
    "asn_db": "",
    // A text file of addresses and networks, one a line; "" for none.
    "blacklist": "",
    // Favorite hosts by address, at most 64. Entries that are not addresses are dropped.
    "favorites": ["192.0.2.10", "2001:db8:4860::8888"]
}
```

## Limits

- Hosts are remote addresses only: the local side of a connection is never named, placed or
  marked.
- A host asked about while reverse DNS was off is not asked again when it is turned back on;
  only hosts seen afterwards are.
- A name is never asked for again, nor expires, while the capture is open.
- Only the country and the autonomous system are read from the databases: no city, no
  coordinates, no map.
- Nex does not download or update the databases.
- A host that becomes blacklisted after it was first seen (a blacklist applied later) is marked,
  but raises no notice.
- Favorites are addresses, not names or networks.
