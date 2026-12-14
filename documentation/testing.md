# Testing

Nex is checked at four levels: unit tests of the headless modules, property tests that check
what must hold for every input, fuzz targets for everything that reads input from outside, and
scripts that drive the real application, hidden, and check what it holds after each step. This
page says how to run each, how to write a script, and how the documentation's pictures are
taken.

## Running them

```sh
make test                  # unit and property tests, and 3 s of every fuzz target,
                           # under ASan+UBSan (build/debug), then under TSan (build/tsan)
make properties            # the property tests with 20 times their cases (PROP_SCALE=20)
make fuzz                  # every fuzz target for 30 s (FUZZ_SECONDS=30)
make smoke                 # the application, hidden, driven by tests/app/smoke.script
make live-check            # a real capture of 5 s on the default adapter
make screenshots           # macOS: documentation/screenshots/*.png, taken again
make check                 # format-check, werror, test and smoke, stopping at a failure
```

`make test` needs nothing but a compiler, CMake and Ninja: the tests and the fuzz targets are
headless. `make smoke` and `make screenshots` need the application, so SDL3, FreeType and
HarfBuzz, and a window server (a desktop session on macOS). `make live-check` also needs the
privilege to capture.

## Unit tests

`build/debug/nex_tests` runs every test, sorted by name, one line each, and exits with 1 when
one failed. `nex_tests WORD` runs only those whose name contains `WORD`. ctest knows them as
the test `unit`.

| File | What it tests |
| --- | --- |
| `tests/test_addr.c` | Parsing and writing addresses, scopes, prefixes |
| `tests/test_packet.c` | Decoding Ethernet, IPv6, ARP, Linux cooked captures, VLAN tags, IPv6 extension headers, later fragments, cut transport headers, Ethernet padding; refusing what is not IP |
| `tests/test_pcap.c` | Reading pcap and pcapng in both byte orders and resolutions, files that arrive in pieces, malformed files, writing |
| `tests/test_filter.c` | The filter language: what each filter keeps, precedence, error messages and their columns, the canonical form |
| `tests/test_services.c` | The table of services is sorted; names and ports both ways |
| `tests/test_mmdb.c` | Countries and ASNs from a database written by `mmdb_write`, paths of maps, files that are not databases or are cut |
| `tests/test_traffic.c` | Connections, hosts, the direction heuristic, the history and its seconds, alerts, favorites, the blacklist, queries, the CSV |
| `tests/test_settings.c` | Defaults, parsing and clamping, a file that does not parse changes nothing, writing and reading back, the folder from the environment |
| `tests/test_demo.c` | The demo's frames decode, use documentation addresses, and are the same for the same seed and clock |
| `tests/test_engine.c` | The engine: a file read to its end, filtering and recording, a bad filter and a missing file, the demo against a given clock and on its thread, a recording started midway |
| `tests/test_theme.c` | Every built-in theme has every color; the light ones say so |
| `tests/test_prop.c` | The property framework itself: generators, shrinking, reproducible runs |
| `tests/test_properties.c` | The properties (below) |

A test is `TEST(name) { ... }` with `CHECK(cond)`, `CHECK_EQ(a, b)` and `CHECK_STR(a, b)`
(`tests/test.h`); a failed check is reported with its file and line, and the test carries on.

## Property tests

A property draws its input from generators and checks something that must hold for every
input; the runner calls it on many generated cases and, when one fails, shrinks it to a small
counterexample before reporting it. The framework is `tests/prop.h` and `tests/prop.c`.

```c
PROP(addr_prop_text_round_trips, 500) {
    IpAddr a = ...;                       // drawn with prop_u32, prop_bool, prop_pick...
    prop_note(p, "address %s", text);
    PROP_CHECK(ip_eq(a, back));
}
```

`PROP(name, cases)` registers an ordinary test, so `nex_tests _prop_` runs them all. The
properties of `tests/test_properties.c`:

| Property | What must hold |
| --- | --- |
| `addr_prop_text_round_trips` | An address written and parsed again is the same address |
| `addr_prop_prefix_contains_its_network` | A network contains its own address and the addresses inside it |
| `packet_prop_build_then_decode_gives_it_back` | A frame built from a packet decodes to the same packet |
| `pcap_prop_write_then_read_gives_the_records_back` | Records written to pcap read back the same |
| `filter_prop_canonical_form_keeps_the_same_packets` | A filter and its canonical form keep the same packets, and the form is stable |
| `mmdb_prop_finds_what_was_written` | A database written from prefixes answers for each of them |
| `traffic_prop_totals_agree_with_the_parts` | Totals, connections, hosts, services and the history add up |
| `settings_prop_write_then_parse_gives_them_back` | Settings written and parsed again are the same |
| `stream_prop_reorders_duplicates_and_overlaps_give_the_text_back` | Segments out of order, twice and overlapping give each direction's text back |

Generators: `prop_u64`, `prop_u32`, `prop_range_u32`, `prop_i64`, `prop_bool`, `prop_chance`,
`prop_pick`, `prop_weighted`, `prop_f64`, `prop_more` (for lists), `prop_bytes`, `prop_ascii`,
`prop_from`, `prop_utf8`, `prop_lines`, `prop_codepoint`, `prop_one_of`. Each maps a choice of
0 to its simplest value; shrinking edits the recorded choices and replays them, so any
generator built from these shrinks without a shrinker of its own. `prop_assume` rejects a case,
`prop_note` adds context to a counterexample, `prop_label` counts cases by kind.

| Variable | Effect |
| --- | --- |
| `NEX_PROP_SEED=N` | The base seed. Default: one derived from the property's name, so runs repeat; `random` picks one and prints it |
| `NEX_PROP_SCALE=N` | Multiplies every property's number of cases (`make properties` uses 20; a nightly run, 100) |
| `NEX_PROP_REPLAY="..."` | Runs only the given choice sequence, as a failure prints it |
| `NEX_PROP_VERBOSE=1` | Prints seed, cases, discards, shrink steps and labels per property |
| `NEX_PROP_SHRINK=N` | The most replays shrinking may spend (default 5000; 0 turns it off) |

A failure prints the shrunk counterexample, its notes, and the line that runs it again:
`NEX_PROP_SEED=N nex_tests NAME`.

## Mutation testing

`make mutate SRC=src/net/filter.c FILTER=filter` changes the file one small mistake at a time
(`<` for `<=`, a line deleted, a constant changed...) and runs the matching tests against each:
a mutant the tests do not notice is a test missing. The tool, its options, how to mark an
equivalent mutant and the last scores are in
[Property tests and mutation testing](property-and-mutation-tests.md).

## Fuzz targets

Every module that reads input from outside has a fuzz target in `fuzz/`, which must never
crash, assert or read out of bounds:

| Target | Input | What it checks |
| --- | --- | --- |
| `fuzz_packet` | Frames of every link type Nex reads | Decoding never reads past the frame nor asserts |
| `fuzz_pcap` | Capture files, pcap and pcapng | Reading stops at the first malformed byte; every record lies inside the input |
| `fuzz_filter` | Filters as a person types them | A filter compiles with a message, or its canonical form compiles to the same text and keeps the same packets |
| `fuzz_mmdb` | MaxMind DB files, whole and as a data section placed into a valid one | Opening and looking up never reads outside the file, never loops for long |
| `fuzz_settings` | Settings files | A file that parses writes and parses back to itself; one that does not leaves the settings as they were |
| `fuzz_json` | Any bytes as JSON | Parsing never crashes; what parses survives writing and parsing again |

Without libFuzzer (Apple's clang has none), `fuzz/fuzz_main.c` drives each target with random
input:

```sh
build/sanopt/fuzz_pcap --seconds 60          # for a minute
build/sanopt/fuzz_pcap --seed 1234 --iters 1 # the line a failure prints, to reproduce it
build/sanopt/fuzz_pcap crash-file            # files given run first
```

Its options: `--seconds N`, `--iters N`, `--seed S`, `--max-len L` (default 4096), then files.
With no time nor count it runs for 5 seconds. With upstream clang, the `fuzz` preset builds
real libFuzzer binaries in `build/fuzz`, which take libFuzzer's own options; CI runs each for a
minute.

## The smoke script

`make smoke` builds the debug application, writes a sample capture of a minute, and runs
`tests/app/smoke.script` with `NEX_CONFIG_DIR` set to a throwaway folder under `build/smoke`.
The script is driven as a person would drive the window, each step checked: a filter with a
mistake and its message, the export folder and a bytes alert, the demo with its CDN burst
raising a notice, Inspect sorted, searched, a connection chosen and made a favorite, the
thumbnail, a theme, the sidebar, the chart unit, the text size, a recording started and stopped,
the report, then the sample file read with a filter and narrowed by protocol. The Makefile then
checks that the report has its header and a demo host, that a non-empty `nex-capture-*.pcap`
was written, and that `settings.json` was.

## `make live-check`

A real capture, for what scripts on the demo cannot reach: `tests/app/live.script` starts a
capture on the default adapter, waits five seconds (with real time) while the Makefile fetches
`https://example.com` three times, and checks that packets and hosts were seen and that the
capture stops. It needs the privilege to capture (see [Capturing](capturing.md)) and network
access.

## The script language

`nex --hidden --script FILE` runs a script: one command a line, `#` starts a comment. The
script's clock is its own: it starts at a fixed day (Unix time 1765000000) and stands still
until `advance` moves it; the demo and capture files are read on the main thread against it,
so a script sees the same thing on every run. Hosts get the demo's made-up names and places, and
no lookup leaves the machine. A script must end with `quit`.

| Command | Effect |
| --- | --- |
| `size W H` | The window's size in points (at least 200 by 150) |
| `action NAME[:ARG]` | Runs a named action (`start-demo`, `tab:1`, `start-file:/x.pcap`); see [Keymap](keymap.md#every-action) |
| `key cmd-shift-d` | A key with its modifiers: `cmd` (the primary one), `ctrl`, `shift`, `alt`, then the key's name (`escape`, `backspace`, `=`, `d`...) |
| `text abc` | Typed text, into the field that has the cursor |
| `click X Y` | A click at a point, in points |
| `pick-note TEXT` | In the flow of the connection chosen, the packet whose note has TEXT: its bytes shown |
| `scroll X Y DY` | The wheel at a point, `DY` points down (negative: up) |
| `click-on ACTION [ARG]` | A click in the middle of what runs that action (with that argument), as last drawn |
| `advance MS` | The clock moves on, a tenth of a second at a time, the capture with it |
| `settle` | Until a capture file is read to its end |
| `wait MS` | Real time passes, for a live capture (`make live-check`, whose clock becomes the real one) or for the meters; with the demo or a file the script's clock stays where it is |
| `field ID TEXT` | Sets a field's text: `filter`, `search`, `country_db`, `asn_db`, `blacklist`, `export_dir`, `packets_threshold`, `bytes_threshold` |
| `expect QUERY VALUE` | The query's answer is `VALUE` |
| `expect-match QUERY TEXT` | The answer contains `TEXT` |
| `expect-not QUERY VALUE` | The answer is not `VALUE` |
| `dump` | Every query and its answer, to standard output |
| `shot PATH` | Draws the window and saves it as a BMP file |
| `quit` | Ends the script |

A failed check prints `FILE:LINE: expect QUERY: expected "X", got "Y"` and exits with 1. An
unknown command, action, key, field or query, a malformed line, or a script that ends without
`quit` exits with 2. `click-on` with nothing on screen to click exits with 1.

### Queries

| Query | Answer |
| --- | --- |
| `page` | `start` or `capture` |
| `tab` | `Overview`, `Inspect`, `Notifications`, `Settings` |
| `source` | `adapter`, `file`, `demo`, or empty with no capture |
| `state` | `running`, `finished`, `failed`, `stopped`, or `none` |
| `title` | The capture's name: the adapter, the file's name, `Demo` |
| `packets`, `bytes` | Kept by the filter, in and out |
| `seen` | IP and ARP packets seen, kept or not |
| `undecoded` | Frames neither IP nor ARP |
| `connections`, `hosts`, `services` | How many |
| `rows` | Connections Inspect shows with its search, protocol and favorites |
| `row0` | Inspect's first row: `TCP 192.0.2.10:443 https` (`-` for no service) |
| `selected` | The remote address of the connection in the detail, or `none` |
| `notices` | Notices in the list |
| `unseen` | Notices not seen yet |
| `theme` | The theme in use (`nex-dark` for `system` on a dark system) |
| `sidebar`, `thumbnail` | `on` or `off` |
| `filter`, `filter_error`, `start_error` | The filter field, its error, the start page's error |
| `status` | The status bar's message, while it shows |
| `search` | Inspect's search field |
| `chart_unit`, `chart_seconds` | `bytes` or `packets`; the range |
| `top_host`, `top_service` | The busiest by bytes: the host's name or address, the service's name |
| `recording` | `on` while a recording runs |
| `favorites` | How many favorites |
| `font_size` | In points |
| `devices` | Adapters found |
| `focus` | The field with the cursor (its id, as for `field`), or `none` |
| `detail_page` | `flow`, `conversation` or `details`: the page of Inspect's detail |
| `flow` | How many packets the flow of the chosen connection lists |
| `flow0` | The newest of them: `in` or `out` and its size, `in 1454` |
| `flow_state` | `live`, or `held` while the list is scrolled |
| `performance` | `on` while the performance panel is open |
| `telemetry` | `on` while the telemetry panel is open |
| `app_host` | The server name the chosen connection's application asked for |
| `conversation` | Bytes kept of the chosen connection's conversation |
| `flow_note` | The oldest note in the chosen connection's flow: how it began |
| `tel_series`, `tel_events` | How many series the telemetry has, how many events it logged |

An example, from the smoke script:

```
# Inspect: sort, search, choose, make a favorite.
action tab-inspect
action sort:1
action focus-search
text api.example
expect-match row0 TCP 192.0.2.10:443
action select-conn:0
expect-not selected none
action toggle-favorite:0
expect favorites 1
key escape
key escape
expect selected none
```

## Screenshots

`make screenshots` (macOS) takes the pictures of `documentation/screenshots/` again: each
script of `tests/app/screenshots/` runs on the demo with the script's clock, with a throwaway
configuration folder, and ends with `shot`; `sips` turns the BMP into PNG.

| Script | Picture |
| --- | --- |
| `start.script` | The start page with a filter typed |
| `overview.script` | The Overview, 45 s into the demo, a burst of the CDN in the chart |
| `inspect.script` | Inspect sorted by bytes, a favorite, one connection in detail |
| `notifications.script` | The Notifications tab after the demo's bursts and favorites |
| `settings-light.script` | The Settings tab in `nex-light` |
| `thumbnail.script` | The thumbnail |

Since the clock and the demo are fixed, a picture changes only when the drawing does.

## Limits

- The scripts need a window server: they do not run in Linux CI, and on macOS CI the smoke
  test may fail without failing the job.
- A script cannot open the file dialog, drag a file in, or check sounds and notifications
  (a hidden window makes none).
- `make live-check` depends on the network and on the privilege to capture; it is not part
  of `make check`.
