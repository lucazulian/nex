# Keymap

Every command of Nex is a named action: a button, a key, a menu item and a script
all run an action by its name, with an argument where it needs one. This page lists every key,
every action, and the menu bar. The keys are fixed: there is no keymap file.

## Keys

"Cmd" is Command on macOS and Ctrl on Linux; on either system, either key works.

| Key | Action | What it does |
| --- | --- | --- |
| Cmd+Enter | `start-capture` | Start capturing on the chosen adapter |
| Cmd+Shift+D | `start-demo` | Start the demo |
| Cmd+O | `open-file` | Open a capture file |
| Cmd+. | `stop-capture` | Stop the capture |
| Cmd+N | `new-capture` | The start page |
| Cmd+R | `toggle-record` | Record to a pcap file, or stop recording |
| Cmd+E | `export-report` | Export the CSV report |
| Cmd+1 | `tab-overview` | The Overview tab |
| Cmd+2 | `tab-inspect` | The Inspect tab |
| Cmd+3 | `tab-notices` | The Notifications tab |
| Cmd+4, Cmd+, | `tab-settings` | The Settings tab |
| Cmd+B | `toggle-sidebar` | Show or hide the sidebar |
| Cmd+T | `toggle-thumbnail` | The thumbnail, or back |
| Cmd+F | `focus-search` | Inspect's search field |
| Cmd+- | `font-smaller` | Smaller text |
| Cmd+=, Cmd+Shift+= | `font-larger` | Larger text |
| Cmd+Shift+P | `toggle-chart-unit` | Bytes or packets |
| Cmd+Q | `quit` | Quit |

Keys without a modifier:

| Key | Where | What it does |
| --- | --- | --- |
| Escape | Anywhere | The first that applies: leaves the field that has the cursor; leaves the thumbnail; closes Inspect's detail |
| Down, Up | Inspect | Choose the next or previous connection |
| Enter | A field | Submits it: in the filter field, starts the capture (when the filter is right); in a Settings field, the same as its Apply button |
| Escape, Enter, Space, Tab, Left, Right | The About panel | Escape closes it; Enter or Space presses the button with the focus; Tab, Left and Right move the focus between OK and Copy |

Keys in a field (the filter, the search, the Settings fields):

| Key | What it does |
| --- | --- |
| Left, Right | One character |
| Cmd+Left, Home | To the start |
| Cmd+Right, End | To the end |
| Backspace, Delete | Erase one character before, after |
| Cmd+Backspace | Erase to the start |
| Cmd+A | To the end (there is no selection) |
| Cmd+C | Copy the whole field |
| Cmd+V | Paste the first line of the clipboard |

## Every action

`ARG` is the action's argument. In a script, an action is written `NAME` or `NAME:ARG`
(see [Testing](testing.md#the-script-language)).

| Action | Menu title | ARG | What it does |
| --- | --- | --- | --- |
| `start-capture` | Start Capture | | Start on the chosen adapter; `choose an adapter first` when none is |
| `start-demo` | Try the Demo | | Start the demo |
| `open-file` | Open Capture File… | | The file dialog |
| `stop-capture` | Stop Capture | | Stop reading the source |
| `close-capture` | Close Capture | | Forget the capture; the start page |
| `new-capture` | New Capture | | Look for adapters again; the start page, the filter focused |
| `select-device` | Choose an Adapter | Its place in the start page's list, from 0 | Choose that adapter |
| `refresh-devices` | Look for Adapters Again | | List the adapters again |
| `toggle-record` | Record to a pcap File | | While running: record from now, or stop. Else: the same as `toggle-record-next` |
| `toggle-record-next` | Record the Next Capture | | The start page's switch |
| `toggle-promiscuous` | Promiscuous Mode | | The switch, for the next capture |
| `export-report` | Export Report (CSV) | | Write the CSV report; `nothing to export: no capture` without one |
| `tab` | Show a Tab | 0 Overview, 1 Inspect, 2 Notifications, 3 Settings | Show that tab |
| `tab-overview` | Overview | | |
| `tab-inspect` | Inspect | | |
| `tab-notices` | Notifications | | Also counts every notice as seen |
| `tab-settings` | Settings… | | |
| `toggle-sidebar` | Toggle Sidebar | | |
| `toggle-thumbnail` | Thumbnail | | |
| `filter-example` | Use an Example Filter | 0 to 5: `tcp`, `udp port 53`, `not arp`, `port https`, `ip6`, `net 192.168.0.0/16` | Put it in the filter field |
| `focus-field` | Focus a Field | | Give a field the cursor (the fields' own clicks; not for scripts: use `field`) |
| `focus-search` | Search Connections | | Inspect, with the cursor in its search field |
| `filter-protocol` | Only a Protocol | 0 all, 1 TCP, 2 UDP, 3 ICMP, 4 ARP | Inspect's protocol chips |
| `toggle-favorites-only` | Only Favorites | | Inspect's star |
| `sort` | Sort Connections | 0 last seen, 1 bytes, 2 packets, 3 started, 4 remote, 5 service | Sort by it; again reverses |
| `select-conn` | Show a Connection | A connection's index, in the order first seen, from 0 | Open it in the detail |
| `close-detail` | Close the Detail | | |
| `detail-page` | Flow or Details | | The detail's page: `detail-page:0` the flow, `:1` the conversation, `:2` the details |
| `flow-pick` | A Packet's Bytes | | `flow-pick:N`: the bytes of the packet numbered N in the log; again, away (its row's click) |
| `conversation-hex` | Conversation as Text or Hex | | `conversation-hex:0` text, `:1` hex |
| `toggle-dissect` | Read What Packets Carry | | The setting `capture.dissect` |
| `toggle-streams` | Keep Conversations | | The setting `capture.streams` |
| `payload-bytes` | Bytes Kept of Each Packet | | `payload-bytes:N`, the setting `capture.payload_bytes` |
| `stream-kb` | Kept of Each Conversation | | `stream-kb:N`, the setting `capture.stream_kb` |
| `flow-live` | Follow the Flow Again | | The flow's list back at its top, following the new packets |
| `toggle-favorite` | Toggle Favorite | A host's index, in the order first seen, from 0 | Make it a favorite, or no longer |
| `copy-address` | Copy Address | A host's index | Copy its address |
| `inspect-host` | Connections of a Host | A host's index | Inspect, searching its address |
| `inspect-service` | Connections of a Service | A service's index, in the order first seen | Inspect, searching its name |
| `show-favorite` | Connections of a Favorite | Its place in the sidebar's FAVORITES, from 0 | Inspect, searching its address |
| `clear-notices` | Clear Notifications | | Empty the Notifications tab |
| `theme` | Choose a Theme | 0 `system`, then the themes in [Themes](themes.md)'s order from 1 | Choose it |
| `font-smaller` | Smaller Text | | One point smaller, down to 9 |
| `font-larger` | Larger Text | | One point larger, up to 24 |
| `toggle-frame-meter` | Frame Meter | | Shows or hides the status bar's meters |
| `toggle-telemetry` | Telemetry | | Opens or closes the telemetry panel (View > Telemetry; the Input button) |
| `telemetry-page` | A Page of the Telemetry | | `telemetry-page:0` Metrics, `:1` Events, `:2` Reports |
| `telemetry-reports` | Crash and Hang Reports | | The panel on its Reports page |
| `telemetry-series` | Chart a Series | | The series of the table's row N in the chart (its rows' clicks) |
| `telemetry-report` | Show a Report | | Shows report N in the Finder (its rows' clicks) |
| `telemetry-export` | Export the Telemetry | | Writes everything measured to a JSON file |
| `telemetry-clear` | Clear the Telemetry | | Forgets the session's series and events |
| `toggle-performance` | Performance | | Opens or closes the performance panel (View > Performance; a click on a meter) |
| `toggle-alert-packets` | Alert on Packets | | |
| `toggle-alert-bytes` | Alert on Bytes | | |
| `toggle-alert-favorites` | Alert on Favorites | | |
| `toggle-alert-blacklisted` | Alert on the Blacklist | | |
| `toggle-alert-sound` | Alert Sound | | |
| `toggle-alert-system` | System Notifications | | |
| `toggle-reverse-dns` | Reverse DNS | | |
| `apply-packets-threshold` | Apply the Packets Threshold | | Take the number in its field; turns the alert on |
| `apply-bytes-threshold` | Apply the Bytes Threshold | | The same for bytes |
| `apply-geo` | Load the Databases | | Read the country and ASN databases of the fields |
| `apply-blacklist` | Load the Blacklist | | Read the blacklist of the field |
| `apply-export-dir` | Set the Export Folder | | Take the folder of the field |
| `chart-range` | Chart Range | Seconds, 30 to 3600 | How far back the chart goes |
| `chart-unit` | Chart Unit | 0 bytes, 1 packets | What the chart counts |
| `toggle-chart-unit` | Bytes or Packets | | |
| `about` | About Nex | | The About panel: version, commit; Copy puts them on the clipboard |
| `quit` | Quit Nex | | |

Two actions carry their argument as text after the colon:

| Action | What it does |
| --- | --- |
| `start-file:PATH` | Open the capture file at `PATH` |
| `start-device:NAME` | Start capturing on the adapter `NAME` |

Every action, in this order, is also what `action_name()` in `src/app/actions.c` lists.

## The menu bar

On macOS Nex has a menu bar. Items whose action cannot run now are greyed out: Stop Capture
while nothing runs; Close Capture, Export Report, Overview, Inspect, Notifications and Search
Connections with no capture open; Start Capture with no adapter chosen.

| Menu | Item | Key | Action |
| --- | --- | --- | --- |
| Nex | About Nex | | `about` |
| | Settings… | Cmd+, | `tab-settings` |
| | Hide Nex | Cmd+H | (the system's) |
| | Hide Others | Cmd+Alt+H | (the system's) |
| | Show All | | (the system's) |
| | Quit Nex | Cmd+Q | `quit` |
| Capture | New Capture | Cmd+N | `new-capture` |
| | Start Capture | Cmd+Enter | `start-capture` |
| | Open Capture File… | Cmd+O | `open-file` |
| | Try the Demo | Cmd+Shift+D | `start-demo` |
| | Stop Capture | Cmd+. | `stop-capture` |
| | Close Capture | | `close-capture` |
| | Record to a pcap File | Cmd+R | `toggle-record` |
| | Export Report (CSV) | Cmd+E | `export-report` |
| | Look for Adapters Again | | `refresh-devices` |
| View | Overview | Cmd+1 | `tab-overview` |
| | Inspect | Cmd+2 | `tab-inspect` |
| | Notifications | Cmd+3 | `tab-notices` |
| | Settings | Cmd+4 | `tab-settings` |
| | Search Connections | Cmd+F | `focus-search` |
| | Bytes or Packets | Cmd+Shift+P | `toggle-chart-unit` |
| | Toggle Sidebar | Cmd+B | `toggle-sidebar` |
| | Thumbnail | Cmd+T | `toggle-thumbnail` |
| | Larger Text | Cmd+= | `font-larger` |
| | Smaller Text | Cmd+- | `font-smaller` |
| | Enter Full Screen | Cmd+Ctrl+F | (the system's) |
| Window | Minimize | Cmd+M | (the system's) |
| | Zoom | | (the system's) |
| | Bring All to Front | | (the system's) |

## Limits

- Keys cannot be changed.
- Linux has no menu bar. Everything in it has a key or a button, except About Nex, which
  cannot be reached there.
- There is no command palette.
- Modifiers other than Shift are not told apart from the primary one: Cmd+Alt+1 is Cmd+1.
- Cmd+Ctrl+F (full screen) and the Window menu are macOS only.
