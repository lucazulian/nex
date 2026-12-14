# Notifications

Nex can tell you when something happens in a capture: the traffic goes over a rate, a favorite
host starts exchanging data, a host on the blacklist shows up. Each time an alert is raised it
becomes a notice, listed in the Notifications tab, newest first, and announced in the status
bar, with a sound and a notification of the system when you ask for them.

![The Notifications tab](screenshots/notifications.png)

## The alerts

| Alert | Raised | Default |
| --- | --- | --- |
| Packets per second over N | Once for each second in which more than N packets (in and out together) were kept | Off, N = 1000 |
| Bytes per second over N | Once for each second in which more than N bytes were kept | Off, N = 10000000 |
| A favorite host exchanges data | When a favorite's first packet is seen, and again when it sends or receives after a minute or more of silence | On |
| A host on the blacklist is seen | When a blacklisted host's first packet is seen | On |

The rates are checked when a second closes: when the first packet of a later second arrives,
or, for a live capture or the demo, when the clock moves past it. Only packets the filter keeps
count. A burst over the threshold for ten seconds gives ten notices.

Times are those of the packets: a capture file raises its notices with the file's own times.

## Setting them

Settings > NOTIFICATIONS:

| Row | Action | What it does |
| --- | --- | --- |
| Packets per second over, the switch | `toggle-alert-packets` | Turns the alert on or off |
| Packets per second over, the field and Apply (or Enter) | `apply-packets-threshold` | Sets N and turns the alert on. The status bar says `an alert over N packets a second` |
| Bytes per second over, the switch | `toggle-alert-bytes` | |
| Bytes per second over, the field and Apply (or Enter) | `apply-bytes-threshold` | Sets N in bytes and turns the alert on: `an alert over N bytes a second` |
| A favorite host exchanges data | `toggle-alert-favorites` | |
| A host on the blacklist is seen | `toggle-alert-blacklisted` | |
| With a sound | `toggle-alert-sound` | The system's alert sound with each batch of notices |
| As a notification of the system, when Nex is not in front | `toggle-alert-system` | See below |

A threshold must be a whole number above zero, of at most 13 digits; anything else is refused
with `"TEXT" is not a number above zero`. Changes apply at once, to the capture running too.

## The Notifications tab

| Where | What |
| --- | --- |
| The Notifications tab, View > Notifications, Cmd+3 | Shows the tab (`tab-notices`) |
| The bell in the status bar | The same; it is yellow while there are notices you have not seen |

The tab says what is watched (`Watching: over 1.00 k packets/s, favorites, the blacklist.`, or
`No alert is on: turn some on in Settings.`), then the notices, newest first, each with its time
(`12:04:05`) and its text:

| Kind | Text |
| --- | --- |
| Packets | `2.30 k packets in a second, over the threshold of 1.00 k` |
| Bytes | `12.0 MB in a second, over the threshold of 10.0 MB` |
| Favorite | `Favorite cdn.example.net is exchanging data` |
| Blacklisted | `192.0.2.66, on the blacklist, was seen` |

A click on a favorite or blacklisted notice opens its host's connections in
[Inspect](inspect.md). Alerts… opens the Settings tab; Clear empties the list
(`clear-notices`).

The newest 1000 notices are kept; older ones are dropped from the list as new ones come.

## How a notice is announced

Every time new notices are raised (at most once a frame, for all of them together):

- While you are not looking at the Notifications tab, the status bar shows the newest one's
  text, the tab's title gets a red count of the notices not seen yet (up to 999), the bell in
  the status bar turns yellow, and on macOS the Dock icon gets the same count as a badge.
  Looking at the tab counts them as seen and clears the badge.
- With "With a sound" on, the system's alert sound plays (macOS).
- With "As a notification of the system" on, and the window not in front: on macOS a
  notification titled `Nex` (or `Nex: new notifications` for several) with the newest one's
  text, and one bounce of the Dock icon; on Linux the window asks for attention until it is
  focused.

On macOS, system notifications need Nex to run as an application bundle (`make app`, or the
Nix package): macOS refuses them to a program that is not in one. The first one makes macOS ask
whether to allow them. A refusal by the system is written once to the system log and to the
terminal.

## Settings

```jsonc
"notifications": {
    // More than N packets in a second, in and out together. N: 1 to 1000000000000 (clamped).
    "packets": { "enabled": false, "threshold": 1000 },
    // More than N bytes in a second.
    "bytes": { "enabled": false, "threshold": 10000000 },
    // A favorite host seen, then seen again after a minute of silence.
    "favorites": true,
    // A host on the blacklist seen.
    "blacklisted": true,
    // The system's alert sound with each batch of notices (macOS).
    "sound": false,
    // A notification of the system when Nex is not in front.
    "system": true
}
```

## Limits

- There is one threshold per unit, on the whole capture: not per host, per service or per
  direction.
- A sustained rate raises a notice every second; there is no grouping or quiet period.
- Notices are not written anywhere: closing the capture forgets them.
- On Linux there is no sound, no system notification and no badge; the window only asks for
  attention.
- A blacklist applied while a capture runs raises no notice for hosts seen before.
