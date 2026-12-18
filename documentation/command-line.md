# Command line

Nex is one program, `nex`. Started with no argument it opens on the start page; the arguments
below start a capture at once, size the window, or run a script. This page lists them and the
environment variables Nex reads.

## `nex`

```
nex [--demo | --file CAPTURE | --device NAME] [--filter TEXT]
    [--hidden] [--script FILE] [--size WxH]
nex CAPTURE.pcap
nex --version
nex --write-icon PATH SIZE
```

| Argument | Effect |
| --- | --- |
| `--demo` | Starts the demo |
| `--file CAPTURE`, or `CAPTURE` alone | Opens the capture file (pcap or pcapng); see [Capture files](capture-files.md) |
| `--device NAME` | Starts capturing on the adapter `NAME` (`en0`, `eth0`); needs the privilege to capture, see [Capturing](capturing.md#the-privilege-to-capture) |
| `--filter TEXT` | Puts `TEXT` in the start page's filter field, in place of the last filter used; the capture started by the other arguments uses it. See [Filters](filters.md) |
| `--hidden` | Does not show the window, nor play sounds, nor show notifications. For scripts |
| `--script FILE` | Runs the script `FILE`: input and checks, with a clock of its own; see [Testing](testing.md#the-script-language) |
| `--size WxH` | The window's size in points, as `1280x800`. Default `1280x820` |

When more than one source is given, `--demo` wins over a file, and a file over `--device`.
When more than one file is given, the last one counts. A source that cannot be opened (a file
that is not a capture, a filter with a mistake, no privilege) leaves Nex on the start page,
with the reason in a red box.

Two forms must be the only arguments:

| Command | Effect |
| --- | --- |
| `nex --version` | Prints `nex VERSION+CHANNEL.N.COMMIT`, for example `nex 0.2.0+release.42.0123456789ab`: the version, `release` or `debug`, the number of commits and the commit's first 12 characters, with `.modified` when the build had uncommitted changes. Exits |
| `nex --write-icon PATH SIZE` | Draws Nex's logo, `SIZE` pixels square (16 to 2048), into the PNG file `PATH`, and exits. `make app` and the Nix package make the icons this way |

An unknown argument, or one that lacks its value, prints the usage and exits with status 2.

### Exit status

| Status | When |
| --- | --- |
| 0 | Quit normally, or a script that passed |
| 1 | The window or the renderer could not be made, no usable font was found, `--write-icon` could not write; a script's check failed |
| 2 | Wrong arguments; a script that cannot be read, that is malformed, or that ends without `quit` |

## Environment variables

| Variable | Effect |
| --- | --- |
| `NEX_CONFIG_DIR` | The configuration folder, in place of `$XDG_CONFIG_HOME/nex` or `~/.config/nex`. See [Settings](settings.md#where-settings-live). The tests, `make smoke`, `make live-check` and `make screenshots` set it to a throwaway folder |
| `XDG_CONFIG_HOME` | Its parent, when `NEX_CONFIG_DIR` is not set |
| `HOME` | `~`: the configuration folder's default, and `~/Downloads` for exports |
| `NEX_TRASH_DIR` | Where the platform layer would move a file sent to the Trash (for tests). Nex itself sends nothing to the Trash |

The property tests read `NEX_PROP_SEED`, `NEX_PROP_SCALE`, `NEX_PROP_REPLAY`,
`NEX_PROP_VERBOSE` and `NEX_PROP_SHRINK`; see [Testing](testing.md).

## Examples

```sh
nex --demo                                   # try it
nex build/sample.pcap                        # a file (make sample writes this one)
nex --file trace.pcapng --filter "tcp port 443"
nex --device en0 --filter "not arp"          # needs the privilege to capture
nex --version
```

## Limits

- No headless mode: Nex always opens a window, hidden or not. There is no output to the
  terminal of what it captures; export a report or record a file instead.
- `--filter` is not saved until a capture starts with it.
- There is no argument for the promiscuous mode, the export folder or a recording: they are
  settings.
