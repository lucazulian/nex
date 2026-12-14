# Telemetry

![The telemetry panel on its Metrics page](screenshots/telemetry.png)

Nex measures itself: how long it takes to answer an input, to draw a frame, to run each
action, to take a batch of packets into the traffic, to look up a name; and it logs what goes
wrong. It can also write a report when it crashes or when its main thread stops answering. All
of this stays on the machine: nothing is sent anywhere.

## Settings

```jsonc
{
    "telemetry": {
        "metrics": true,     // latencies, counts and gauges, in memory for the session;
                             // default: true
        "diagnostics": true, // the event log, and crash and hang reports on disk;
                             // default: true
        "hang_ms": 2000      // the main thread busy this long is a hang: 100..600000 ms,
                             // 0 for no hang reports; default: 2000
    }
}
```

`"telemetry": true` turns both on with `hang_ms` as it is, and `false` turns both off. The
settings are read at start.

## Using it

| Action | Default key | Menu | What it does |
| --- | --- | --- | --- |
| `toggle-telemetry` | | View > Telemetry; a click on the Input button | Show or hide the telemetry panel |
| `telemetry-reports` | | | Open the panel on its Reports page |
| `telemetry-page:N` | | The panel's tabs | Its page: 0 Metrics, 1 Events, 2 Reports |
| `telemetry-export` | | The panel's Export button | Write everything measured to a JSON file, shown in the Finder |
| `telemetry-clear` | | The panel's Clear button | Forget every series and event of this session |

While metrics or diagnostics are on, the status bar has an **Input** button left of the CPU and
memory meter (**Telemetry** when metrics are off). It shows the 95th percentile of *input to
frame*: the time from a key, a click or the wheel to the frame that shows its effect. It turns
yellow above 16 ms and red above 50 ms. A warning sign and a number follow it when warnings or
errors were logged since the panel was last opened.

The panel opens above the status bar, in the same place as the performance panel; opening one
closes the other. Escape closes it, and the wheel scrolls its lists. It has three pages.

**Metrics.** A chart of the chosen series on top: its last 120 samples on the left, with the
samples above its 95th percentile in yellow, and for a latency how all its samples spread, as
a histogram from the fastest to the slowest. Below the chart is a table of every series,
under the name of its group. A latency shows its count, average, median, 95th percentile and
maximum. A counter shows its total, and a gauge its latest value and maximum. The last column
is a small graph of the recent samples. A click on a row shows that series in the chart.

**Events.** The event log, newest first: time, level (`info`, `warn`, `error`), group and
text. It keeps the last 256 events, and says how many older ones were pushed out.

![The Events page](screenshots/telemetry-events.png)

**Reports.** The crash and hang reports in the diagnostics folder, newest first; a click shows
one in the Finder (the file manager elsewhere). Above them are the earlier sessions that did
not end cleanly: a session that crashed, or was killed. At start Nex also says so in the
status bar.

## What is measured

| Group | Series | Kind |
| --- | --- | --- |
| `app` | `input to frame`; `frame` (time to build a frame); `frames over budget` (over 8 ms) | latency, latency, counter |
| `action` | one per action run, by its name without its argument (`start-demo`, `sort`, `tab-inspect`...) | latency |
| `capture` | `captures` started; `file read` (a capture file read to its end) | counter, latency |
| `engine` | `batch into the traffic` (each frame's packets added to the model); `packets`; `batch size`; `frames not decoded`; `frames dropped` | latency, counter, gauge, counter, counter |
| `traffic` | `connections`, `hosts`; `notices` raised | gauge, counter |
| `dns` | `reverse lookup`; `names found`, `no name` | latency, counter |
| `system` | `cpu %`, `memory MB` (the status bar's meters); `hangs`, `main thread blocked` | gauge, counter, latency |

Events are logged when a capture starts (its source, link type, whether it is filtered,
recorded, promiscuous), stops, fails or could not start; when a file has been read (its frames
and the time it took); when frames are dropped; when a recording starts or stops; when a
report is exported; when a database or the blacklist is read, or cannot be; when settings.json
does not parse; when a frame takes more than 250 ms; when the main thread is blocked and when
it recovers; and when an earlier session did not end cleanly. A capture file's path never goes
into the log; an adapter's name and the kind of filter do.

## Files

Diagnostics write to the `diagnostics` folder of the configuration folder (`$NEX_CONFIG_DIR`,
else `$XDG_CONFIG_HOME/nex`, else `~/.config/nex`):

| File | When |
| --- | --- |
| `session-PID.lock` | While a session with diagnostics on runs; removed when it ends cleanly |
| `crash-PID-TIME.txt` | Written by the crash handler: the signal, the faulting address, a backtrace, the failed assertion if any, what the main thread was doing, the last 40 events |
| `hang-PID-TIME.txt` | Written when the main thread has been busy for `hang_ms`: the main thread's backtrace, what it was doing (`input`, `capture`, `frame`, `script`), the last 40 events |

Each report begins with the version of Nex and the system. The newest 20 reports are kept and
older ones are removed. Export writes `nex-telemetry-YYYYMMDD-HHMMSS.json` in the export folder
(see [Capture files](capture-files.md)): every series with its histogram and recent samples, and
every event, in a versioned format (`"format": "nex-telemetry", "version": 1`).

## Limits

- Metrics are kept in memory for the session only; they are not read back at the next start.
- At most 512 series. A series' name is cut at 63 bytes, an event's text at 191.
- The watchdog measures time spent busy, not time spent waiting for input: a window left idle
  is not hung. It reports a hang once, and logs how long it lasted when it ends.
- A crash report has the backtrace of the thread that crashed; a hang report has the main
  thread's. On systems without `backtrace` (not macOS or glibc) a report says so instead.
- The capture thread is measured only through what it hands over: how many packets, and how
  many it dropped; the time it spends reading is not a series.
- With diagnostics off there is no crash handler at all.
