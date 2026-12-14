# Performance

![The status bar's meters and the performance panel](screenshots/performance.png)

Nex measures itself and shows it at the right of the status bar, in three boxes:

| Box | What it says |
| --- | --- |
| `Input 9.09 ms` | The telemetry's button: the 95th percentile of the time from an input to the frame that shows it; a click opens the telemetry panel. See [Telemetry](telemetry.md) |
| `CPU 3%` and `RAM 218 MB` | The processor time of the process, in percent of one core (above 100 when several threads are busy), and its memory (the footprint Activity Monitor shows on macOS, the resident size elsewhere), each with a bar for every half second of the last half minute. The processor's bars are on a scale of one core, or of the highest sample; the memory's on the most it reached, so growth shows |
| `0.85 ms 60 fps` | The time to draw a frame, averaged over the last 120 frames, and the frames drawn a second; then a bar for each of the last 120 frames, green under half the budget of 8 ms, amber under the budget, red over it. The line across is half the scale, the budget |

The meters are sampled twice a second, so while they show, Nex wakes twice a second even when
nothing else happens. Few frames a second is normal: Nex draws only when something changes.

A click on the CPU and RAM box or on the frames' box opens the performance panel above the status bar, and closes it;
Escape closes it too. Its four charts show the last two minutes, a sample every half second,
each with its value now, its average and its peak:

| Chart | What |
| --- | --- |
| CPU | Percent of one core |
| Memory | MB, GB from a gigabyte on |
| Frame time | The mean time of the frames drawn in each half second; the 8 ms budget as a line, the samples over it in red |
| Input to frame (95th percentile) | The input meter's value at each sample |

| Action | Key | What it does |
| --- | --- | --- |
| `toggle-performance` | | Opens or closes the panel (also View > Performance) |
| `toggle-frame-meter` | | Shows or hides the three boxes |

## Settings

```jsonc
{
  "frame_meter": true // the meters in the status bar
}
```

The switch "Performance meters in the status bar" of the Settings tab is the same setting.

## Limits

- The numbers are the process's own: the capture thread, the thread pool and the main thread
  together. There is no breakdown by part.
- Nothing is kept: the panel's two minutes are forgotten when Nex quits. The series of the
  telemetry ([Telemetry](telemetry.md)) are kept for the session.
- The latency is measured from when Nex reads an event, not from when the system received it.
