# Thumbnail

The thumbnail turns the window into the chart alone, in a small window that stays above the
others, to keep an eye on the traffic while you work in something else.

![The thumbnail](screenshots/thumbnail.png)

## Using it

| Where | What |
| --- | --- |
| Cmd+T, View > Thumbnail, the button at the right end of the status bar | Turns the thumbnail on or off (`toggle-thumbnail`) |
| A click anywhere in the thumbnail | Back to the whole window |
| Escape | Back to the whole window (when no field has the cursor) |

On, the window becomes 380 by 190 points and is kept above other windows; the sidebar, the tab
bar and the status bar go. Off, the window gets back its size from before, and is no longer
kept above.

The thumbnail shows the [Overview](overview.md)'s chart, in its compact form: the legend with
the newest second's rates in and out, the bars in above and out below the axis, and the scale.
It follows the chart's range and unit (`chart.seconds`, `chart.unit`); Cmd+Shift+P still
switches between bytes and packets. With no capture open it says `No capture`.

The window can be moved and resized as any other while in the thumbnail; the chart fills it.

## Settings

The thumbnail has no settings of its own; it is not kept from one start to the next. The chart
it shows follows `chart` (see [Overview](overview.md#settings)).

## Limits

- The range buttons, the time under the chart and the busiest lists are not in the thumbnail;
  change the range before turning it on (no key changes it).
- Its size is fixed when it starts; a size of your own is not remembered.
- Whether the window stays above others is up to the window manager on Linux.
