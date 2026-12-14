# Themes

Nex is drawn in one of 26 built-in themes: its own two, `nex-dark` and `nex-light`, and 24
well-known palettes (Catppuccin, Gruvbox, Nord, Solarized, Tokyo Night...). Each theme is a
palette of about twenty colors, mapped onto the named colors below, so every theme colors the
same things the same way: the traffic in is always the palette's blue, out its orange.

![The Overview in catppuccin-mocha](screenshots/overview-catppuccin.png)

![The Settings tab in nex-light](screenshots/settings-light.png)

## Choosing one

Settings > APPEARANCE shows every theme as a swatch: its background, panel, accent, in and out
colors, and its name. A click chooses it at once (`theme`, with the theme's place in the grid:
`theme:0` is `system`, `theme:1` `nex-dark`, `theme:2` `nex-light`, and so on in the order
below). The choice is kept in `theme`.

| Name | Light or dark |
| --- | --- |
| `system` | `nex-dark` while the system is dark, `nex-light` while it is light; follows the system when it changes |
| `nex-dark` | dark |
| `nex-light` | light |
| `tuicr-dark` | dark |
| `tuicr-light` | light |
| `ayu-light` | light |
| `ayu-mirage` | dark |
| `onedark` | dark |
| `github-light` | light |
| `github-dark` | dark |
| `github-dark-colorblind` | dark; red and green replaced by orange and blue |
| `catppuccin-latte` | light |
| `catppuccin-frappe` | dark |
| `catppuccin-macchiato` | dark |
| `catppuccin-mocha` | dark |
| `gruvbox-dark` | dark |
| `gruvbox-light` | light |
| `nord-dark` | dark |
| `nord-light` | light |
| `nord-dark-high-contrast` | dark |
| `nord-light-high-contrast` | light |
| `solarized-light` | light |
| `solarized-dark` | dark |
| `tokyo-night-storm` | dark |
| `tokyo-night-day` | light |
| `everforest-dark` | dark |
| `everforest-light` | light |

A name that is not one of these, in `settings.json`, gives `nex-dark`.

Text size is beside the themes: Text size − and + (Cmd+- and Cmd+=, View > Smaller Text and
Larger Text), from 9 to 24 points, kept in `font_size`. Performance meters in the status bar
shows the input latency, the processor, the memory and the frame times (`frame_meter`); see
[Performance](performance.md).

## Every color name

Each name is what the code draws with (`THEME_COLORS` in `src/look/theme.h`). The right column
says which color of the palette it takes.

| Name | What it colors | From the palette |
| --- | --- | --- |
| `background` | The content behind everything | background |
| `text` | Text | foreground |
| `dim` | Secondary text: notes, labels, inactive things | dim text |
| `faint` | Tertiary text, hints, placeholders | comment text |
| `panel` | Raised surfaces: cards, the detail panel, tooltips | surface |
| `panel_border` | Their borders | border |
| `sidebar` | The sidebar | surface |
| `sidebar_border` | The line at its right | border |
| `tab_bar` | The tab bar | surface |
| `tab_active` | The tab in front | background |
| `tab_active_text` | Its title | foreground |
| `tab_inactive_text` | The other tabs' titles | dim text |
| `tab_indicator` | The line over the tab in front | accent |
| `tab_border` | Lines between tabs and under the bar | highlight |
| `status_bar` | The status bar | surface |
| `status_bar_border` | The line over it | highlight |
| `status_bar_text` | Its text and icons | dim text |
| `accent` | Focus, chosen switches and buttons, icons that are on | accent |
| `accent_text` | Text on the accent, on badges | white in light themes, the background in dark ones |
| `good` | `up` adapters, a running capture, DROPPED at 0 | green |
| `warn` | The bell with unseen notices, rate notices | yellow |
| `bad` | Errors, recording, the blacklist, the unseen count | red |
| `selection` | The chosen row, tab or button | accent, translucent |
| `hover` | The row under the pointer | the palette's current-line color, translucent |
| `control` | Buttons, chips, fields | dim text, translucent |
| `control_border` | Borders of fields and round buttons | border |
| `scrollbar` | Scroll bars | dim text, translucent |
| `chart_in` | Traffic in: the chart's upper bars, the in part of bars, RECEIVED | blue |
| `chart_out` | Traffic out: the lower bars, SENT | orange |
| `chart_grid` | The chart's axis and lines | dim text, translucent |
| `chart_background` | Behind the chart | surface, translucent |
| `favorite` | Stars of favorites | yellow |
| `series0` | TCP in the Proto column | blue |
| `series1` | UDP | green |
| `series2` | ICMP | orange |
| `series3` | ARP and Other; the HOSTS card | magenta |
| `series4` | The FILTERED OUT card | cyan |
| `series5` | Not drawn yet | red |
| `meter` | Not drawn yet | yellow |

## Settings

```jsonc
// A built-in theme's name, or "system". An unknown name gives "nex-dark".
"theme": "system",
// Text size in points: 9 to 24 (clamped).
"font_size": 13,
// The frame time and rate in the status bar.
"frame_meter": true
```

## Limits

- Only the built-in themes: there are no theme files, and colors cannot be overridden one by
  one.
- `system` picks between `nex-dark` and `nex-light` only.
- The interface's font is the system's (SF Pro on macOS; Noto Sans or DejaVu Sans on Linux) and
  cannot be chosen; only its size can.
