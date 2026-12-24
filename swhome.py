"""svcwatch's home screen and the little animations. Drawing only; t is the time in seconds."""
from __future__ import annotations

import math

from rich.align import Align
from rich.console import Group
from rich.text import Text

FONT = {
    "S": ("█▀▀", "▀▀█", "▀▀▀"), "V": ("█ █", "█ █", " ▀ "), "C": ("█▀▀", "█  ", "▀▀▀"), "W": ("█ █", "█▄█", "▀ ▀"),
    "A": ("█▀█", "█▀█", "▀ ▀"), "T": ("▀█▀", " █ ", " ▀ "), "H": ("█ █", "█▀█", "▀ ▀"),
}
SHADES = ("cyan", "bright_cyan", "white", "bright_cyan", "cyan", "blue")


def logo(t):
    """The name, with a light passing across it."""
    rows = []
    for line in range(3):
        row = Text(no_wrap=True)
        col = 0
        for letter in "SVCWATCH":
            for ch in FONT[letter][line] + " ":
                band = int((col - t * 14) // 3) % 14
                row.append(ch, style="bold " + (SHADES[band] if band < len(SHADES) else "blue"))
                col += 1
        rows.append(row)
    return rows


def radar(t, blips, alert, rows=9):
    """A sweeping radar; one dot per watched app, yellow for those that need a look."""
    ry = rows // 2
    rx = ry * 2 + 2
    sweep = (t * 2.2) % (2 * math.pi)
    dots = {}
    for n in range(min(blips, 14)):
        angle = (n * 2.39996) % (2 * math.pi)
        dist = 0.3 + 0.55 * ((n * 0.618) % 1)
        dots[(round(math.sin(angle) * dist * ry), round(math.cos(angle) * dist * rx))] = (angle, n < alert)
    out = []
    for y in range(-ry, ry + 1):
        row = Text(no_wrap=True)
        for x in range(-rx, rx + 1):
            d = math.hypot(x / rx, y / ry)
            angle = math.atan2(y / ry, x / rx) % (2 * math.pi)
            behind = (sweep - angle) % (2 * math.pi)
            if (y, x) == (0, 0):
                row.append("◉", style="bold bright_cyan")
            elif (y, x) in dots:
                a, warn = dots[(y, x)]
                fresh = (sweep - a) % (2 * math.pi) < 1.6
                row.append("●" if fresh else "•", style=("bold yellow" if warn else "bold green" if fresh else "green"))
            elif 0.88 < d <= 1.12:
                row.append("·", style="cyan")
            elif d <= 0.9 and behind < 0.25:
                row.append("▓", style="bright_cyan")
            elif d <= 0.9 and behind < 0.6:
                row.append("▒", style="cyan")
            elif d <= 0.9 and behind < 1.1:
                row.append("░", style="blue")
            else:
                row.append(" ")
        out.append(row)
    return out


def pulse(t, width=30):
    """A heartbeat line that keeps moving."""
    beat = "▁▁▁▁▁▂▁▁▃▇█▅▂▁▁▂▂▁▁▁"
    start = int(t * 12)
    return Text("".join(beat[(start + i) % len(beat)] for i in range(width)), style="bright_cyan", no_wrap=True)


def home(t, width, height, stats, live):
    """stats: (running, need_a_look, apps, watching_for)."""
    running, look, apps, since = stats
    out = []
    if height >= 12 and width >= 40:
        out += [Align.center(r) for r in logo(t)]
    else:
        out.append(Align.center(Text("S V C W A T C H", style="bold bright_cyan")))
    out.append(Align.center(Text("watches what starts by itself on this PC", style="grey62", no_wrap=True)))
    facts = [
        Text.assemble(("● ", "green" if live else "red"), ("on watch" if live else "watcher offline", "bold"),
                      (f"  for {since}" if live else "", "grey62")),
        Text.assemble((f"{running:>3} ", "bold green"), "apps running"),
        Text.assemble((f"{apps:>3} ", "bold cyan"), "apps watched"),
        Text.assemble((f"{look:>3} ", "bold yellow" if look else "bold green"), "need a look" if look else "problems, all good"),
    ]
    room = height - len(out) - 3
    if room >= 7 and width >= 60:
        rows = radar(t, apps, look, 11 if room >= 12 else 9 if room >= 10 else 7)
        pad = max(0, (len(rows) - len(facts)) // 2)
        out.append(Text(""))
        for i, line in enumerate(rows):
            joined = Text(no_wrap=True)
            joined.append_text(line)
            joined.append("     ")
            fact = facts[i - pad] if 0 <= i - pad < len(facts) else Text("")
            joined.append_text(fact)
            joined.append(" " * max(0, 24 - fact.cell_len))
            out.append(Align.center(joined))
    else:
        out += [Align.center(f) for f in facts]
    out.append(Text(""))
    out.append(Align.center(Text.assemble(("Enter", "bold cyan"), " open the app list    ", ("h", "bold cyan"), " help    ",
                                          ("q", "bold cyan"), " close", no_wrap=True)))
    out = out[:height]
    return Group(*[Text("")] * ((height - len(out)) // 2), *out)
