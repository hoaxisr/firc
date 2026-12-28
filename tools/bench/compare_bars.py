#!/usr/bin/env python3
import argparse
import json
import statistics
from pathlib import Path

NAMES = {"mt-ipset": "оригинал, ipset", "mt-fakeip": "оригинал, fakeIP", "mt-c": "mt-c", "firc": "firc"}
W, PANEL, GAP, LABEL, ROW = 900, 430, 40, 125, 26


def rows(path):
    return [json.loads(line) for line in Path(path).read_text().splitlines()]


def medians(records, value):
    out = {}
    for name in NAMES:
        got = [value(r) for r in records if name in (r.get("variant"), r.get("backend"))]
        out[name] = statistics.median(got) if got else None
    return out


def panel(x, y, title, values, digits):
    parts = [f'<text class="t" x="{x}" y="{y}">{title}</text>']
    top = max(v for v in values.values() if v is not None)
    room = PANEL - LABEL - 60
    for i, (name, v) in enumerate(values.items()):
        mid = y + 28 + i * ROW
        parts.append(f'<text x="{x + LABEL - 8}" y="{mid + 5}" text-anchor="end">{NAMES[name]}</text>')
        if v is None:
            parts.append(f'<text x="{x + LABEL}" y="{mid + 5}">нет данных</text>')
            continue
        w = max(room * v / top, 2)
        cls = "f" if name == "firc" else "o"
        shown = f"{v:,.{digits}f}".replace(",", " ").replace(".", ",")
        parts.append(f'<rect class="{cls}" x="{x + LABEL}" y="{mid - 8}" width="{w:.1f}" height="16" rx="3"/>')
        parts.append(f'<text class="v" x="{x + LABEL + w + 6:.1f}" y="{mid + 5}">{shown}</text>')
    return parts


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("dns")
    ap.add_argument("lists")
    ap.add_argument("--output", default="img/benchmark.svg")
    args = ap.parse_args()
    dns = [r for r in rows(args.dns) if r["metric"] == "load" and r["scenario"] == "capacity" and r["rules"] == 1000]
    load = [r for r in rows(args.lists)
            if r["phase"] == "first_load" and r.get("kind") == "d" and r["n"] == 100000 and r["main_ms"]]
    right = PANEL + GAP
    low = 60 + len(NAMES) * ROW + 40
    body = panel(0, 24, "Список на 100 000 доменов заработал через, с", medians(load, lambda r: r["main_ms"] / 1000), 1)
    body += panel(right, 24, "Память демона в это время, пик, МБ", medians(load, lambda r: r["hwm_kb"] / 1024), 0)
    for x, proto in ((0, "udp"), (right, "tcp")):
        got = [r for r in dns if r["proto"] == proto]
        body += panel(x, low, f"Ответов DNS в секунду, {proto.upper()}", medians(got, lambda r: r["rps"]), 0)
    h = low + 28 + len(NAMES) * ROW
    style = (
        "text{font:14px sans-serif;fill:#57606a}.t{font-size:16px;font-weight:600;fill:#24292f}.v{font-weight:600}"
        ".o{fill:#9aa4af}.f{fill:#2e9e6b}"
        "@media (prefers-color-scheme:dark){text{fill:#9da7b1}.t{fill:#e6edf3}.o{fill:#6e7781}}"
    )
    title = "<title>Загрузка списка, память и ответы DNS: оригинал, mt-c и firc</title>"
    svg = [f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {W} {h}" role="img">', title, f"<style>{style}</style>"]
    Path(args.output).write_text("\n".join(svg + body + ["</svg>"]) + "\n")


if __name__ == "__main__":
    main()
