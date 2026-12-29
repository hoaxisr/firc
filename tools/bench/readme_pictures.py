#!/usr/bin/env python3
import argparse
import json
import statistics
from pathlib import Path

THEMES = {
    "": dict(text="#57606a", head="#24292f", card="#f6f8fa", line="#d0d7de", other="#9aa4af", firc="#2e9e6b", tint="#e3f4ec"),
    "-dark": dict(text="#9da7b1", head="#e6edf3", card="#161b22", line="#30363d", other="#6e7781", firc="#2e9e6b", tint="#12291f"),
}

NAMES = {"mt-ipset": "оригинал, ipset", "mt-fakeip": "оригинал, fakeIP", "mt-c": "mt-c", "firc": "firc"}


def rows(path):
    return [json.loads(line) for line in Path(path).read_text().splitlines()]


def medians(records, value, digits):
    out = []
    for key in NAMES:
        got = [value(r) for r in records if key in (r.get("variant"), r.get("backend"))]
        out.append(round(statistics.median(got), digits))
    return out


def measured(dns_path, lists_path):
    dns = [r for r in rows(dns_path) if r["metric"] == "load" and r["scenario"] == "capacity" and r["rules"] == 1000]
    lists = [r for r in rows(lists_path) if r.get("main_ms")]

    def seconds(phase, kind, n, digits):
        got = [r for r in lists if r["phase"] == phase and r.get("kind") == kind and r["n"] == n]
        return medians(got, lambda r: r["main_ms"] / 1000, digits)

    first = [r for r in lists if r["phase"] == "first_load" and r.get("kind") == "d" and r["n"] == 100000]
    udp = [r for r in dns if r["proto"] == "udp"]
    idle = [r for r in rows(dns_path) if r["metric"] == "idle" and r["scenario"] == "capacity" and r["rules"] == 1000]
    return [
        ("Список на 100 000 доменов заработал через, с", "меньше лучше", seconds("first_load", "d", 100000, 1)),
        ("Память при загрузке этого списка, пик, МБ", "меньше лучше", medians(first, lambda r: r["hwm_kb"] / 1024, 0)),
        ("Запуск со списком на 10 000 доменов, с", "меньше лучше", seconds("start_saved", "d", 10000, 1)),
        ("Правила вернулись после прошивки за, с", "меньше лучше", seconds("rewrite_mangle", None, 10000, 2)),
        ("Ответов DNS в секунду, UDP", "больше лучше", medians(udp, lambda r: r["rps"], 0)),
        ("Память на 1 000 правил, МБ", "меньше лучше", medians(idle, lambda r: r["snapshot"]["VmRSS"] / 1024, 1)),
    ]


FEATURES = [
    ("Домены, а не адреса", "соседи по CDN не мешают", "M4 12h16M12 4a12 12 0 010 16a12 12 0 010-16M12 4a8 8 0 100 16a8 8 0 100-16"),
    ("Подсети и порты", "IPv4 и IPv6, TCP и UDP", "M4 6h7v5H4zM13 6h7v5h-7zM4 13h7v5H4zM13 13h7v5h-7z"),
    ("Большие списки", "каталог, sing-box, 300 000 строк", "M4 7h16M4 12h16M4 17h10"),
    ("Свои туннели", "VLESS и Hysteria2 внутри", "M3 17v-3a9 9 0 0118 0v3M8 17v-3a4 4 0 018 0v3"),
    ("Десинк без сервера", "стратегия для каждого домена", "M4 12h5M15 12h5M11 6l2 12"),
    ("Запасной выход", "до 4 интерфейсов на группу", "M4 8h13l-3-3M20 16H7l3 3"),
    ("По устройствам", "телевизору туннель, ПК напрямую", "M3 5h12v9H3zM17 9h4v10h-4zM7 18h5"),
    ("Всё видно", "соединения, DNS, скорость", "M4 18l5-6 4 3 7-9"),
    ("Без утечек", "при сбое трафик не уходит мимо", "M12 4l7 3v5c0 4-3 7-7 8c-4-1-7-4-7-8V7z"),
    ("Блокировка рекламы", "по спискам рекламных доменов", "M12 4a8 8 0 100 16a8 8 0 100-16M6.4 6.4l11.2 11.2"),
    ("DNS для каждой группы", "DoH, DoT или через туннель", "M4 5h16v11h-9l-4 4v-4H4zM8 10.5h8"),
    ("Свои ответы DNS", "правила как в файле hosts", "M6 3h9l4 4v14H6zM9 12h7M9 16h5"),
]


def text(x, y, s, cls="", anchor=""):
    at = (f' class="{cls}"' if cls else "") + (f' text-anchor="{anchor}"' if anchor else "")
    return f'<text x="{x:g}" y="{y:g}"{at}>{s}</text>'


def rect(x, y, w, h, cls, rx=8):
    return f'<rect class="{cls}" x="{x:g}" y="{y:g}" width="{w:g}" height="{h:g}" rx="{rx}"/>'


def num(v):
    return f"{v:,.0f}".replace(",", " ") if v >= 10 else str(v).replace(".", ",")


def charts(phone, panels):
    out, cols, step_y = [], 1 if phone else 2, 186
    for i, (title, hint, values) in enumerate(panels):
        x, y = (i % cols) * 470, (i // cols) * step_y
        out += [text(x, y + 20, title, "t"), text(x, y + 39, hint, "s")]
        for j, (name, v) in enumerate(zip(NAMES.values(), values)):
            w, row = 215 * v / max(values), y + 52 + j * 26
            firc = name == "firc"
            out += [text(x + 122, row + 13, name, "b" if firc else "", "end"),
                    rect(x + 130, row, w, 16, "f" if firc else "o", 3),
                    text(x + 137 + w, row + 13, num(v), "b" if firc else "v")]
    alt = "; ".join(f"{t}: " + ", ".join(f"{n} {num(v)}" for n, v in zip(NAMES.values(), vs)) for t, _, vs in panels)
    rows = -(-len(panels) // cols)
    return (400 if phone else 860), rows * step_y - 24, alt, "".join(out)


def features(phone):
    out, cols, w = [], 1 if phone else 3, 400 if phone else 280
    for i, (title, hint, icon) in enumerate(FEATURES):
        x, y = (i % cols) * (w + 10) + 1, (i // cols) * 76 + 1
        out += [rect(x, y, w - 2, 64, "n"), f'<path class="i" transform="translate({x + 14:g} {y + 18:g}) scale(1.15)" d="{icon}"/>',
                text(x + 54, y + 28, title, "b"), text(x + 54, y + 47, hint, "s")]
    return (400 if phone else 860), -(-len(FEATURES) // cols) * 76 - 10, "Возможности: " + "; ".join(f"{t}, {h}" for t, h, _ in FEATURES), "".join(out)


def how(phone):
    W = 400 if phone else 860
    a, b = (112, 112) if phone else (200, 210)
    mid, right = (W - b) / 2, W - a - 1
    out = ['<defs>' + "".join(f'<marker id="{i}" viewBox="0 0 8 8" refX="2" refY="4" markerWidth="6" markerHeight="6" orient="auto"><path class="m{i}" d="M0 0L8 4L0 8z"/></marker>' for i in "gr") + "</defs>"]

    def node(x, y, w, s, hint, on=False):
        out.extend([rect(x, y, w, 46, "g" if on else "n"), text(x + w / 2, y + 20, s, "b", "middle"), text(x + w / 2, y + 37, hint, "s", "middle")])

    def link(x1, y1, x2, y2, on=False):
        m, c = (x1 + x2) / 2, "g" if on else "r"
        out.append(f'<path class="l{c}" marker-end="url(#{c})" d="M{x1:g} {y1:g}C{m:g} {y1:g} {m:g} {y2:g} {x2 - 8:g} {y2:g}"/>')

    def head(y, s, hint):
        out.append(text(0, y + 20, s, "t"))
        out.append(text(0, y + 40, hint, "s") if phone else text(W, y + 20, hint, "s", "end"))
        return y + (54 if phone else 36)

    y = head(0, "Обычно: по адресам", "адрес у сайтов общий, в туннель уходят оба")
    node(1, y, a, "site-a.com", "в туннель"), node(1, y + 56, a, "site-b.com", "напрямую")
    node(mid, y + 28, b, "203.0.113.7", "общий адрес"), node(right, y + 28, a, "туннель", "уходят оба")
    link(a + 1, y + 23, mid, y + 45), link(a + 1, y + 79, mid, y + 57), link(mid + b, y + 51, right, y + 51)
    y = head(y + 126, "firc: по доменам", "домену из правил firc выдаёт свой адрес")
    for k, (site, s1, ip, s2, dst, s3) in enumerate([("site-a.com", "есть правило", "198.18.0.5", "свой адрес", "туннель", "только a"),
                                                     ("site-b.com", "правила нет", "203.0.113.7", "настоящий", "провайдер", "как обычно")]):
        on, yy = k == 0, y + k * 56
        node(1, yy, a, site, s1, on), node(mid, yy, b, ip, s2, on), node(right, yy, a, dst, s3, on)
        link(a + 1, yy + 23, mid, yy + 23, on), link(mid + b, yy + 23, right, yy + 23, on)
    return W, y + 104, "Обычная маршрутизация по адресам направляет в туннель оба сайта на общем адресе. firc выдаёт домену из правил свой адрес, и в туннель уходит только он.", "".join(out)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("dns")
    ap.add_argument("lists")
    ap.add_argument("--output", default="img")
    args = ap.parse_args()
    out, panels = Path(args.output), measured(args.dns, args.lists)
    for name, draw in (("how", how), ("features", features), ("benchmark", lambda phone: charts(phone, panels))):
        for size, phone in (("", False), ("-phone", True)):
            w, h, alt, body = draw(phone)
            for theme, c in THEMES.items():
                css = (f'text{{font:14px sans-serif;fill:{c["text"]}}}.t{{font-size:16px;font-weight:600;fill:{c["head"]}}}.b{{font-weight:600;fill:{c["head"]}}}'
                       f'.s{{font-size:13px}}.v{{font-weight:600}}.o{{fill:{c["other"]}}}.f{{fill:{c["firc"]}}}.n{{fill:{c["card"]};stroke:{c["line"]}}}'
                       f'.g{{fill:{c["tint"]};stroke:{c["firc"]}}}.lg,.lr,.i{{fill:none;stroke-width:2}}.lg,.i{{stroke:{c["firc"]}}}.lr{{stroke:{c["other"]}}}'
                       f'.i{{stroke-width:1.7;stroke-linecap:round;stroke-linejoin:round}}.mg{{fill:{c["firc"]}}}.mr{{fill:{c["other"]}}}')
                (out / f"{name}{size}{theme}.svg").write_text(
                    f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w} {h:g}" role="img">\n<title>{alt}</title>\n<style>{css}</style>\n{body}\n</svg>\n')


if __name__ == "__main__":
    main()
