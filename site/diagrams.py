"""Route diagrams for the website and the Markdown docs.

`python3 site/diagrams.py` writes docs/images/{en,ru}/*.svg. The website draws the same diagrams inline,
with a second layout for phones; site/build.py fails when the files are out of date.

A diagram is a list of rows: (start, start_sub, stations, end, end_sub, kind). In a "fan" all rows leave one
start point, in "lanes" every row has its own. kind: vpn, zap, direct, leak (passes, but shows
the address: red), stop (does not work: red with a cross) or lock (closed by the router on purpose: a lock).
A station is a label; "x:Label" is where a stopped line ends, otherwise it ends at the router. None leaves a place empty.
Start subtitles beginning with "[x] " or "[ ] " show the corresponding checkbox.
"""
from html import escape
from pathlib import Path

OUT = Path(__file__).resolve().parent.parent / "docs" / "images"
STYLE = """
.bg{fill:#f3f2f1}.line{fill:none;stroke-width:12;stroke-linecap:round;stroke-linejoin:round}
.trunk{stroke:#1b1a19}.vpn{stroke:#2a4bd0}.zap{stroke:#b54d08}.direct{stroke:#0a7d52}.stop,.leak{stroke:#cc2f26}.lock{stroke:#2a4bd0}
.hub,.dot{fill:#fff;stroke-width:5}.hub,.start{stroke:#1b1a19}
.cross circle{fill:#cc2f26}.pad circle{fill:#2a4bd0}.pad rect{fill:#fff}.pad path{stroke:#fff;stroke-width:3;fill:none}.cross path{stroke:#fff;stroke-width:3.5;stroke-linecap:round}
text{fill:#1b1a19;font:16px system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
.name{font-weight:700;font-size:20px}.sub{fill:#625f5c}.mid{text-anchor:middle}.end{text-anchor:end}
@media(prefers-color-scheme:dark){.bg{fill:#181818}.trunk,.hub,.start{stroke:#edebe9}.vpn{stroke:#93b2f5}
.zap{stroke:#e9a55a}.direct{stroke:#6ccb9c}.stop,.leak{stroke:#f47c6d}.lock{stroke:#93b2f5}.hub,.dot{fill:#0c0c0c}.cross circle{fill:#f47c6d}
.cross path,.pad path{stroke:#0c0c0c}.pad circle{fill:#93b2f5}.pad rect{fill:#0c0c0c}text{fill:#edebe9}.sub{fill:#a3a09d}}
"""

ROUTER = {"en": "Router", "ru": "Роутер"}
HOME = {"en": ("Home", "phone, TV, laptop"), "ru": ("Дом", "телефон, ТВ, ноутбук")}
SCOPES = {
    "stop": {"en": "Protection scope: Selected services", "ru": "Область защиты: Выбранные сервисы"},
    "stop-all": {"en": "Protection scope: All traffic", "ru": "Область защиты: Весь трафик"},
}

# name: {lang: (layout, start, router_sub, rows)}; start is used by fans only
DIAGRAMS = {
    "routes": {
        "ru": ("fan", HOME["ru"], "breakfree", [
            (["Прокси-сервер"], "ChatGPT", "видит адрес сервера", "vpn"),
            (["Zapret2"], "Прямые соединения", "видят ваш обычный адрес", "zap"),
            ([], "Остальные сайты", "видят ваш обычный адрес", "direct")]),
        "en": ("fan", HOME["en"], "breakfree", [
            (["Proxy server"], "ChatGPT", "sees the server address", "vpn"),
            (["Zapret2"], "Direct connections", "see your usual address", "zap"),
            ([], "Other sites", "see your usual address", "direct")]),
    },
    "warp": {
        "ru": ("fan", HOME["ru"], "breakfree", [
            (["WARP"], "Сайты из правила", "видят адрес Cloudflare", "vpn"),
            ([], "Остальные сайты", "видят ваш обычный адрес", "direct")]),
        "en": ("fan", HOME["en"], "breakfree", [
            (["WARP"], "Sites in the rule", "see a Cloudflare address", "vpn"),
            ([], "Other sites", "see your usual address", "direct")]),
    },
    "stop": {
        "ru": ("lanes", None, "прокси остановлен", [
            ("ChatGPT", "[x] Блокировать без прокси", [], "Не откроется", "ваш адрес не виден", "lock"),
            ("ChatGPT", "[ ] Блокировать без прокси", [], "Может открыться", "увидит ваш адрес", "leak"),
            ("Остальные сайты", "правил для них нет", [], "Работают", "как раньше", "direct")]),
        "en": ("lanes", None, "proxy stopped", [
            ("ChatGPT", "[x] Block without proxy", [], "Does not open", "your address stays private", "lock"),
            ("ChatGPT", "[ ] Block without proxy", [], "May open directly", "sees your address", "leak"),
            ("Other sites", "no rules for them", [], "Work", "as before", "direct")]),
    },
    "stop-all": {
        "ru": ("lanes", None, "прокси остановлен", [
            ("ChatGPT", "", [], "Не откроется", "", "lock"),
            ("Остальные сайты", "", [], "Не откроются", "интернет закрыт для всех", "lock")]),
        "en": ("lanes", None, "proxy stopped", [
            ("ChatGPT", "", [], "Does not open", "", "lock"),
            ("Other sites", "", [], "Do not open", "the whole home is offline", "lock")]),
    },
    "backup": {
        "ru": ("fan", HOME["ru"], "breakfree", [
            (["x:Основной сервер"], "", "", "stop"),
            (["Запасной сервер"], "ChatGPT", "через запасной", "vpn")]),
        "en": ("fan", HOME["en"], "breakfree", [
            (["x:Main server"], "", "", "stop"),
            (["Spare server"], "ChatGPT", "through the spare server", "vpn")]),
    },
    "devices": {
        "ru": ("lanes", None, "breakfree", [
            ("Рабочий ноутбук", "действие «Прокси»", ["Прокси-сервер"], "Всё через прокси", "", "vpn"),
            ("Телевизор", "действие «Напрямую»", [], "Всё напрямую", "", "direct"),
            ("Телефон", "без правила", ["Прокси-сервер"], "По общим правилам", "часть через прокси", "vpn")]),
        "en": ("lanes", None, "breakfree", [
            ("Work laptop", "action “Proxy”", ["Proxy server"], "All sites via proxy", "", "vpn"),
            ("TV", "action “Direct”", [], "All sites direct", "", "direct"),
            ("Phone", "no device rule", ["Proxy server"], "Common rules apply", "some sites via proxy", "vpn")]),
    },
    "everything": {
        "ru": ("fan", HOME["ru"], "breakfree", [
            (["Прокси-сервер"], "Все сайты", "видят адрес сервера", "vpn"),
            ([], "Исключения", "из ваших правил", "direct")]),
        "en": ("fan", HOME["en"], "breakfree", [
            (["Proxy server"], "All sites", "see the server address", "vpn"),
            ([], "Exceptions", "from your rules", "direct")]),
    },
    "games": {
        "ru": ("fan", HOME["ru"], "breakfree", [
            (["Прокси-сервер"], "Сайты из правил", "", "vpn"),
            ([], "Игры и звонки", "без лишней задержки", "direct")]),
        "en": ("fan", HOME["en"], "breakfree", [
            (["Proxy server"], "Sites in rules", "", "vpn"),
            ([], "Games and calls", "no extra delay", "direct")]),
    },
    "zapret": {
        "ru": ("lanes", None, "", [
            ("Прямое", "ваш обычный адрес", ["Zapret2"], "Сайты без правил", "", "zap"),
            ("Через прокси", "адрес сервера", ["Прокси-сервер"], "Сайты из правил", "", "vpn")]),
        "en": ("lanes", None, "", [
            ("Direct", "your usual address", ["Zapret2"], "Sites without rules", "", "zap"),
            ("Through proxy", "address of the server", ["Proxy server"], "Sites in rules", "", "vpn")]),
    },
    "dns": {
        "ru": ("lanes", None, "безопасный DNS", [
            ("Обычный браузер", "спрашивает роутер", ["Прокси-сервер"], "Правила работают", "", "vpn"),
            ("Браузер, свой DNS", "не спрашивает роутер", [], "Обойдёт правила", "и защиту от утечек", "leak")]),
        "en": ("lanes", None, "secure DNS", [
            ("Usual browser", "asks the router", ["Proxy server"], "Rules work", "", "vpn"),
            ("Browser, own DNS", "does not ask the router", [], "May go direct", "past rules and protection", "leak")]),
    },
    "home": {
        "ru": ("fan", ("Телефон", "вы не дома"), "ваш дом", [
            ([], "Интернет", "как из дома", "vpn"),
            ([], "Домашние устройства", "если вы разрешили", "direct")]),
        "en": ("fan", ("Phone", "you are away"), "your home", [
            ([], "Internet", "as if from home", "vpn"),
            ([], "Home devices", "if you allowed it", "direct")]),
    },
    "arch-traffic": {
        "ru": ("fan", ("Устройство", "любой трафик"), "защита, правила", [
            (["xray, sing-box", "Сервер"], "Сайты из правил", "адрес сервера", "vpn"),
            (["xray, sing-box", "Zapret2"], "Остальные сайты", "порты 80 и 443", "zap"),
            ([], "Игры и другие порты", "сразу через ядро Linux", "direct")]),
        "en": ("fan", ("Device", "any traffic"), "guard, rules", [
            (["xray, sing-box", "Server"], "Sites in rules", "address of the server", "vpn"),
            (["xray, sing-box", "Zapret2"], "Other sites", "ports 80 and 443", "zap"),
            ([], "Games, other ports", "straight through Linux", "direct")]),
    },
    "arch-dns": {
        "ru": ("lanes", None, "порт 53", [
            ("Прокси работает", "сайт из правил", ["xray, sing-box"], "Временный адрес", "FakeDNS, 198.18.0.0/16", "vpn"),
            ("Прокси работает", "остальные сайты", ["xray, sing-box", "dnscrypt"], "Настоящий адрес", "", "direct"),
            ("Прокси выключен", "сайт с защитой", [], "Адреса нет", "сайт не откроется", "lock"),
            ("Прокси выключен", "остальные сайты", [None, "dnscrypt"], "Настоящий адрес", "", "direct")]),
        "en": ("lanes", None, "port 53", [
            ("Proxy is on", "a site in rules", ["xray, sing-box"], "Temporary address", "FakeDNS, 198.18.0.0/16", "vpn"),
            ("Proxy is on", "other sites", ["xray, sing-box", "dnscrypt"], "Real address", "", "direct"),
            ("Proxy is off", "a protected site", [], "No address", "the site does not open", "lock"),
            ("Proxy is off", "other sites", [None, "dnscrypt"], "Real address", "", "direct")]),
    },
    "arch-apply": {
        "ru": ("lanes", None, "", [
            ("Настройки верны", "", ["Проверка", "Защита"], "Прокси переключён", "защита раньше прокси", "direct"),
            ("Есть ошибка", "", ["x:Проверка", None], "Работают прежние", "ничего не изменилось", "stop")]),
        "en": ("lanes", None, "", [
            ("Valid settings", "", ["Check", "Guard"], "Proxy switched", "the guard first, then it", "direct"),
            ("An error", "", ["x:Check", None], "Old ones stay", "nothing has changed", "stop")]),
    },
}


def _text(x, y, text, cls, compact=False):
    if text.startswith(("[x] ", "[ ] ")):
        tick = '<path d="M4 8l3 3 6-7" stroke-width="2.5"/>' if text[1] == "x" else ""
        if compact:
            return (f'<g class="trunk" transform="translate({x} {y - 12}) scale(0.85)" fill="none" stroke-width="1.8">'
                    f'<rect width="16" height="16" rx="3"/>{tick}</g>' + _text(x + 20, y, text[4:], cls, compact=True))
        return (f'<g class="trunk" transform="translate({x} {y - 14})" fill="none" stroke-width="1.6">'
                f'<rect width="16" height="16" rx="3"/>{tick}</g>' + _text(x + 23, y, text[4:], cls))
    return f'<text class="{cls}" x="{x}" y="{y}">{escape(text)}</text>' if text else ""


def _cross(x, y, scale=1):
    tr = f"translate({x:g} {y:g})" + (f" scale({scale:g})" if scale != 1 else "")
    return f'<g class="cross" transform="{tr}"><circle r="16"/><path d="M-6-6 6 6M6-6-6 6"/></g>'


def _lock(x, y, scale=1):
    tr = f"translate({x:g} {y:g})" + (f" scale({scale:g})" if scale != 1 else "")
    return (f'<g class="pad" transform="{tr}"><circle r="17"/><path d="M-5-1V-4a5 5 0 0 1 10 0V-1"/>'
            '<rect x="-8" y="-2" width="16" height="11" rx="2"/></g>')


ENDS = {"stop": _cross, "lock": _lock}  # kinds that do not get through


def _rows(layout, start, rows):
    return [(start[0], start[1], *r) for r in rows] if layout == "fan" else rows


def wide(name, lang):
    """(viewBox height, content) of the desktop layout, 1000 units wide."""
    layout, start, router_sub, rows = DIAGRAMS[name][lang]
    # The full checkbox label needs more room before the router.
    gap, top, router, last = (130, 132, 365, 670) if name in SCOPES else (115, 78, 300, 720)
    ys = [top + i * gap for i in range(len(rows))]
    mid = (ys[0] + ys[-1]) / 2
    lines, marks = "", ""
    text = _text(27, 36, SCOPES[name][lang], "name") if name in SCOPES else ""
    for i, (s, s_sub, stations, end, end_sub, kind) in enumerate(_rows(layout, start, rows)):
        y = ys[i]
        xs = [565] if len(stations) == 1 else [470, 620]
        stop_x = next((xs[k] for k, st in enumerate(stations) if st and st.startswith("x:")), None)
        to = (stop_x or router) if kind in ENDS else last
        if layout == "fan":
            bend = 330 + abs(y - mid)
            lines += f'<path class="line {kind}" d="M300 {mid}H330L{bend} {y}H{to}"/>'
        else:
            lines += f'<path class="line {kind}" d="M40 {y}H{to}"/>'
            marks += f'<circle class="dot {kind}" cx="40" cy="{y}" r="13"/>'
            text += _text(27, y - 26, s, "name") + _text(27, y + 34, s_sub, "sub")
        for x, st in zip(xs, stations):
            if st is None:
                continue
            label = st.removeprefix("x:")
            marks += f'<rect class="hub" x="{x - 29}" y="{y - 17}" width="58" height="34" rx="17"/>'
            if st != label:
                marks += _cross(x, y)
            text += _text(x, y - 32, label, "name mid")
        if kind not in ENDS:
            marks += f'<circle class="dot {kind}" cx="{last}" cy="{y}" r="13"/>'
        two = bool(end_sub)
        at = router + 38 if kind in ENDS and not stop_x else last + 32
        text += _text(at, y - 4 if two else y + 7, end, "name") + _text(at, y + (23 if name in SCOPES else 18), end_sub, "sub")
        if at == last + 32 and (len(end) > 22 or len(end_sub) > 29):
            raise ValueError(f"{name} {lang}: label too long: {end} / {end_sub}")
    if layout == "fan":
        lines = f'<path class="line trunk" d="M40 {mid}H300"/>' + lines
        marks += f'<circle class="dot start" cx="40" cy="{mid}" r="13"/>'
        text += _text(27, mid - 30, start[0], "name") + _text(27, mid + 40, start[1], "sub")
        r1, r2 = mid - 40, mid + 40
    else:
        r1, r2 = ys[0] - 26, ys[-1] + 26
    hub = f'<rect class="hub" x="{router - 20}" y="{r1}" width="40" height="{r2 - r1}" rx="20"/>'
    crosses = "".join(ENDS[r[5]](router, ys[i]) for i, r in enumerate(_rows(layout, start, rows))
                      if r[5] in ENDS and not any(st and st.startswith("x:") for st in r[2]))
    text += _text(router, r1 - 17, ROUTER[lang], "name mid") + _text(router, r2 + 34, router_sub, "sub mid")
    if name in SCOPES:
        text = f'<g class="outage">{text}</g>'
    return ys[-1] + 78, lines + hub + marks + crosses + text


def _narrow_pair(x, cy, title, sub=""):
    if sub:
        return (_text(x, cy - 2, title, "name", compact=True)
                + _text(x, cy + 16, sub, "sub", compact=True))
    return _text(x, cy + 5, title, "name", compact=True)


def _narrow_stop(x, cy, hub_label, end, end_sub):
    if not end:
        return _text(x, cy + 5, hub_label, "station", compact=True)
    if end_sub:
        return (_text(x, cy - 12, hub_label, "sub", compact=True)
                + _text(x, cy + 6, end, "name", compact=True)
                + _text(x, cy + 24, end_sub, "sub", compact=True))
    return (_text(x, cy - 2, hub_label, "sub", compact=True)
            + _text(x, cy + 16, end, "name", compact=True))


def _narrow_router_label(x, cy, lang, router_sub):
    if router_sub:
        return (f'<text class="station" x="{x:g}" y="{cy + 5:g}">{escape(ROUTER[lang])}'
                f'<tspan class="sub"> · {escape(router_sub)}</tspan></text>')
    return _text(x, cy + 5, ROUTER[lang], "station", compact=True)


def narrow(name, lang):
    """The phone layout, 312 units wide: vertical transit map preserving all labels and stations."""
    layout, start, router_sub, rows = DIAGRAMS[name][lang]
    lines, marks, text = "", "", ""
    pill_w, pill_h, pill_r = 36, 24, 12
    dot_r = 8.5

    if layout == "fan":
        n = len(rows)
        step = 18 if n == 2 else 16
        left_rail = 24 if n == 2 else 22
        rails = [left_rail + (n - 1 - i) * step for i in range(n)]
        cx = (rails[0] + rails[-1]) / 2
        rw = (rails[0] - rails[-1]) + 24
        bx = rails[0] + (30 if n == 2 else 26)
        rx_text = cx + rw / 2 + 12
        tx = bx + 28

        y_start = 28
        y_router = 88
        lines += f'<path class="line trunk" d="M{cx:g} {y_start:g}V{y_router:g}"/>'
        marks += f'<circle class="dot start" cx="{cx:g}" cy="{y_start:g}" r="{dot_r:g}"/>'
        text += _narrow_pair(rx_text, y_start, start[0], start[1])
        text += _narrow_pair(rx_text, y_router, ROUTER[lang], router_sub)

        y = y_router + 62
        y_bottom = y_router + 24
        for i, (_, _, stations, end, end_sub, kind) in enumerate(_rows(layout, start, rows)):
            rail_x = rails[i]
            dx = bx - rail_x
            sts = [st for st in stations if st is not None]
            if kind in ENDS and not any(st.startswith("x:") for st in sts):
                raise ValueError(f"{name} {lang}: fan {kind} row must stop at an x: station")
            if sts:
                stem = 8
                # Keep the single 45-degree bend cleanly below the router pill and prior branch
                y0 = max(y, y_bottom + 38, y_router + 18 + dx + stem)
                cur_y = y0
                stopped = False
                for k, st in enumerate(sts):
                    if k > 0:
                        cur_y += 46
                    label = st.removeprefix("x:")
                    marks += (f'<rect class="hub" x="{bx - pill_w / 2:g}" y="{cur_y - pill_h / 2:g}" '
                              f'width="{pill_w}" height="{pill_h}" rx="{pill_r}"/>')
                    if st != label:
                        marks += ENDS[kind](bx, cur_y, scale=0.7)
                        text += _narrow_stop(tx, cur_y, label, end, end_sub)
                        y_bottom = cur_y + (28 if end_sub else 20 if end else 16)
                        stopped = True
                        break
                    text += _text(tx, cur_y + 5, label, "station", compact=True)
                if not stopped and kind not in ENDS:
                    cur_y += 48
                    marks += f'<circle class="dot {kind}" cx="{bx:g}" cy="{cur_y:g}" r="{dot_r:g}"/>'
                    text += _narrow_pair(tx, cur_y, end, end_sub)
                    y_bottom = cur_y + (22 if end_sub else 16)
                turn_y = y0 - stem
                lines += f'<path class="line {kind}" d="M{rail_x:g} {y_router:g}V{turn_y - dx:g}L{bx:g} {turn_y:g}V{cur_y:g}"/>'
            else:
                y_end = y if i == 0 else max(y, y_bottom + 38)
                c = 12
                lines += (f'<path class="line {kind}" d="M{rail_x:g} {y_router:g}'
                          f'V{y_end - c:g}L{rail_x + c:g} {y_end:g}H{bx:g}"/>')
                marks += f'<circle class="dot {kind}" cx="{bx:g}" cy="{y_end:g}" r="{dot_r:g}"/>'
                text += _narrow_pair(tx, y_end, end, end_sub)
                y_bottom = y_end + (22 if end_sub else 16)
            y = y_bottom + 36

        hub = (f'<rect class="hub" x="{cx - rw / 2:g}" y="{y_router - 13:g}" '
               f'width="{rw:g}" height="26" rx="13"/>')
        return y_bottom + 16, lines + hub + marks + text

    # layout == "lanes": each row is an independent vertical scenario
    x, tx = 34, 66
    y = 28
    if name in SCOPES:
        scope_label, scope_val = SCOPES[name][lang].split(": ", 1)
        text += _text(14, 24, f"{scope_label}:", "sub", compact=True)
        text += _text(14, 44, scope_val, "name", compact=True)
        text += _text(14, 63, "Прокси на роутере остановлен" if lang == "ru" else "The router’s proxy has stopped", "sub", compact=True)
        lines += '<line class="sep" x1="14" y1="77" x2="298" y2="77"/>'
        y = 105

    r_sub = "" if name in SCOPES else router_sub
    y_bottom = y
    for i, (s, s_sub, stations, end, end_sub, kind) in enumerate(rows):
        if i > 0:
            y_sep = y_bottom + 18
            lines += f'<line class="sep" x1="14" y1="{y_sep:g}" x2="298" y2="{y_sep:g}"/>'
            y = y_sep + 28
        y_start = y
        marks += f'<circle class="dot {kind}" cx="{x}" cy="{y_start:g}" r="{dot_r:g}"/>'
        text += _narrow_pair(tx, y_start, s, s_sub)

        sts = [st for st in stations if st is not None]
        stop_at_station = any(st.startswith("x:") for st in sts)
        stop_at_router = kind in ENDS and not stop_at_station
        lane_r_sub = "" if kind == "leak" else r_sub
        lane_r_full = f"{ROUTER[lang]} · {lane_r_sub}" if lane_r_sub else ROUTER[lang]
        extra = 6 if (stop_at_router and end and end_sub) else 0
        y_router = y_start + (56 if s_sub else 46) + extra
        marks += (f'<rect class="hub" x="{x - pill_w / 2:g}" y="{y_router - pill_h / 2:g}" '
                  f'width="{pill_w}" height="{pill_h}" rx="{pill_r}"/>')

        if stop_at_router:
            lines += f'<path class="line {kind}" d="M{x} {y_start:g}V{y_router:g}"/>'
            marks += ENDS[kind](x, y_router, scale=0.7)
            text += _narrow_stop(tx, y_router, lane_r_full, end, end_sub)
            y_bottom = y_router + (28 if end_sub else 20)
            continue

        text += _narrow_router_label(tx, y_router, lang, lane_r_sub)
        cur_y = y_router
        stopped = False
        for st in sts:
            label = st.removeprefix("x:")
            cur_y += 52 if (st != label and end and end_sub) else 46
            marks += (f'<rect class="hub" x="{x - pill_w / 2:g}" y="{cur_y - pill_h / 2:g}" '
                      f'width="{pill_w}" height="{pill_h}" rx="{pill_r}"/>')
            if st != label:
                marks += ENDS[kind](x, cur_y, scale=0.7)
                text += _narrow_stop(tx, cur_y, label, end, end_sub)
                y_bottom = cur_y + (28 if end_sub else 20 if end else 16)
                stopped = True
                break
            text += _text(tx, cur_y + 5, label, "station", compact=True)

        if not stopped and kind not in ENDS:
            cur_y += 48
            marks += f'<circle class="dot {kind}" cx="{x}" cy="{cur_y:g}" r="{dot_r:g}"/>'
            text += _narrow_pair(tx, cur_y, end, end_sub)
            y_bottom = cur_y + (22 if end_sub else 16)

        lines += f'<path class="line {kind}" d="M{x} {y_start:g}V{cur_y:g}"/>'

    return y_bottom + 16, lines + marks + text


def svg_file(name, lang):
    height, content = wide(name, lang)
    style = STYLE + (".outage text{font-size:22px}.outage .name{font-size:25px}" if name in SCOPES else "")
    return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1000 {height:g}" width="1000" height="{height:g}">'
            f'<style>{style}</style><rect class="bg" width="1000" height="{height:g}" rx="20"/>{content}</svg>\n')


def inline(name, lang, label):
    """Both layouts for the website, coloured by its stylesheet."""
    h, wide_content = wide(name, lang)
    n, narrow_content = narrow(name, lang)
    return (f'<figure class="diagram" role="img" aria-label="{escape(label)}">'
            f'<svg class="wide" viewBox="0 0 1000 {h:g}" aria-hidden="true">{wide_content}</svg>'
            f'<svg class="narrow" viewBox="0 0 312 {n:g}" aria-hidden="true">{narrow_content}</svg></figure>')


if __name__ == "__main__":
    for diagram, langs in DIAGRAMS.items():
        for code in langs:
            (OUT / code).mkdir(parents=True, exist_ok=True)
            (OUT / code / f"{diagram}.svg").write_text(svg_file(diagram, code), encoding="utf-8")
