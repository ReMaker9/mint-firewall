"""Paginated socket table with a common time scale for all observed lifetimes."""

import time

from monitoring import display
from widgets import (
    Gtk,
    box,
    button,
    cells,
    choices,
    clear,
    column,
    info,
    label,
    listbox,
    named,
    process_icon,
    process_icon_name,
    scroll,
)

WIDTHS = [-132, 68, 73, 86, -135, 74, 96, -120]
PAGE = 80
ROW_HEIGHT = 44  # .item min-height plus its border


def clock(t):
    return time.strftime("%H:%M:%S", time.localtime(t))


def span(t):
    s = max(0, int(t))
    return f"{s // 3600:02}:{s // 60 % 60:02}:{s % 60:02}"


class SocketRow(Gtk.ListBoxRow):
    """Keep the row in place, creating its cells when it approaches the viewport."""

    def __init__(self, history):
        super().__init__()
        self.history = history
        self.set_size_request(-1, ROW_HEIGHT)
        self.data = None
        self.signature = None

    def build_cells(self):
        self.image = Gtk.Image(pixel_size=22)
        self.process = named("", self.image)
        self.fields = [label("", grow=True) for _ in range(6)]
        self.chart = Gtk.DrawingArea(hexpand=True)
        self.chart.set_draw_func(self.timeline)
        self.set_child(cells([self.process, *self.fields, self.chart], WIDTHS))
        self.geometry = None
        self.color = None
        self.values = ("",) * len(self.fields)
        self.chart_width = 0

    def render(self):
        if self.signature is None:
            self.build_cells()
        r = self.data
        signature = (r.serial, r.end, r.name, r.pid, r.state)
        if signature != self.signature:
            if self.signature is None or self.signature[2] != r.name:
                self.image.set_from_icon_name(process_icon_name(r.name))
                self.process.get_last_child().set_label(r.name)
            self.signature = signature
            way = {"Eingehend": "↙ ", "Ausgehend": "↗ ", "—": ""}[r.direction]
            values = (
                r.pid or "—",
                r.proto,
                r.port,
                way + (r.remote if r.peer else "—"),
                r.peer or "—",
                "● " + r.status,
            )
            for cell, old, value in zip(self.fields, self.values, values):
                if old != value:
                    cell.set_label(str(value))
            self.values = values
            color = "muted" if r.end else "blue" if r.state == "LISTEN" else "mint"
            if self.color != color:
                if self.color:
                    self.fields[-1].remove_css_class(self.color)
                self.fields[-1].add_css_class(color)
                self.color = color
            self.geometry = None
        # The scale changes each second, but most bars stay on the same pixels.
        positions = self.positions(self.chart_width)
        if self.geometry != positions:
            self.geometry = positions
            self.chart.queue_draw()

    def positions(self, width):
        start, now = self.history.start, self.history.now
        scale = max(0, width - 6) / max(0.01, now - start)
        return (
            round((self.data.first - start) * scale) + 2,
            round(((self.data.end or now) - start) * scale) + 2,
        )

    def timeline(self, area, ctx, width, height):
        r = self.data
        ctx.set_source_rgb(0.25, 0.28, 0.31)
        for i in range(5):
            ctx.rectangle((width - 6) * i / 4 + 2, 0, 1, height)
        ctx.fill()
        self.chart_width = width
        self.geometry = left, right = self.positions(width)
        color = (
            (0.52, 0.57, 0.64)
            if r.end
            else (0.50, 0.73, 1)
            if r.state == "LISTEN"
            else (0.47, 0.88, 0.69)
        )
        ctx.set_source_rgb(*color)
        ctx.set_line_width(5)
        ctx.set_line_cap(1)
        ctx.move_to(left, height / 2)
        ctx.line_to(max(left + 0.2, right), height / 2)
        ctx.stroke()


class Activity:
    def __init__(self, w):
        self.w = w
        self.history = w.history
        self.view = column(grow=True)
        self.selected = None
        self.page = 0
        self.mode = 0
        self.pid = self.local = self.peer = None
        self.rows = []
        self.pool = []
        self.details_key = None
        self.controls_key = None
        self.tabs = choices(["Seit Start", "Aktuell", "Beendet"], 0, self.switch)
        self.view.append(
            box(
                label("Portnutzung", "title"),
                label("Seit " + clock(self.history.start), "muted", True),
                self.tabs,
                gap=15,
                style="toolbar",
            )
        )
        self.query = ""
        self.search = Gtk.SearchEntry(placeholder_text="Anwendung suchen …", hexpand=True)
        self.search.set_search_delay(120)
        self.search.connect("search-changed", self.search_changed)
        self.search.connect("stop-search", lambda entry: entry.set_text(""))
        self.proc_btn = button(
            "Alle Prozesse", lambda: self.picker(True), "", "system-run-symbolic"
        )
        self.port_btn = button(
            "Alle Ports", lambda: self.picker(False), "", "network-wired-symbolic"
        )
        self.clear_btn = button("Filter aufheben", self.reset, "mint")
        self.view.append(
            box(
                self.search,
                self.proc_btn,
                self.port_btn,
                self.clear_btn,
                label("↙ Eingehend", "blue"),
                label("↗ Ausgehend", "purple"),
                style="filters",
                gap=10,
            )
        )
        self.now = label("", "small", True, 1)
        self.view.append(
            cells(
                [
                    "Prozess",
                    "PID",
                    "Protokoll",
                    "Port lokal",
                    "Gegenstelle",
                    "Port fern",
                    "Status",
                    box(label(clock(self.history.start), "small"), self.now, gap=4),
                ],
                WIDTHS,
                True,
            )
        )
        self.table = listbox(self.choose)
        self.table.set_placeholder(
            label("Keine passenden Einträge seit dem Start.", "muted placeholder", True, 0.5)
        )
        self.scroll = scroll(self.table)
        self.adjustment = self.scroll.get_vadjustment()
        self.adjustment.connect("changed", self.render_viewport)
        self.adjustment.connect("value-changed", self.render_viewport)
        self.view.append(self.scroll)
        self.count = label("", "small", True)
        self.back = button("‹", lambda: self.move(-1))
        self.forward = button("›", lambda: self.move(1))
        self.view.append(box(self.count, self.back, self.forward, style="paging", gap=6))
        self.bottom = column(style="details", gap=12)
        self.view.append(self.bottom)

    def switch(self, i):
        self.mode = i
        self.move(0)

    def move(self, delta):
        self.page = self.page + delta if delta else 0
        self.scroll.get_vadjustment().set_value(0)
        self.refresh()

    def search_changed(self, entry):
        query = entry.get_text().strip()
        if query != self.query:
            self.query = query
            self.move(0)

    def reset(self):
        self.pid = self.local = self.peer = None
        self.query = ""
        self.search.set_text("")
        self.tabs.buttons[0].emit("clicked")

    def picker(self, proc):
        dialog = Gtk.Window(
            title="Nach Prozess filtern" if proc else "Nach Port filtern",
            transient_for=self.w,
            modal=True,
            default_width=480,
            default_height=520,
        )
        search = Gtk.SearchEntry(placeholder_text="Name oder PID" if proc else "Portnummer")
        listing = Gtk.ListBox(selection_mode=Gtk.SelectionMode.NONE)

        def select(item):
            if proc:
                self.pid = item
            else:
                self.local, self.peer = item
            dialog.destroy()
            self.move(0)

        if proc:
            items = sorted({(r.name, r.pid) for r in self.history.entries})
            data = [("Alle Prozesse", None)] + [
                (f"{n}   ·   PID {pid or '?'}", pid) for n, pid in items
            ]
        else:
            data = [("Alle Ports", (None, None))]
            data.extend(
                (f"Lokaler Port   {p}", (p, None))
                for p in sorted({r.port for r in self.history.entries})
            )
            data.extend(
                (f"Gegenstelle   {p}", (None, p))
                for p in sorted({r.peer for r in self.history.entries if r.peer})
            )

        def update(*_):
            clear(listing)
            query = search.get_text().lower()
            count = 0
            for text, key in data:
                if query in text.lower():
                    listing.append(button(text, lambda k=key: select(k), "option"))
                    count += 1
                if count == 150:
                    listing.append(label("Weitere Treffer über die Suche eingrenzen.", "small"))
                    break

        search.connect("search-changed", update)
        update()
        dialog.set_child(
            column(
                search, scroll(listing), button("Abbrechen", dialog.close), style="editor", gap=10
            )
        )
        dialog.present()

    def refresh(self):
        hist = self.history
        counts, self.page, visible = hist.page(
            self.mode, self.page, PAGE, self.pid, self.local, self.peer, self.query
        )
        total = counts[self.mode]
        self.now.set_label(clock(hist.now))
        controls = (self.page, self.mode, counts, self.pid, self.local, self.peer, self.query)
        if self.controls_key != controls:
            self.controls_key = controls
            self.update_controls(counts, total, len(visible))

        # Keep the widgets in their slots when new connections arrive at the top.
        # Data and selection cover the whole page, even for keyboard navigation.
        while len(self.rows) > len(visible):
            row = self.rows.pop()
            if row.is_selected():
                self.table.unselect_row(row)
            self.table.remove(row)
            self.pool.append(row)
        selected = None
        for index, entry in enumerate(visible):
            if index == len(self.rows):
                row = self.pool.pop() if self.pool else SocketRow(hist)
                row.data = entry
                self.rows.append(row)
                self.table.append(row)
            else:
                row = self.rows[index]
                row.data = entry
            if entry is self.selected:
                selected = row

        self.render_viewport()
        self.bottom.set_visible(bool(visible))
        if visible:
            row = selected or self.rows[0]
            if self.table.get_selected_row() != row:
                self.table.select_row(row)
            else:
                self.choose(row)
        else:
            self.selected = None

    def render_viewport(self, *_):
        # Include two buffer rows on each side for smooth scrolling. Before
        # first allocation the adjustment has no size, so use a window estimate.
        top = self.adjustment.get_value()
        height = self.adjustment.get_page_size() or 12 * ROW_HEIGHT
        # Use GTK's allocated positions when font scaling increases row heights.
        at_top = self.table.get_row_at_y(int(top))
        first = max(0, (at_top.get_index() if at_top else int(top // ROW_HEIGHT)) - 2)
        stop = first + int(height // ROW_HEIGHT) + 6
        for row in self.rows[first:stop]:
            row.render()

    def update_controls(self, counts, total, shown):
        for b, name, n in zip(self.tabs.buttons, ["Seit Start", "Aktuell", "Beendet"], counts):
            value = f"{name}   {n}"
            if value != b.get_label():
                b.set_label(value)
        self.proc_btn.get_child().get_last_child().set_label(
            "Alle Prozesse" if self.pid is None else f"PID {self.pid or '?'}"
        )
        self.port_btn.get_child().get_last_child().set_label(
            "Lokal · " + str(self.local)
            if self.local
            else "Gegenstelle · " + str(self.peer)
            if self.peer
            else "Alle Ports"
        )
        self.clear_btn.set_visible(
            self.pid is not None or bool(self.local or self.peer or self.query)
        )
        start = self.page * PAGE
        self.count.set_label(
            f"{start + 1 if total else 0}–{start + shown} von {total}    ·    Richtung bei TCP geschätzt    ·    Verlauf nur für diese Sitzung"
        )
        self.back.set_sensitive(start > 0)
        self.forward.set_sensitive(start + PAGE < total)

    def choose(self, row):
        r = self.selected = row.data
        key = (r.serial, r.name, r.pid, r.state, r.end)
        if key == self.details_key:
            if not r.end:
                self.duration.set_label(span(r.last - r.first))
                self.last.set_label(clock(r.last))
            return
        self.details_key = key
        clear(self.bottom)

        def narrow(proc):
            if proc:
                self.pid = r.pid
            else:
                self.local, self.peer = r.port, None
            self.move(0)

        self.bottom.append(
            box(
                process_icon(r.name, 28),
                label(r.name, "headline", True),
                label("PID " + str(r.pid or "—"), "muted"),
                label(r.state, "small"),
                button("Nur dieser Prozess", lambda: narrow(True)),
                button(f"Nur lokaler Port {r.port}", lambda: narrow(False)),
                gap=10,
            )
        )
        last = r.end or r.last
        values = info(
            [
                ("Lokale Adresse", display(r.local, r.port)),
                ("Gegenstelle", display(r.remote, r.peer)),
                ("Zuerst erfasst", clock(r.first)),
                ("Beendet um" if r.end else "Zuletzt erfasst", clock(last)),
                ("Beobachtete Dauer", span(last - r.first)),
            ]
        )
        self.bottom.append(values)
        self.duration = values.get_last_child().get_last_child()
        self.last = values.get_last_child().get_prev_sibling().get_last_child()
