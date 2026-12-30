import json
import socket
import subprocess
from pathlib import Path

import psutil

import backend
from widgets import (
    Gtk,
    Pango,
    addrow,
    box,
    button,
    cells,
    choices,
    clear,
    column,
    confirm,
    css,
    icon,
    info,
    label,
    listbox,
    named,
    notice,
    process_icon,
    scroll,
)

TITLE = ["Alle Regeln", "Prozessregeln", "Portregeln"]
ACTIONS = ["Erlauben", "Verweigern"]
DIRECTIONS = ["Eingehend", "Ausgehend"]
WIDTHS = [-150, 123, 80, 100, -130, 133, 66]


def rule_name(r):
    if r["kind"] == "process":
        return r["name"]
    try:
        return socket.getservbyport(r["port"], "tcp" if r["proto"] == "any" else r["proto"]).upper()
    except (OSError, OverflowError):
        return "Port " + str(r["port"])


def network():
    try:
        data = json.loads(
            subprocess.check_output(
                ["/usr/sbin/ip", "-j", "-4", "route", "show", "scope", "link"], timeout=3
            )
        )
        return next(
            r["dst"] for r in data if r.get("dst") and "/" in r["dst"] and r.get("dev") != "lo"
        )
    except (OSError, ValueError, StopIteration, subprocess.SubprocessError):
        return ""


class Editor(Gtk.Window):
    def __init__(self, window, old=None):
        super().__init__(
            transient_for=window,
            modal=True,
            destroy_with_parent=True,
            title="Regel bearbeiten" if old else "Regel hinzufügen",
            default_width=950,
            default_height=595,
        )
        self.window = window
        self.old = old or {}
        self.current = self.old.get("kind", "process" if window.page == 1 else "port")
        self.values = {
            k: self.old.get(k, v)
            for k, v in dict(action="allow", direction="in", proto="tcp").items()
        }
        self.proc = None
        self.lan = network()
        body = column(gap=18, style="editor")
        switch = choices(["Port", "Prozess"], int(self.current == "process"), self.kind)
        switch.set_sensitive(not old)
        body.append(box(label(self.get_title(), "title", True), switch))
        panes = box(gap=16)
        panes.set_vexpand(True)
        body.append(panes)
        self.left = column(gap=10, style="panel")
        self.left.set_size_request(365, -1)
        panes.append(self.left)
        right = column(gap=12, style="panel", grow=True)
        panes.append(right)

        def select(title, items, key, values):
            right.append(label(title, "strong"))
            choice = choices(
                items, values.index(self.values[key]), lambda i: self.update(key, values[i])
            )
            right.append(choice)
            return choice

        select("Aktion", ACTIONS, "action", ["allow", "deny"])
        self.direction = select("Richtung", DIRECTIONS, "direction", ["in", "out"])
        self.protocol = select(
            "Protokoll", ["TCP", "UDP", "TCP + UDP"], "proto", ["tcp", "udp", "any"]
        )
        self.peer = Gtk.Entry(placeholder_text="IP-Adresse oder Netz, z. B. 192.168.1.0/24")
        right.append(label("Gegenstelle", "strong"))
        peer = self.old.get("peer", "any")
        self.peer.set_text("" if peer == "any" else peer)
        right.append(
            box(
                button("Überall", lambda: self.peer.set_text("")),
                button("Heimnetz", self.fill_lan),
                button("Einzelgerät", self.device),
                gap=6,
            )
        )
        right.append(self.peer)
        right.append(
            label(
                "Leer bedeutet alle Adressen. Eingehend ist die Gegenstelle die Quelle, ausgehend das Ziel.",
                "small",
                True,
                wrap=True,
            )
        )
        self.peer.connect("changed", lambda *_: self.preview())
        self.summary = label("", "mint", True)
        body.append(
            box(
                self.summary,
                button("Abbrechen", self.close),
                button("Speichern" if old else "Hinzufügen", self.submit, "primary"),
                gap=12,
            )
        )
        self.set_child(scroll(body, 420))
        self.kind(int(self.current == "process"))

    def update(self, k, v):
        self.values[k] = v
        self.preview()

    def fill_lan(self):
        if self.lan:
            self.peer.set_text(self.lan)
        else:
            notice(self, "Kein lokales IPv4-Netz erkannt. Bitte das Netz direkt eingeben.")

    def device(self):
        self.peer.set_text("")
        self.peer.grab_focus()
        self.peer.set_placeholder_text("IPv4- oder IPv6-Adresse eingeben")

    def kind(self, index):
        self.current = ["port", "process"][index]
        clear(self.left)
        self.direction.set_visible(not index)
        self.direction.get_prev_sibling().set_label("Richtung · Ausgehend" if index else "Richtung")
        self.protocol.set_visible(not index)
        self.protocol.get_prev_sibling().set_label(
            "Protokoll · Alle Ports" if index else "Protokoll"
        )
        if index:
            self.left.append(label("Laufende Prozesse", "headline"))
            self.search = Gtk.SearchEntry(placeholder_text="Name oder PID suchen")
            self.left.append(self.search)
            self.procs = listbox(self.selected)
            self.left.append(scroll(self.procs, 145))
            self.group = label("Prozess wählen", "small", True, wrap=True)
            self.group.set_wrap_mode(Pango.WrapMode.WORD_CHAR)
            self.left.append(self.group)
            self.proc = None
            self.reload()
            self.search.connect("search-changed", lambda *_: self.reload())
            self.left.append(button("Prozesse aktualisieren", self.reload))
        else:
            self.left.append(label("Zielport", "headline"))
            self.port = Gtk.Entry(
                placeholder_text="1 bis 65535", input_purpose=Gtk.InputPurpose.DIGITS
            )
            self.port.set_text(str(self.old.get("port", "")))
            self.port.connect("changed", lambda *_: self.preview())
            self.left.append(self.port)
            grid = Gtk.Grid(column_spacing=6, row_spacing=6, column_homogeneous=True)
            for i, n in enumerate("123456789"):
                grid.attach(button(n, lambda n=n: self.digit(n)), i % 3, i // 3, 1, 1)
            grid.attach(button("Leeren", lambda: self.port.set_text("")), 0, 3, 1, 1)
            grid.attach(button("0", lambda: self.digit("0")), 1, 3, 1, 1)
            grid.attach(
                button("⌫", lambda: self.port.set_text(self.port.get_text()[:-1])), 2, 3, 1, 1
            )
            self.left.append(grid)
            for group in [
                [("SSH", 22), ("HTTP", 80), ("HTTPS", 443)],
                [("DNS", 53), ("Webserver", 8080)],
            ]:
                self.left.append(
                    box(
                        *(
                            button(f"{n} {v}", lambda v=v: self.port.set_text(str(v)))
                            for n, v in group
                        ),
                        gap=6,
                    )
                )
            self.left.append(
                label(
                    "UFW speichert die Regel dauerhaft. Neue Regeln stehen vor älteren Benutzerregeln.",
                    "small",
                    True,
                    wrap=True,
                )
            )
        self.preview()

    def digit(self, n):
        self.port.set_text((self.port.get_text() + n)[:5])

    def reload(self):
        clear(self.procs)
        self.proc = None
        self.group.set_label("Prozess wählen")
        query = self.search.get_text().casefold()
        for p in sorted(
            psutil.process_iter(["name", "pid"]), key=lambda p: (p.info["name"] or "").lower()
        ):
            name = p.info["name"] or "?"
            if query not in (name + " " + str(p.pid)).casefold():
                continue
            row = addrow(
                self.procs,
                box(
                    named(name, process_icon(name, 21)),
                    label("PID " + str(p.pid), "small"),
                    gap=12,
                    style="option",
                ),
                p.pid,
            )
            if (
                self.old.get("pid") == p.pid
                and self.old.get("boot")
                == Path("/proc/sys/kernel/random/boot_id").read_text().strip()
            ):
                try:
                    if backend.process(p.pid)["start"] == self.old.get("start"):
                        self.procs.select_row(row)
                except (OSError, ValueError):
                    pass
        self.preview()

    def selected(self, row):
        try:
            self.proc = backend.process(row.data)
            self.group.set_label(
                "Gesamte cgroup einschließlich Untergruppen: " + self.proc["group"]
            )
        except (OSError, ValueError) as e:
            self.proc = None
            self.group.set_label(str(e))
        self.preview()

    def preview(self):
        v = self.values
        item = (
            (self.proc or {}).get("name", "Prozess wählen")
            if self.current == "process"
            else (
                (self.port.get_text() or "Port")
                + " / "
                + ("TCP + UDP" if v["proto"] == "any" else v["proto"].upper())
            )
        )
        self.summary.set_label(
            "  ·  ".join(
                [
                    "Erlauben" if v["action"] == "allow" else "Verweigern",
                    "Ausgehend"
                    if self.current == "process" or v["direction"] == "out"
                    else "Eingehend",
                    item,
                    self.peer.get_text() or "Alle Adressen",
                ]
            )
        )

    def submit(self):
        try:
            data = dict(self.values, kind=self.current, peer=self.peer.get_text())
            if self.current == "port":
                entered = self.port.get_text().strip()
                if not entered.isdecimal() or len(entered) > 5:
                    raise ValueError("Bitte eine Portnummer von 1 bis 65535 eingeben.")
                data["port"] = int(entered)
            else:
                if not self.proc:
                    raise ValueError("Bitte einen laufenden Prozess mit eigener cgroup wählen.")
                data.update(self.proc)
            r = backend.validate(data)
        except (ValueError, OSError) as exc:
            notice(self, exc)
            return

        def apply():
            self.window.modify("save", self.old, rule=r)
            self.destroy()

        if self.current == "process":
            confirm(
                self,
                "Regel für die ganze Prozessgruppe anwenden?",
                self.summary.get_text()
                + "\n\n"
                + r["group"]
                + "\n\nDie Regel greift vor UFW für ausgehende Pakete aller Prozesse dieser Gruppe und ihrer Untergruppen, solange diese Gruppe besteht.",
                "Übernehmen",
                apply,
            )
        else:
            confirm(
                self,
                "Portregel speichern?",
                self.summary.get_text()
                + "\n\n"
                + (
                    "Die Regel wird in UFW eingetragen."
                    if self.window.active
                    else "UFW ist aus. Die Regel wirkt erst nach der Aktivierung."
                ),
                "Übernehmen",
                apply,
            )


class Rules:
    def __init__(self, window):
        self.w = window
        self.filter = 0
        self.selected = ""
        self.view = column(grow=True)
        self.title = label("", "title", True)
        self.add = button("Regel hinzufügen", self.editor, "primary", "list-add-symbolic")
        self.filters = choices(["Alle", "Erlaubt", "Verweigert"], 0, self.filter_changed)
        self.view.append(box(self.title, self.filters, self.add, gap=16, style="toolbar"))
        self.banner = box(gap=10, style="banner")
        self.view.append(self.banner)
        self.head = cells(
            ["Name", "Richtung", "Port", "Protokoll", "Gegenstelle", "Aktion", "Aktiv"],
            WIDTHS,
            True,
        )
        self.view.append(self.head)
        self.locked = column(
            css(icon("changes-prevent-symbolic", 45), "mint"),
            label("Firewall-Regeln verwalten", "headline", True, 0.5),
            label(
                "Zum Laden und Ändern der Regeln ist eine Administratorfreigabe erforderlich.",
                "muted",
                True,
                0.5,
                True,
            ),
            gap=15,
        )
        unlock = button("Verwaltung entsperren", window.unlock, "primary", "changes-allow-symbolic")
        unlock.set_halign(Gtk.Align.CENTER)
        self.locked.append(unlock)
        self.locked.append(
            label("Portnutzung und Isolation sind bereits verfügbar.", "small", True, 0.5)
        )
        self.locked.set_valign(Gtk.Align.CENTER)
        self.locked.set_vexpand(True)
        self.view.append(self.locked)
        self.table = listbox(self.details)
        self.placeholder = label("", "muted placeholder", True, 0.5, True)
        self.table.set_placeholder(self.placeholder)
        self.list_scroll = scroll(self.table)
        self.view.append(self.list_scroll)
        self.bottom = column(gap=14, style="details")
        self.view.append(self.bottom)

    def filter_changed(self, i):
        self.filter = i
        self.refresh()

    def editor(self):
        Editor(self.w).present()

    def external(self):
        dialog = Gtk.Window(
            transient_for=self.w,
            modal=True,
            title="Weitere UFW-Regeln",
            default_width=820,
            default_height=450,
        )
        text = Gtk.TextView(editable=False, monospace=True, wrap_mode=Gtk.WrapMode.WORD_CHAR)
        text.get_buffer().set_text("\n".join(self.w.external))
        dialog.set_child(
            column(
                label("Außerhalb des Panels verwaltete Regeln · Nur lesen", "headline"),
                scroll(text),
                button("Schließen", dialog.close),
                gap=12,
                style="editor",
            )
        )
        dialog.present()

    def refresh(self):
        w = self.w
        clear(self.banner)
        clear(self.table)
        clear(self.bottom)
        self.title.set_label(TITLE[w.page])
        unlocked = w.admin.open
        self.locked.set_visible(not unlocked)
        for widget in (self.head, self.list_scroll, self.add, self.filters):
            widget.set_visible(unlocked)
        if unlocked and not w.active:
            self.banner.append(label("UFW ist aus. Nur Prozessregeln wirken sofort.", "gold", True))
            self.banner.append(button("UFW aktivieren", w.enable))
        if w.external:
            self.banner.append(button(f"Weitere UFW-Regeln ({len(w.external)})", self.external))
        self.banner.set_visible(bool(self.banner.get_first_child()))
        self.placeholder.set_label(
            "Keine passenden Regeln."
            if w.rows
            else "Noch keine eigenen Regeln. Klicke auf „Regel hinzufügen“."
        )
        chosen = None
        for r in w.rows:
            if w.page and r["kind"] != ["", "process", "port"][w.page]:
                continue
            if self.filter and r["action"] != ["", "allow", "deny"][self.filter]:
                continue
            proc = r["kind"] == "process"
            allow = r["action"] == "allow"
            incoming = r["direction"] == "in"
            toggle = Gtk.Switch(
                active=r["enabled"], halign=Gtk.Align.START, valign=Gtk.Align.CENTER
            )
            toggle.connect("state-set", self.toggle, r)
            im = (
                process_icon(r["name"]) if proc else css(icon("network-wired-symbolic", 20), "blue")
            )
            if r["issue"]:
                im = css(icon("dialog-warning-symbolic"), "gold")
                im.set_tooltip_text(r["issue"])
            row = addrow(
                self.table,
                cells(
                    [
                        named(rule_name(r), im),
                        label(
                            "↙ Eingehend" if incoming else "↗ Ausgehend",
                            "blue" if incoming else "purple",
                            True,
                        ),
                        r.get("port", "Alle Ports"),
                        ("Alle" if proc else "TCP + UDP")
                        if r["proto"] == "any"
                        else r["proto"].upper(),
                        "Alle Adressen" if r["peer"] == "any" else r["peer"],
                        label(
                            "✓ Erlauben" if allow else "× Verweigern",
                            "mint" if allow else "red",
                            True,
                        ),
                        toggle,
                    ],
                    WIDTHS,
                ),
                r,
            )
            if r["id"] == self.selected or chosen is None:
                chosen = row
        if chosen:
            self.table.select_row(chosen)
        self.bottom.set_visible(chosen is not None)

    def toggle(self, widget, value, r):
        if value != r["enabled"]:
            self.w.modify("toggle", r)
        return True

    def details(self, row):
        r = row.data
        self.selected = r["id"]
        clear(self.bottom)
        proc = r["kind"] == "process"
        a = box(
            label(rule_name(r), "headline", True),
            button("Portnutzung", lambda: self.w.activity_for(r)),
            gap=8,
        )
        if proc:
            a.append(button("Programm isolieren", lambda: self.w.isolate_for(r)))
        a.append(button("Bearbeiten", lambda: Editor(self.w, r).present()))
        a.append(
            button(
                "Löschen",
                lambda: confirm(
                    self.w,
                    "Regel löschen?",
                    rule_name(r)
                    + " · "
                    + r["peer"]
                    + "\nDiese Regel wird aus der Firewall entfernt.",
                    "Löschen",
                    lambda: self.w.modify("delete", r),
                    True,
                ),
                "red",
            )
        )
        self.bottom.append(a)
        if r["issue"]:
            self.bottom.append(label(r["issue"], "gold", True))
        self.bottom.append(
            info(
                [
                    ("Regeltyp", "Prozess" if proc else "Port"),
                    ("Verwaltung", "iptables · cgroup v2" if proc else "UFW"),
                    ("Prozessgruppe", r["group"].split("/")[-1]) if proc else ("Port", r["port"]),
                    ("Prozess-ID", r["pid"])
                    if proc
                    else ("Gegenstelle", r["peer"] if r["peer"] != "any" else "Alle Adressen"),
                ]
            )
        )
