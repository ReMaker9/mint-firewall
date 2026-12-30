"""Mint Firewall · GTK 4 frontend. No root privileges in the GUI."""

import socket
import time
from threading import Thread

from gi.repository import GLib

import backend
import isolation
from activity import Activity
from client import Admin
from monitoring import History, parse
from programs import Programs
from rules import Rules
from widgets import (
    BASE,
    Gdk,
    Gtk,
    box,
    button,
    clear,
    column,
    confirm,
    css,
    icon,
    label,
    notice,
    scroll,
)

NAMES = ["Alle Regeln", "Prozesse", "Ports", "Isolation", "Portnutzung"]
ICONS = [
    "view-list-symbolic",
    "view-grid-symbolic",
    "network-wired-symbolic",
    "security-high-symbolic",
    "utilities-system-monitor-symbolic",
]


def background(fn, done):
    def work():
        try:
            result, error = fn(), None
        except Exception as exc:
            result, error = None, exc
        GLib.idle_add(done, result, error)

    Thread(target=work, daemon=True).start()


class Window(Gtk.ApplicationWindow):
    def __init__(self, app):
        super().__init__(application=app, title="Firewall", default_width=1300, default_height=852)
        self.admin = Admin()
        self.rows = []
        self.external = []
        self.active = None
        self.busy = False
        self.closed = False
        self.page = 0
        self.units = {}
        self.history = History()
        self.reading = self.scanning = self.checking = False
        self.next_check = 0
        self.sample_error = ""
        self.unit_error = ""
        self.connect("close-request", self.on_close)
        bar = Gtk.HeaderBar()
        bar.pack_start(box(icon("mint-firewall", 26), label("Firewall", "brand"), gap=10))
        bar.set_title_widget(label(""))
        self.lock = button("Entsperren", self.unlock, "", "changes-allow-symbolic")
        self.refresh_button = button("Aktualisieren", self.refresh, "", "view-refresh-symbolic")
        bar.pack_end(self.lock)
        bar.pack_end(self.refresh_button)
        self.set_titlebar(bar)
        self.status = label("", "small", True)
        self.message = label("", "small", True, 1)
        self.main = box()
        self.set_child(column(self.main, box(self.status, self.message, style="footer", gap=10)))
        self.build_sidebar()
        self.content = column(grow=True)
        self.main.append(self.content)
        self.activity = Activity(self)
        self.rules = Rules(self)
        self.programs = Programs(self)
        self.go(0)
        self.poll()
        self.scan_instances()
        GLib.timeout_add(1000, self.poll)
        GLib.timeout_add_seconds(4, self.scan_instances)

    def build_sidebar(self):
        image = icon("mint-firewall", 88)
        self.state = label("", "brand", True, 0.5)
        side = column(
            image,
            self.state,
            label(socket.gethostname() + "  ·  Linux Mint", "small", True, 0.5),
            css(Gtk.Separator(), "spacer"),
            gap=6,
            style="sidebar",
        )
        self.nav = []
        for i, (name, symbol) in enumerate(zip(NAMES, ICONS)):
            btn = button("", lambda i=i: self.go(i), "nav")
            count = label("", "small")
            btn.set_child(box(icon(symbol), label(name, "", True), count, gap=11))
            self.nav.append((btn, count))
            side.append(btn)
        side.append(css(Gtk.Separator(), "spacer"))
        side.append(label("Standardrichtlinien", "strong policy"))
        for direction, name in [("INPUT", "↙ Eingehend"), ("OUTPUT", "↗ Ausgehend")]:
            value = backend.config("/etc/default/ufw", "DEFAULT_" + direction + "_POLICY")
            value = {"ACCEPT": "Erlauben", "DROP": "Verweigern", "REJECT": "Ablehnen"}.get(
                value, value
            )
            side.append(
                box(
                    label(name, "small", True),
                    label(value, "small " + ("mint" if value == "Erlauben" else "red")),
                    style="policy",
                )
            )
        sc = scroll(side, 300)
        sc.set_size_request(232, -1)
        self.main.append(sc)

    def update_status(self):
        self.state.set_label(
            ("UFW aktiv" if self.active else "UFW inaktiv")
            if self.active is not None
            else "Verwaltung gesperrt"
        )
        self.lock.set_visible(self.admin.open or self.page >= 3)
        self.lock.get_child().get_last_child().set_label(
            "Sperren" if self.admin.open else "Entsperren"
        )
        self.lock.get_child().get_first_child().set_from_icon_name(
            "changes-prevent-symbolic" if self.admin.open else "changes-allow-symbolic"
        )
        for (btn, count), value in zip(
            self.nav,
            [
                len(self.rows) if self.admin.open else "",
                sum(r["kind"] == "process" for r in self.rows) if self.admin.open else "",
                sum(r["kind"] == "port" for r in self.rows) if self.admin.open else "",
                len(self.units),
                sum(len(group) for group in self.history.current.values()),
            ],
        ):
            count.set_label(str(value))
        text = "UFW / iptables  ·  " + (
            "Entsperrt" if self.admin.open else "Gesperrt · eingeschränkte Prozesszuordnung"
        )
        self.status.set_label(text)
        error = self.sample_error or self.unit_error
        if not self.busy:
            self.message.set_label(
                error
                or "Portnutzung erfasst um "
                + time.strftime("%H:%M:%S", time.localtime(self.history.now))
            )
            if self.message.get_tooltip_text() != (error or None):
                self.message.set_tooltip_text(error or None)

    def go(self, i):
        self.page = i
        for j, (b, _) in enumerate(self.nav):
            (b.add_css_class if j == i else b.remove_css_class)("active")
        view = self.rules if i < 3 else self.programs if i == 3 else self.activity
        if self.content.get_first_child() != view.view:
            clear(self.content)
            self.content.append(view.view)
        if i == 3:
            view.populate()
        view.refresh()
        self.update_status()

    def activity_for(self, r):
        a = self.activity
        a.reset()
        if r["kind"] == "process":
            a.pid = r["pid"]
        elif r["direction"] == "in":
            a.local = r["port"]
        else:
            a.peer = r["port"]
        self.go(4)

    def isolate_for(self, r):
        self.go(3)
        self.programs.from_rule(r)

    def set_rules(self, state):
        self.active = state["active"]
        self.rows = state["rows"]
        self.external = state["external"]
        if state["selected"]:
            self.rules.selected = state["selected"]
            self.rules.filter = 0
            self.rules.filters.buttons[0].emit("clicked")
        if self.page < 3:
            self.rules.refresh()
        self.update_status()

    def clear_rules(self):
        self.set_rules(dict(rows=[], external=[], active=None, selected=""))

    def job(self, fn, done, message):
        if self.busy:
            return
        self.busy = True
        self.main.set_sensitive(False)
        self.lock.set_sensitive(False)
        self.refresh_button.set_sensitive(False)
        self.message.set_label(message)

        def finish(result, error):
            if self.closed:
                return
            self.busy = False
            self.main.set_sensitive(True)
            self.lock.set_sensitive(True)
            self.refresh_button.set_sensitive(True)
            if error:
                if self.page < 3:
                    self.rules.refresh()
                if not self.admin.open:
                    self.clear_rules()
                else:
                    self.next_check = 0
                notice(self, error)
            else:
                done(result)
            self.update_status()

        background(fn, finish)

    def unlock(self):
        if self.admin.open:
            self.job(self.admin.close, lambda _: self.clear_rules(), "Sperre Verwaltung …")
        else:
            self.job(self.admin.unlock, self.set_rules, "Warte auf Administratorfreigabe …")

    def enable(self):
        confirm(
            self,
            "UFW wirklich aktivieren?",
            "Die gespeicherten UFW-Regeln und Standardrichtlinien werden systemweit aktiv. Fernzugriffe wie SSH können unterbrochen werden. Prüfe vorher die erlaubten Ports.",
            "UFW aktivieren",
            lambda: self.modify("enable", {}),
            True,
        )

    def modify(self, cmd, r, **params):
        self.job(
            lambda: self.admin.request(cmd, id=r.get("id"), revision=r.get("revision"), **params),
            self.set_rules,
            "Prüfe Firewall-Änderung …",
        )

    def refresh(self):
        self.scan_instances()
        if self.admin.open:
            self.job(lambda: self.admin.request("status"), self.set_rules, "Lade Regeln …")
        self.poll()

    def poll(self):
        if self.closed:
            return False
        if not self.reading:
            self.reading = True

            def got(data, error):
                self.reading = False
                if self.closed:
                    return
                if error:
                    self.sample_error = "Porterfassung fehlgeschlagen: " + str(error)
                else:
                    self.sample_error = ""
                    self.history.merge(data)
                    if self.page == 4:
                        self.activity.refresh()
                self.update_status()

            read = (lambda: backend.run(backend.SS)) if self.busy else self.admin.sockets
            background(lambda: list(parse(read())), got)
        if self.active is not None and not self.busy and not self.checking:
            if not self.admin.open:
                self.clear_rules()
            elif time.monotonic() >= self.next_check:
                self.next_check = time.monotonic() + 15
                self.checking = True

                def checked(result, error):
                    self.checking = False
                    if self.closed or self.busy or not self.admin.open:
                        return
                    if error:
                        self.message.set_label(str(error))
                    elif (
                        result["active"] != self.active
                        or result["rows"] != self.rows
                        or result["external"] != self.external
                    ):
                        self.set_rules(result)

                background(lambda: self.admin.request("status"), checked)
        return True

    def scan_instances(self):
        if self.closed:
            return False
        if not self.scanning:
            self.scanning = True

            def got(data, error):
                self.scanning = False
                if self.closed:
                    return
                self.unit_error = ("Isolation: " + str(error)) if error else ""
                if not error and data != self.units:
                    self.units = data
                    self.programs.refresh()
                self.update_status()

            background(isolation.instances, got)
        return True

    def on_close(self, *_):
        if self.busy:
            return True
        self.closed = True
        self.admin.close()
        return False


class Application(Gtk.Application):
    def __init__(self, open_ports=False):
        super().__init__(application_id="de.remaker.MintFirewall")
        self.open_ports = open_ports

    def do_activate(self):
        if self.get_active_window():
            self.get_active_window().present()
            return
        theme = Gtk.CssProvider()
        theme.load_from_path(str(BASE / "style.css"))
        Gtk.StyleContext.add_provider_for_display(
            Gdk.Display.get_default(), theme, Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION
        )
        Gtk.Settings.get_default().set_property("gtk-application-prefer-dark-theme", True)
        icons = Gtk.IconTheme.get_for_display(Gdk.Display.get_default())
        icons.add_search_path(str(BASE / "packaging"))
        Gtk.Window.set_default_icon_name("mint-firewall")
        window = Window(self)
        if self.open_ports:
            window.go(4)
            window.activity.search.grab_focus()
        window.present()
