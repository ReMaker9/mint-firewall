import os
from pathlib import Path

import backend
import isolation
from widgets import (
    Gio,
    Gtk,
    addrow,
    box,
    button,
    clear,
    column,
    confirm,
    css,
    icon,
    label,
    listbox,
    named,
    notice,
    scroll,
)


class Programs:
    def __init__(self, w):
        self.w = w
        self.programs = []
        self.chosen = None
        self.view = column(
            label("Programm isolieren", "title"),
            label(
                "Eine neue Instanz ohne direkten Zugriff auf Internet und Heimnetz starten.",
                "muted",
                True,
                wrap=True,
            ),
            grow=True,
            gap=16,
            style="editor",
        )
        panes = box(gap=18)
        self.view.append(panes)
        self.search = Gtk.SearchEntry(placeholder_text="Programme suchen")
        self.search.connect("search-changed", lambda *_: self.populate())
        self.list = listbox(self.select)
        left = column(
            label("Programme", "headline"),
            self.search,
            scroll(self.list, 185),
            button("Datei auswählen …", self.browse, "", "folder-open-symbolic"),
            gap=10,
            style="panel",
        )
        left.set_size_request(316, -1)
        panes.append(left)
        self.heading = box(gap=10)
        right = column(
            self.heading,
            Gtk.Separator(),
            label("Netzwerkzugriff", "headline"),
            gap=13,
            style="panel",
            grow=True,
        )
        for desc, value, style in [
            ("Internet", "Gesperrt", "red"),
            ("Heimnetz", "Gesperrt", "red"),
            ("Eigenes Loopback", "Erlaubt", "mint"),
        ]:
            right.append(box(label(desc, "", True), label(value, style)))
        right.append(
            label(
                "Bereits laufende Programme behalten ihren Netzwerkzugriff. Die Isolation gilt für die neue Instanz und ihre Kindprozesse. Lokale Dateien und Dienste bleiben zugänglich.",
                "muted",
                True,
                wrap=True,
            )
        )
        right.append(
            label(
                "Browser mit separatem temporärem Profil verlieren dessen Daten beim Beenden. Einzelinstanz-Programme ggf. zuerst schließen.",
                "small",
                True,
                wrap=True,
            )
        )
        self.start = button("Isoliert starten", self.launch, "primary", "security-high-symbolic")
        right.append(
            box(
                button("Zurück zu den Regeln", lambda: w.go(0)),
                label("", grow=True),
                self.start,
                gap=8,
            )
        )
        right.append(Gtk.Separator())
        self.running = column(gap=8)
        right.append(self.running)
        panes.append(scroll(right, 300))
        panes.get_last_child().set_hexpand(True)
        for app in Gio.AppInfo.get_all():
            if (
                not app.should_show()
                or not app.get_commandline()
                or app.get_id() == "mint-firewall.desktop"
            ):
                continue
            try:
                args = isolation.command(app.get_commandline())
            except ValueError:
                continue
            self.programs.append(
                (
                    app.get_display_name(),
                    args,
                    app.get_icon() or "application-x-executable-symbolic",
                )
            )
        self.programs.sort(key=lambda t: t[0].casefold())

    def populate(self, prefer=None):
        clear(self.list)
        text = self.search.get_text().casefold()
        selected = None
        for item in self.programs:
            n, argv, image = item
            if text not in (n + " " + argv[0]).casefold():
                continue
            row = addrow(self.list, css(named(n, icon(image, 24)), "option"), item)
            if selected is None or item == (prefer or self.chosen):
                selected = row
        if selected:
            self.list.select_row(selected)
        else:
            self.chosen = None
            clear(self.heading)
            self.heading.append(label("Kein Programm ausgewählt", "muted"))
        self.start.set_sensitive(bool(self.chosen))

    def select(self, row):
        self.chosen = row.data
        name, args, image = self.chosen
        clear(self.heading)
        path = label(args[0], "small", True)
        path.set_tooltip_text(args[0])
        self.heading.append(icon(image, 44))
        self.heading.append(column(label(name, "headline", True), path, gap=5, grow=True))

    def choose_path(self, path):
        if not path or not os.path.isfile(path) or not os.access(path, os.X_OK):
            notice(self.w, "Bitte eine ausführbare lokale Datei wählen.")
            return
        item = (Path(path).name, [path], "application-x-executable-symbolic")
        if item not in self.programs:
            self.programs.insert(0, item)
        self.search.set_text("")
        self.populate(item)

    def from_rule(self, r):
        try:
            if not backend.alive(r) or backend.process(r["pid"])["start"] != r["start"]:
                raise ValueError("Die ursprüngliche Prozess-ID ist nicht mehr gültig.")
            exe = os.readlink("/proc/" + str(r["pid"]) + "/exe")
            match = next(
                (
                    item
                    for item in self.programs
                    if os.path.realpath(item[1][0]) == exe or Path(item[1][0]).name == r["name"]
                ),
                None,
            )
            if match:
                self.search.set_text("")
                self.populate(match)
            else:
                self.choose_path(exe)
        except (OSError, ValueError):
            self.search.set_text(r["name"])
            notice(
                self.w,
                "Der Prozess ist nicht mehr erreichbar. Bitte das Programm aus der Liste auswählen.",
            )

    def browse(self):
        chooser = Gtk.FileChooserNative.new(
            "Programm auswählen", self.w, Gtk.FileChooserAction.OPEN, "Auswählen", "Abbrechen"
        )

        def response(c, r):
            if r == Gtk.ResponseType.ACCEPT:
                self.choose_path(c.get_file().get_path())
            c.destroy()

        chooser.connect("response", response)
        chooser.show()

    def launch(self):
        name, args, _ = self.chosen
        self.w.job(
            lambda: isolation.launch(name, args),
            lambda _: self.w.scan_instances(),
            "Starte isoliert …",
        )

    def stop(self, unit, name):
        confirm(
            self.w,
            "Isolierte Instanz beenden?",
            name + " und ihre Kindprozesse werden geschlossen. Speichere vorher deine Änderungen.",
            "Beenden",
            lambda: self.w.job(
                lambda: isolation.stop(unit), lambda _: self.w.scan_instances(), "Beende Instanz …"
            ),
            True,
        )

    def refresh(self):
        clear(self.running)
        self.running.append(label(f"Isolierte Instanzen · {len(self.w.units)}", "strong"))
        for unit, name in self.w.units.items():
            entry = label(name, "mint", True)
            entry.set_tooltip_text(unit)
            self.running.append(
                box(
                    entry,
                    button("Instanz beenden", lambda u=unit, n=name: self.stop(u, n), "red"),
                    gap=8,
                )
            )
