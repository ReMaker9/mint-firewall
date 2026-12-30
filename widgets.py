"""Small GTK helpers shared by the firewall views."""

from pathlib import Path

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Gdk", "4.0")
from gi.repository import Gdk, Gio, Gtk, Pango

BASE = Path(__file__).resolve().parent


def css(w, styles):
    for s in styles.split():
        w.add_css_class(s)
    return w


def box(*items, vertical=False, gap=0, style="", grow=False):
    w = Gtk.Box(
        orientation=Gtk.Orientation.VERTICAL if vertical else Gtk.Orientation.HORIZONTAL,
        spacing=gap,
        hexpand=grow,
    )
    for child in items:
        w.append(child)
    return css(w, style)


def column(*items, **kw):
    return box(*items, vertical=True, **kw)


def clear(w):
    while w.get_first_child():
        w.remove(w.get_first_child())


def label(text="", style="", grow=False, align=0, wrap=False):
    w = Gtk.Label(label=str(text), xalign=align, hexpand=grow, wrap=wrap)
    if grow and not wrap:
        w.set_ellipsize(Pango.EllipsizeMode.END)
    return css(w, style)


def icon(name, size=18):
    if isinstance(name, Gio.Icon):
        w = Gtk.Image.new_from_gicon(name)
    else:
        w = Gtk.Image.new_from_icon_name(name)
    w.set_pixel_size(size)
    return w


def button(name, action, style="", symbol=None):
    b = Gtk.Button(valign=Gtk.Align.CENTER)
    if symbol:
        b.set_child(box(icon(symbol, 17), label(name), gap=8))
    else:
        b.set_label(name)
    b.connect("clicked", lambda *_: action())
    return css(b, style)


def choices(items, selected, action):
    result = box(gap=3, style="choices")
    result.set_homogeneous(True)
    buttons = []

    def select(i):
        for j, b in enumerate(buttons):
            (b.add_css_class if j == i else b.remove_css_class)("chosen")
        action(i)

    for i, name in enumerate(items):
        b = button(name, lambda i=i: select(i), "choice")
        if i == selected:
            b.add_css_class("chosen")
        buttons.append(b)
        result.append(b)
    result.buttons = buttons
    result.set_valign(Gtk.Align.CENTER)
    return result


def scroll(w, h=100):
    sc = Gtk.ScrolledWindow(vexpand=True, min_content_height=h)
    sc.set_policy(Gtk.PolicyType.NEVER, Gtk.PolicyType.AUTOMATIC)
    sc.set_child(w)
    return sc


def confirm(parent, title, message, yes, callback, danger=False):
    dialog = Gtk.MessageDialog(
        transient_for=parent,
        modal=True,
        text=title,
        secondary_text=message,
        destroy_with_parent=True,
    )
    dialog.add_button("Abbrechen", Gtk.ResponseType.CANCEL)
    css(dialog.add_button(yes, Gtk.ResponseType.OK), "danger" if danger else "primary")
    dialog.set_default_response(Gtk.ResponseType.CANCEL)

    def respond(d, r):
        d.destroy()
        if r == Gtk.ResponseType.OK:
            callback()

    dialog.connect("response", respond)
    dialog.present()


def notice(parent, message):
    dialog = Gtk.MessageDialog(
        transient_for=parent,
        modal=True,
        text="Firewall",
        secondary_text=str(message)[:1200],
        destroy_with_parent=True,
    )
    dialog.add_button("Schließen", Gtk.ResponseType.CLOSE)
    dialog.connect("response", lambda d, *_: d.destroy())
    dialog.present()


def label_tooltip(widget, text=None):
    # Changing tooltip-text on every refresh triggers synchronous pointer
    # queries on X11. Read the current label only when GTK requests a tooltip.
    def query(_widget, _x, _y, _keyboard, tooltip):
        tooltip.set_text((text or _widget).get_text())
        return True

    widget.set_has_tooltip(True)
    widget.connect("query-tooltip", query)


def info(pairs):
    w = box(gap=16, style="meta")
    for title, value in pairs:
        item = label(value, "", True)
        label_tooltip(item)
        item.set_selectable(True)
        w.append(column(label(title, "small"), item, gap=5, grow=True))
    w.set_homogeneous(True)
    return w


def cells(values, widths, header=False):
    w = box(style="columns" if header else "item")
    for value, width in zip(values, widths):
        child = value if isinstance(value, Gtk.Widget) else label(value, "", True)
        if isinstance(child, Gtk.Label):
            child.set_max_width_chars(1)
            label_tooltip(child)
        cell = box(child, grow=width < 0)
        cell.set_size_request(abs(width), -1)
        w.append(cell)
    return w


def process_icon_name(name):
    name = name.lower()
    name = {
        "firefox-bin": "firefox",
        "chrome": "google-chrome",
        "transmission-gtk": "transmission",
        "sshd": "utilities-terminal",
        "cupsd": "printer",
        "python3": "python",
    }.get(name, name)
    if not Gtk.IconTheme.get_for_display(Gdk.Display.get_default()).has_icon(name):
        name = "application-x-executable"
    return name


def process_icon(name, size=24):
    return icon(process_icon_name(name), size)


def named(name, image):
    text = label(name, "", True)
    text.set_max_width_chars(1)
    w = box(image, text, gap=10, grow=True)
    label_tooltip(w, text)
    return w


def listbox(callback):
    w = Gtk.ListBox(selection_mode=Gtk.SelectionMode.SINGLE)
    w.connect("row-selected", lambda _, row: callback(row) if row else None)
    return w


def addrow(w, child, data):
    r = Gtk.ListBoxRow()
    r.set_child(child)
    r.data = data
    w.append(r)
    return r
