"""Nonprivileged tests. No host firewall calls or packets."""

import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import call, patch

import backend as b
import isolation
from monitoring import History

PORT = dict(kind="port", action="allow", port=443, proto="tcp", direction="out", peer="any")
RULE = dict(PORT, id="one", revision="first", enabled=True)
GROUP = dict(
    kind="process",
    action="deny",
    peer="any",
    group="user.slice/a.scope",
    start=1,
    pid=100,
    inode=42,
    boot="boot",
    name="example",
    id="item",
)


class Rules(unittest.TestCase):
    def test_validate(self):
        for k, v in [
            ("port", True),
            ("port", 0),
            ("port", 65536),
            ("proto", "icmp"),
            ("direction", "forward"),
            ("action", "allow && reboot"),
            ("peer", "192.0.2.1/24"),
            ("peer", "-j DROP"),
            ("peer", "10.0.0.1;exit"),
            ("peer", "host.example"),
            ("peer", "::1%12"),
        ]:
            with self.subTest(k=k, v=v), self.assertRaises(ValueError):
                b.validate(dict(PORT, **{k: v}))
        for port in (1, 65535):
            self.assertEqual(port, b.validate(dict(PORT, port=port))["port"])
        self.assertEqual(b.address("2001:0db8::1/128"), "2001:db8::1")

    def test_pid_reuse(self):
        with (
            patch.object(b, "process", return_value=dict(GROUP, start=2)),
            self.assertRaises(ValueError),
        ):
            b.validate(GROUP)

    def test_directions(self):
        r = dict(RULE, peer="192.0.2.0/24")
        self.assertIn("from any to 192.0.2.0/24 port 443", " ".join(b.ufw_cmd(r, True)))
        r.update(direction="in", proto="any")
        self.assertIn(
            "delete allow in from 192.0.2.0/24 to any port 443 comment mint-fw-one",
            " ".join(b.ufw_cmd(r, False)),
        )
        self.assertEqual(b.families(r), [4])
        self.assertEqual(b.families(GROUP), [4, 6])
        self.assertEqual(b.families(dict(r, peer="::1")), [6])
        self.assertEqual(b.ipt_cmd(GROUP, 6, "-I")[-1], "DROP")
        self.assertIn("--path", b.ipt_cmd(GROUP, 4, "-D"))
        self.assertEqual(b.ipt_cmd(dict(GROUP, action="allow"), 4, "-I")[-1], "ACCEPT")

    def test_foreign_rule_never_deleted(self):
        with (
            patch.object(b, "tuples", return_value=[(4, b.port_spec(RULE, 4), "admin")]),
            patch.object(b, "run") as run,
        ):
            b.apply(RULE, False)
            with self.assertRaises(ValueError):
                b.apply(RULE, True)
            run.assert_not_called()

    def test_modified_rule_never_deleted(self):
        with (
            patch.object(b, "tuples", return_value=[(4, ["deny"], b.tag(RULE))]),
            patch.object(b, "run") as run,
        ):
            with self.assertRaises(ValueError):
                b.apply(RULE, False)
            run.assert_not_called()

    def test_toggle_and_revision(self):
        with (
            tempfile.TemporaryDirectory() as d,
            patch.object(b, "ROOT", Path(d)),
            patch.object(b, "apply") as apply,
            patch.object(b, "check_port", return_value=[4, 6]),
        ):
            b.change([RULE], dict(cmd="toggle", id="one", revision="first"))
            apply.assert_called_once_with(RULE, False)
            self.assertEqual((Path(d) / "rules.json").stat().st_mode & 0o777, 0o600)
            with self.assertRaises(ValueError):
                b.change([RULE], dict(cmd="delete", id="one", revision="old"))

    def test_rollback(self):
        with (
            patch.object(b, "apply") as apply,
            patch.object(b, "check_port", return_value=[4, 6]),
            patch.object(b, "save", side_effect=OSError("full")),
        ):
            with self.assertRaises(OSError):
                b.change([RULE], dict(cmd="delete", id="one", revision="first"))
            self.assertEqual(apply.call_args_list, [call(RULE, False), call(RULE, True)])


class Sockets(unittest.TestCase):
    listen = 'tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=999,fd=5)) ino:434 sk:ab'
    remote = 'tcp ESTAB 0 0 192.0.2.1:22 192.0.2.3:53412 users:(("sshd",pid=1002,fd=7)) sk:ef'
    udp = "udp UNCONN 0 0 [::1]:53 [::]:* ino:456 sk:14"

    def test_lifetime(self):
        h = History()
        h.observe("\n".join([self.listen, self.remote, self.udp]), 11)
        self.assertEqual(h.filtered(pid=999)[0].status, "Lauscht")
        self.assertEqual(h.filtered(peer=53412)[0].direction, "Eingehend")
        self.assertEqual(h.filtered(local=53)[0].local, "::1")
        h.observe(self.listen, 12)
        self.assertEqual(len(h.entries), 3)
        self.assertEqual(h.filtered(local=53)[0].end, 12)
        h.observe("", 13)
        h.observe(self.listen, 14)
        self.assertEqual(len(h.entries), 4)
        self.assertEqual(h.filtered(pid=999)[0].first, 14)
        self.assertEqual(h.filtered(pid=999)[1].status, "Beendet")

    def test_owner_after_unlock(self):
        h = History()
        h.observe(self.udp, 1)
        h.observe(self.udp + ' users:(("dns",pid=222,fd=1),("dns",pid=333,fd=2))', 2)
        self.assertEqual(len(h.entries), 2)
        self.assertEqual(h.filtered(pid=222)[0].first, 1)
        h.observe(self.udp, 3)
        self.assertFalse(any(r.end for r in h.entries))

    def test_same_port_reused(self):
        h = History()
        h.observe(self.listen, 1)
        h.observe(self.listen.replace("sk:ab", "sk:ad"), 2)
        self.assertEqual(len(h.entries), 2)
        self.assertEqual(h.entries[0].end, 2)


class Isolation(unittest.TestCase):
    def test_no_shell(self):
        self.assertEqual(
            isolation.command('/usr/bin/true "x ; echo" %U'), ["/usr/bin/true", "x ; echo"]
        )

    def test_abort_if_still_on_host(self):
        with patch.object(os, "execv") as run, self.assertRaises(SystemExit):
            isolation.inside(os.readlink("/proc/self/ns/net"), ["/bin/true"])
        run.assert_not_called()

    def test_scope(self):
        for unit in ("ssh.service", "mint-firewall-isolated-*.service", "--all"):
            with self.assertRaises(ValueError):
                isolation.stop(unit)

    def test_isolated_desktop_services_use_private_socket_paths(self):
        with (
            tempfile.TemporaryDirectory() as runtime,
            patch.dict(
                os.environ,
                RUNTIME_DIRECTORY=runtime,
                XDG_RUNTIME_DIR="/run/user/1000",
                WAYLAND_DISPLAY="wayland-0",
                DBUS_SESSION_BUS_ADDRESS="login",
            ),
            patch.object(isolation.socket, "if_nameindex", return_value=[(1, "lo")]),
            patch.object(os, "execv") as run,
        ):
            isolation.inside("different", ["/usr/bin/firefox"])
            self.assertEqual(os.environ["XDG_RUNTIME_DIR"], runtime)
            self.assertEqual(os.environ["WAYLAND_DISPLAY"], "/run/user/1000/wayland-0")
            self.assertNotIn("DBUS_SESSION_BUS_ADDRESS", os.environ)
            self.assertEqual(run.call_args.args[1][-1], str(Path(runtime) / "profile"))


class HistoryPages(unittest.TestCase):
    def test_application_search(self):
        h = History()
        h.observe("\n".join([Sockets.listen, Sockets.remote, Sockets.udp]), 1)
        self.assertEqual(h.page(0, 0, 80, name="  ShD ")[0], (2, 2, 0))
        h.observe(Sockets.listen, 2)
        self.assertEqual(h.page(2, 0, 80, name="ShD")[0], (2, 1, 1))
        self.assertEqual(h.page(1, 0, 80, 999, 22, None, "ssh")[2], [h.entries[0]])
        h.observe(Sockets.listen.replace("sshd", "TestApp"), 3)
        self.assertEqual(h.page(1, 0, 80, 999, 22, None, "ssh")[0], (0, 0, 0))
        self.assertEqual(h.filtered(name="app"), [h.entries[0]])

    def test_paging_with_churn_and_filters(self):
        h = History()
        for tick in range(1, 21):
            sockets = [
                f"tcp ESTAB 0 0 127.0.0.1:{1000 + i} 192.0.2.3:{80 + i % 3} "
                f'users:(("app",pid={10 + i % 2},fd=3)) sk:{i:x}'
                for i in range(tick * 4)
                if (tick + i) % 5 and i % 8 != 0
            ]
            h.observe("\n".join(sockets), tick)
            for pid, local, peer in [
                (None, None, None),
                (10, None, 81),
                (None, 1009, None),
                (20, None, None),
            ]:
                expected = [
                    r
                    for r in reversed(h.entries)
                    if (pid is None or pid == r.pid)
                    and (local is None or local == r.port)
                    and (peer is None or peer == r.peer)
                ]
                tabs = [
                    expected,
                    [r for r in expected if not r.end],
                    [r for r in expected if r.end],
                ]
                for mode, tab in enumerate(tabs):
                    for i in range(len(tab) // 9 + 2):
                        counts, page, rows = h.page(mode, i, 9, pid, local, peer)
                        self.assertEqual(counts, tuple(map(len, tabs)))
                        self.assertEqual(page, max(0, min(i, (len(tab) - 1) // 9)))
                        self.assertEqual(rows, tab[page * 9 : page * 9 + 9])

    def test_filtered_page_changes_owner(self):
        h = History()
        h.observe(Sockets.udp, 1)
        self.assertEqual(h.page(1, 0, 80, 222)[0], (0, 0, 0))
        h.observe(Sockets.udp + ' users:(("dns",pid=222,fd=1))', 2)
        self.assertEqual(h.page(1, 0, 80, 222)[0], (1, 1, 0))
        h.observe("", 3)
        self.assertEqual(h.page(2, 0, 80, 222)[0], (1, 0, 1))


@unittest.skipUnless(os.environ.get("MINT_FIREWALL_TEST_GTK"), "GTK display required")
class ActivityTests(unittest.TestCase):
    def test_name_search_and_clear(self):
        from types import SimpleNamespace

        from activity import Activity

        h = History()
        h.observe("\n".join([Sockets.listen, Sockets.remote, Sockets.udp]), 1)
        view = Activity(SimpleNamespace(history=h))
        view.switch(1)
        view.search.set_text("SSH")
        view.search.emit("search-changed")
        self.assertEqual(len(view.rows), 2)
        self.assertTrue(view.clear_btn.get_visible())
        view.search.emit("stop-search")
        self.assertEqual(len(view.rows), 3)
        self.assertEqual(view.mode, 1)
        view.search.set_text("missing")
        view.search.emit("search-changed")
        self.assertFalse(view.rows)
        view.reset()
        self.assertEqual(view.search.get_text(), "")
        self.assertEqual(len(view.rows), 3)

    def test_row_reuse_and_selection_after_empty_filter(self):
        from types import SimpleNamespace

        from activity import PAGE, Activity

        h = History()
        h.observe("\n".join(Sockets.udp.replace("sk:14", f"sk:{i:x}") for i in range(PAGE)), 1)
        view = Activity(SimpleNamespace(history=h))
        view.refresh()
        slots = view.rows.copy()
        self.assertLess(sum(row.signature is not None for row in slots), PAGE)
        view.table.select_row(slots[2])
        selected = view.selected

        h.observe(Sockets.listen, 2)
        view.refresh()
        self.assertEqual(slots, view.rows)
        self.assertIs(view.table.get_selected_row(), slots[3])
        self.assertIs(view.selected, selected)
        self.assertEqual(slots[0].fields[2].get_text(), "22")
        self.assertIn("Beendet", slots[3].fields[-1].get_text())

        view.local = 65000
        view.refresh()
        self.assertIsNone(view.selected)
        view.reset()
        self.assertIs(view.table.get_selected_row(), slots[0])
        self.assertIs(view.selected, h.entries[-1])
