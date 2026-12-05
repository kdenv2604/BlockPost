"""Check cutover decisions and failure handling without changing the host firewall."""

import importlib.machinery
import importlib.util
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch


def load_wizard(path):
    loader = importlib.machinery.SourceFileLoader("cutover", str(path))
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    sys.modules[loader.name] = module
    # The tests run on Windows too. Linux owns the actual file-lock tests.
    with patch.dict(sys.modules, {"fcntl": Mock()}):
        loader.exec_module(module)
    return module


script = Path(__file__).resolve().with_name("blockpost-ssh-cutover")
if not script.is_file():
    script = Path(__file__).resolve().parents[2] / "deploy/gateway/blockpost-ssh-cutover"
cutover = load_wizard(script)


class ProofTests(unittest.TestCase):
    def setUp(self):
        self.plan = cutover.Plan("a" * 24, 22, ("eth0",), "blockpost-gateway.service", 30)
        self.pair = (("127.0.0.1", 49152), ("127.0.0.1", 22))
        self.ssh_connection = "127.0.0.1 49152 127.0.0.1 22"
        self.sockets = {self.pair: {401}, self.pair[::-1]: {402}}

    def prove(self, seen=(), sshd_pid=402, gateway_pid=401):
        with patch.object(cutover, "command", return_value=SimpleNamespace(stdout=str(gateway_pid))), \
             patch.object(cutover, "ssh_ancestors", return_value={sshd_pid}):
            return cutover.fresh_ssh(self.plan, seen, self.ssh_connection, self.sockets)

    def test_gateway_and_ancestor_must_own_both_halves(self):
        self.assertIn(cutover.connection_key(self.pair), self.prove())
        for kwargs in ({"sshd_pid": 999}, {"gateway_pid": 999}):
            with self.subTest(kwargs=kwargs), self.assertRaisesRegex(cutover.CutoverError, "not connected"):
                self.prove(**kwargs)

    def test_connection_may_not_be_reused(self):
        with self.assertRaisesRegex(cutover.CutoverError, "another SSH connection"):
            self.prove(seen=self.prove())

    def test_ipv4_mapped_ipv6_socket_normalization(self):
        self.assertEqual(cutover.endpoint("[::ffff:127.0.0.1]:22"), ("127.0.0.1", 22))
        self.assertEqual(cutover.endpoint("[::1]:22"), ("::1", 22))


class TransactionTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        root = Path(directory.name)
        self.plan = cutover.Plan("b" * 24, 22, ("eth0",), "blockpost-gateway.service", 30)
        self.wizard = cutover.Wizard(root, root / "system/nftables.service.d/test.conf", Path("/bin/test-cutover"))
        self.config = Path("/etc/nftables.conf")
        self.wizard.dropin.parent.mkdir(parents=True)
        self.wizard.dropin.write_text(self.wizard.dropin_text(self.plan, self.config, False), encoding="utf-8")
        self.wizard.installed_program = Mock()
        self.wizard.table_entries = Mock(return_value=[])
        self.wizard.verify_hook = Mock()
        self.events = []
        self.nft_script = ""
        self.state = {"phase": "prepared", "plan": cutover.asdict(self.plan), "seen": [], "expires": 100}
        self.wizard.state = Mock(side_effect=lambda: self.state)
        self.wizard.save_state = Mock(side_effect=self.save_state)
        self.replace(cutover, "command", side_effect=self.command)
        self.replace(cutover, "established_sockets", return_value={})
        self.replace(cutover, "gateway_connections", return_value=set())
        self.replace(cutover, "fresh_ssh", return_value=[])
        self.replace(cutover.time, "monotonic", return_value=0)
        self.replace(cutover, "root_owned")

    def replace(self, module, name, **kwargs):
        replacement = patch.object(module, name, **kwargs)
        self.addCleanup(replacement.stop)
        return replacement.start()

    def save_state(self, plan, phase, seen, expires):
        self.events.append(phase)
        self.state.update({"phase": phase, "seen": seen, "expires": expires})
        self.wizard.state_path.touch()

    def command(self, *args, **kwargs):
        self.events.append(args[:2])
        if args[:2] == ("systemd-run", "--quiet") and self.fail_timer:
            raise cutover.CutoverError("timer failed")
        if args[:2] == ("nft", "delete") and self.fail_delete:
            raise subprocess.TimeoutExpired("nft", 16)
        if args[:2] == ("nft", "-f"):
            self.nft_script = kwargs["data"]
        return SimpleNamespace(returncode=0)

    fail_timer = False
    fail_delete = False

    def test_apply_arms_and_checks_timer_before_firewall(self):
        self.wizard.apply("fixture")
        self.assertEqual(self.events, ["arming", ("systemd-run", "--quiet"), ("systemctl", "is-active"),
                                       ("nft", "-f"), "pending"])
        self.assertIn("22 timeout 30s", self.nft_script)
        self.assertIn("tcp dport @trial tcp flags & (syn | ack) == syn drop", self.nft_script)

    def test_expired_kernel_set_cannot_be_committed(self):
        self.wizard.apply("fixture")
        self.replace(cutover, "require_gateway_enabled")
        self.wizard.table_entries.return_value = [{"set": {"name": "trial"}}]
        with self.assertRaisesRegex(cutover.CutoverError, "trial firewall rule is missing"):
            self.wizard.confirm("fixture")
        self.assertIsNone(self.wizard.committed())

    def test_timer_failure_leaves_firewall_alone(self):
        self.fail_timer = True
        with self.assertRaisesRegex(cutover.CutoverError, "timer failed"):
            self.wizard.apply("fixture")
        self.assertFalse(any(isinstance(event, tuple) and event[0] == "nft" for event in self.events))
        self.assertFalse(self.wizard.state_path.exists())

    def test_stale_timer_cannot_rollback_new_trial(self):
        self.wizard.apply("fixture")
        self.events.clear()
        self.wizard.rollback("c" * 24)
        self.assertEqual(self.events, [])
        self.assertTrue(self.wizard.state_path.exists())

    def test_rollback_retains_commit_if_firewall_delete_fails(self):
        self.state = None
        self.wizard.dropin.write_text(self.wizard.dropin_text(self.plan, self.config), encoding="utf-8")
        self.wizard.table_entries.return_value = ["fixture"]
        self.fail_delete = True
        with self.assertRaises(subprocess.TimeoutExpired):
            self.wizard.rollback()
        self.assertTrue(self.wizard.dropin.is_file())

    def test_committed_reload_combines_the_base_and_guard(self):
        self.state = None
        self.wizard.dropin.write_text(self.wizard.dropin_text(self.plan, self.config), encoding="utf-8")
        self.wizard.nft_load = Mock()
        self.wizard.load(self.config)
        self.wizard.nft_load.assert_called_once()
        path, batch = self.wizard.nft_load.call_args.args
        self.assertEqual(path, self.config)
        self.assertTrue(batch.startswith(f'include "{self.config}"\n'))
        self.assertIn(f"add table inet {self.plan.table}\ndelete table inet {self.plan.table}\n", batch)
        self.assertIn("tcp dport 22 tcp flags & (syn | ack) == syn drop", batch)

    def test_reload_neither_restarts_nor_revives_a_trial(self):
        self.wizard.apply("fixture")
        self.wizard.nft_load = Mock()
        self.wizard.table_entries.return_value = ["fixture"]
        cutover.time.monotonic.return_value = 22
        self.wizard.load(self.config)
        self.assertIn("22 timeout 8s", self.wizard.nft_load.call_args.args[1])
        cutover.time.monotonic.return_value = 31
        self.wizard.load(self.config)
        batch = self.wizard.nft_load.call_args.args[1]
        self.assertIn(f"delete table inet {self.plan.table}", batch)
        self.assertNotIn("add rule", batch)


if __name__ == "__main__":
    unittest.main()
