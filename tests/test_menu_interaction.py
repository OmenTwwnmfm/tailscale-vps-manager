from contextlib import contextmanager
import os
from pathlib import Path
import re
import select
import shutil
import subprocess
import sys
import time
import unittest


ROOT = Path(__file__).resolve().parents[1]
SOURCE = (ROOT / "scripts" / "tvm-manager.sh").read_text(encoding="utf-8")
MENU_SOURCE = SOURCE.split("tsm_menu_page() {", 1)[1].split("\nmain() {", 1)[0]
MENU_SOURCE = "tsm_menu_page() {" + MENU_SOURCE
BASH = os.environ.get("TVM_TEST_BASH") or shutil.which("bash") or "bash"
MENU_ENV = {
    **os.environ,
    "TVM_TEST_PYTHON": sys.executable.replace("\\", "/"),
    "PYTHONIOENCODING": "utf-8",
}
CLEAR = b"\x1b[2J\x1b[H"
PROMPT = "请选择：".encode()
WAIT = "按回车返回主菜单（输入 0 退出）：".encode()
SCRIPT = """
set -uo pipefail
TSM_VERSION_LABEL='v0.2.0 test'
TSM_LOCK_DEPTH=0
tsm_guard_status() { printf '%s\\n' "${MENU_GUARD_STATUS:-none}"; }
tsm_guard_read() {
  if [[ $1 == deadline_epoch ]]; then printf '9999999999\\n';
  elif [[ $1 == backend ]]; then printf 'iptables\\n'; fi
}
tsm_guard_backend_valid() { [[ $1 == iptables ]]; }
python3() { "$TVM_TEST_PYTHON" "$@"; }
tsm_python3() { python3 "$@"; }
tsm_strip_ctrl() { printf '%s' "$1"; }
tsm_status_all() { printf 'ACTION-RESULT\\n'; TSM_LOCK_DEPTH=2; return 2; }
tsm_ts_exit_wizard() { printf 'ACTION-EXIT\\n'; }
tsm_cf_wizard() { printf 'ACTION-TUNNEL\\n'; }
tsm_cf_app_prompt() { printf 'ACTION-APP\\n'; }
tsm_lock() { printf 'ACTION-LOCK\\n'; }
tsm_confirm() { printf 'ACTION-CONFIRM\\n'; }
tsm_unlock() { printf 'ACTION-UNLOCK\\n'; }
tsm_repair() { printf 'ACTION-REPAIR\\n'; }
tsm_uninstall() { printf 'ACTION-UNINSTALL\\n'; }
tsm_lock_release() { TSM_LOCK_DEPTH=$((TSM_LOCK_DEPTH - 1)); printf 'LOCK-RELEASED\\n'; }
""" + MENU_SOURCE + "\ntsm_menu\n"


def run_menu(input_text, status="none"):
    result = subprocess.run(
        [BASH, "--noprofile", "--norc", "-c", SCRIPT],
        input=input_text.encode("utf-8"), capture_output=True, timeout=15,
        env={**MENU_ENV, "MENU_GUARD_STATUS": status},
    )
    return subprocess.CompletedProcess(
        result.args, result.returncode,
        result.stdout.decode("utf-8"), result.stderr.decode("utf-8"),
    )


class MenuPipeTests(unittest.TestCase):
    def test_piped_input_does_not_clear_or_pause(self):
        result = run_menu("1\n0\n")
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertNotIn("\x1b", result.stdout)
        self.assertNotIn(WAIT.decode(), result.stdout)
        self.assertIn("ACTION-RESULT", result.stdout)
        self.assertEqual(result.stdout.count("LOCK-RELEASED"), 2)
        self.assertEqual(result.stdout.count("Tailscale VPS Manager"), 2)

    def test_piped_exit_preserves_success(self):
        result = run_menu("00\n")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.count("Tailscale VPS Manager"), 1)

    def test_invalid_choice_preserves_exit_status(self):
        result = run_menu("x\n00\n")
        self.assertEqual(result.returncode, 64, result.stderr)
        self.assertIn("无效选择", result.stdout)

    def test_eof_preserves_action_status(self):
        result = run_menu("01\n")
        self.assertEqual(result.returncode, 2, result.stderr)

    def test_renumbered_actions_dispatch_correctly(self):
        for choice, action in enumerate(("EXIT", "TUNNEL", "APP", "LOCK", "CONFIRM",
                                        "UNLOCK", "REPAIR", "UNINSTALL"), 11):
            with self.subTest(choice=choice):
                result = run_menu(f"{choice}\n0\n")
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(re.findall(r"ACTION-([A-Z]+)", result.stdout), [action])

    def test_out_of_range_number_is_invalid(self):
        result = run_menu("19\n0\n")
        self.assertEqual(result.returncode, 64, result.stderr)
        self.assertIn("01-18", result.stdout)
        self.assertNotIn("ACTION-", result.stdout)

    def test_all_guard_states_have_no_next_step_arrow(self):
        for status in ("none", "unlocked", "rolled-back", "pending", "confirmed",
                       "rollback-failed", "garbage"):
            with self.subTest(status=status):
                result = run_menu("0\n", status)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertNotIn("下一步", result.stdout)
                self.assertEqual(result.stdout.count("状态："), 1)
                if status == "pending":
                    self.assertIn("自动回滚", result.stdout)
                    self.assertIn("选 [15] 确认", result.stdout)
                if status == "garbage":
                    self.assertIn("无法判定", result.stdout)


@unittest.skipUnless(os.name == "posix", "PTY checks require a POSIX terminal")
class MenuTerminalTests(unittest.TestCase):
    @contextmanager
    def terminal(self):
        import pty
        import termios

        master, slave = pty.openpty()
        attributes = termios.tcgetattr(slave)
        attributes[3] &= ~termios.ECHO
        termios.tcsetattr(slave, termios.TCSANOW, attributes)
        child = subprocess.Popen(
            [BASH, "--noprofile", "--norc", "-c", SCRIPT],
            stdin=slave, stdout=slave, stderr=slave,
            env=MENU_ENV,
        )
        os.close(slave)
        try:
            yield master, child
        finally:
            if child.poll() is None:
                child.kill()
            child.wait(timeout=5)
            os.close(master)

    def receive(self, master, token):
        output = b""
        deadline = time.monotonic() + 15
        while token not in output and time.monotonic() < deadline:
            ready, _, _ = select.select([master], [], [], 0.2)
            if ready:
                try:
                    chunk = os.read(master, 65536)
                except OSError:
                    break
                if not chunk:
                    break
                output += chunk
        self.assertIn(token, output, output.decode("utf-8", errors="replace"))
        return output

    def test_entry_clears_before_menu(self):
        with self.terminal() as (master, child):
            output = self.receive(master, PROMPT)
            self.assertTrue(output.startswith(CLEAR), output)
            self.assertNotIn("下一步".encode(), output)
            os.write(master, b"00\n")
            self.assertEqual(child.wait(timeout=5), 0)

    def test_action_results_wait_until_return(self):
        with self.terminal() as (master, child):
            self.receive(master, PROMPT)
            os.write(master, b"1\n")
            output = self.receive(master, WAIT)
            self.assertTrue(output.startswith(CLEAR), output)
            self.assertIn(b"ACTION-RESULT", output)
            self.assertEqual(output.count(b"LOCK-RELEASED"), 2)
            self.assertNotIn(b"Tailscale VPS Manager", output)
            self.assertLess(output.rfind(b"LOCK-RELEASED"), output.find(WAIT))
            self.assertIsNone(child.poll())
            self.assertFalse(select.select([master], [], [], 0.2)[0])
            os.write(master, b"\n")
            output = self.receive(master, PROMPT)
            self.assertIn(CLEAR + "╭".encode(), output)
            os.write(master, b"0\n")
            self.assertEqual(child.wait(timeout=5), 2)

    def test_zero_at_pause_exits_with_action_status(self):
        with self.terminal() as (master, child):
            self.receive(master, PROMPT)
            os.write(master, b"01\n")
            self.receive(master, WAIT)
            os.write(master, b"0\n")
            self.assertEqual(child.wait(timeout=5), 2)

    def test_invalid_pause_input_does_not_dispatch_an_action(self):
        with self.terminal() as (master, child):
            self.receive(master, PROMPT)
            os.write(master, b"1\n")
            self.receive(master, WAIT)
            os.write(master, b"14\n")
            output = self.receive(master, WAIT)
            self.assertIn("请按回车返回主菜单".encode(), output)
            self.assertNotIn(b"ACTION-RESULT", output)
            self.assertIsNone(child.poll())
            os.write(master, b"00\n")
            self.assertEqual(child.wait(timeout=5), 2)

    def test_eof_at_pause_preserves_action_status(self):
        with self.terminal() as (master, child):
            self.receive(master, PROMPT)
            os.write(master, b"1\n")
            self.receive(master, WAIT)
            os.write(master, b"\x04")
            self.assertEqual(child.wait(timeout=5), 2)

    def test_tty_output_with_piped_input_does_not_clear(self):
        import pty

        master, slave = pty.openpty()
        try:
            child = subprocess.Popen(
                [BASH, "--noprofile", "--norc", "-c", SCRIPT],
                stdin=subprocess.PIPE, stdout=slave, stderr=slave,
                env=MENU_ENV,
            )
            os.close(slave)
            slave = None
            child.stdin.write(b"0\n")
            child.stdin.close()
            output = self.receive(master, PROMPT)
            self.assertNotIn(b"\x1b", output)
            self.assertNotIn(WAIT, output)
            self.assertEqual(child.wait(timeout=5), 0)
        finally:
            if slave is not None:
                os.close(slave)
            if "child" in locals() and child.poll() is None:
                child.kill()
                child.wait(timeout=5)
            os.close(master)


class InstallationCommandTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.readme = (ROOT / "README.md").read_text(encoding="utf-8")
        section = cls.readme.split("### 第 2 步：在服务器上装 tvm", 1)[1]
        cls.command = section.split("```bash\n", 1)[1].split("```", 1)[0]

    def test_install_commands_preserve_existing_configuration(self):
        commands = re.findall(r"sudo env UCF_FORCE_CONFFOLD=1 \\\n.*?install -y", self.readme)
        self.assertEqual(len(commands), 2)
        for command in commands:
            self.assertIn('Dpkg::Options::="--force-confold"', command)
            self.assertNotIn("--force-confnew", command)
            self.assertNotIn("DEBIAN_FRONTEND", command)

    def test_quick_start_includes_complete_dependencies_and_opens_menu(self):
        for package in ("git", "iptables", "nftables", "iproute2", "util-linux",
                        "coreutils", "procps", "python3", "ca-certificates", "curl", "openssh-client",
                        "diffutils", "tar", "gzip", "findutils", "grep", "sed", "mawk", "sudo"):
            self.assertRegex(self.command, rf"\b{re.escape(package)}\b")
        self.assertTrue(self.command.rstrip().endswith(
            'sudo bash "$STAGE/source/run.sh" install /opt/tailscale-vps-manager',
        ))
        self.assertIn('STAGE=$(sudo mktemp -d /opt/.tvm-source.XXXXXXXX)', self.command)
        self.assertIn('gpg.ssh.allowedSignersFile="$STAGE/allowed_signers"', self.command)
        result = subprocess.run(
            [BASH, "-n"], input=self.command, capture_output=True, encoding="utf-8", timeout=5,
        )
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_update_failure_stops_installation(self):
        script = "sudo() { printf 'SUDO-CALL\\n'; return 77; }\n" + self.command
        result = subprocess.run(
            [BASH, "-c", script], capture_output=True, encoding="utf-8", timeout=5,
        )
        self.assertEqual(result.returncode, 77, result.stderr)
        self.assertEqual(result.stdout, "SUDO-CALL\n")

    def test_dependency_failure_does_not_clone_or_change_directory(self):
        script = """
sudo() {
  if [[ $1 == apt-get ]]; then return 0; fi
  printf '%s\\n' "$@"
  return 78
}
""" + self.command
        result = subprocess.run(
            [BASH, "-c", script], capture_output=True, encoding="utf-8", timeout=5,
        )
        self.assertEqual(result.returncode, 78, result.stderr)
        self.assertIn("UCF_FORCE_CONFFOLD=1\n", result.stdout)
        self.assertIn("Dpkg::Options::=--force-confold\n", result.stdout)
        self.assertNotIn("clone", result.stdout)

    def run_staged_install(self, verify_status):
        script = r"""
sudo() {
  case $1 in
    apt-get|env|chmod|test) return 0 ;;
    mktemp) printf '/opt/.tvm-source.test\n' ;;
    tee) cat >/dev/null ;;
    git)
      if [[ $2 == clone ]]; then
        printf 'CLONE\n'
      elif [[ ${*: -2:1} == verify-tag ]]; then
        printf 'VERIFY\n'
        return "$TVM_TEST_VERIFY_STATUS"
      else
        return 80
      fi ;;
    bash) printf 'INSTALL\n' ;;
    *) return 81 ;;
  esac
}
""" + self.command
        return subprocess.run(
            [BASH, "-c", script], capture_output=True, encoding="utf-8", timeout=5,
            env={**os.environ, "TVM_TEST_VERIFY_STATUS": str(verify_status)},
        )

    def test_signature_failure_stops_before_installer(self):
        result = self.run_staged_install(79)
        self.assertEqual(result.returncode, 79, result.stderr)
        self.assertEqual(result.stdout, "CLONE\nVERIFY\n")

    def test_verified_source_is_installed_after_signature_check(self):
        result = self.run_staged_install(0)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "CLONE\nVERIFY\nINSTALL\n")


if __name__ == "__main__":
    from assertion_lines import run_tests
    run_tests()
