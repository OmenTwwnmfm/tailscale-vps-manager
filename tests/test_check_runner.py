import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import tempfile
import time
import unittest


ROOT = Path(__file__).resolve().parents[1]
RUNNER = (ROOT / "tests" / "check.sh").read_text(encoding="utf-8")
QUICK = {"test-check-runner.sh", "test-cli-naming.sh", "test-cli-smoke.sh",
         "test-menu-preview.sh", "test-trust-gating.sh"}
FLOORS = dict.fromkeys(QUICK | {"test-audit-fixes.sh", "test-audit-parse.sh", "test-config-parse.sh"}, 2)
FLOORS["test-firewall-guard.sh"] = 3
FIXTURE_RUNNER = re.sub(
    r"declare -A min_ok_file=\(.*?^\)",
    "declare -A min_ok_file=(\n" + "".join(
        f"  [{name}]={floor}\n" for name, floor in FLOORS.items()
    ) + ")", RUNNER, flags=re.MULTILINE | re.DOTALL,
)
FIXTURE_RUNNER = re.sub(r"file_count < \d+", f"file_count < {len(FLOORS)}", FIXTURE_RUNNER)
FIXTURE_RUNNER = re.sub(r"^min_ok=\d+$", f"min_ok={sum(FLOORS.values())}",
                        FIXTURE_RUNNER, count=1, flags=re.MULTILINE)
BASH = os.environ.get("TVM_TEST_BASH") or shutil.which("bash") or "bash"


class RunnerTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory(prefix="tvm-runner-")
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        self.tests = self.root / "tests"
        self.tests.mkdir()
        (self.tests / "check.sh").write_text(FIXTURE_RUNNER, encoding="utf-8", newline="\n")
        for name, floor in FLOORS.items():
            self.write_test(name, f"for ((index=0; index < {floor}; index++)); do "
                            "printf 'ok - fixture\\n'; done\n")

    def write_test(self, name, body):
        (self.tests / name).write_text(body, encoding="utf-8", newline="\n")

    def environment(self, jobs):
        return {**os.environ, "TVM_JOBS": str(jobs), "TVM_MIN_OK": "",
                "TVM_MAX_SKIP": "2", "PYTHONIOENCODING": "utf-8",
                "TVM_REPORT_DIR": "", "GITHUB_STEP_SUMMARY": ""}

    def run_suite(self, jobs=4, arguments=("--full",), **overrides):
        result = subprocess.run(
            [BASH, "--noprofile", "--norc", "tests/check.sh", *arguments],
            cwd=self.root, env={**self.environment(jobs), **overrides},
            capture_output=True, timeout=60,
        )
        result.stdout = result.stdout.decode("utf-8")
        result.stderr = result.stderr.decode("utf-8")
        return result

    def test_default_and_quick_smoke_exclude_full_only_failures(self):
        self.write_test("test-audit-parse.sh", "printf 'FAIL - slow fixture must not run\n'\n")
        for arguments in ((), ("--quick",)):
            quick = self.run_suite(arguments=arguments)
            self.assertEqual(quick.returncode, 0, quick.stdout + quick.stderr)
            self.assertIn("不可作为发布验收", quick.stdout)
            self.assertIn("通过 5，失败 0", quick.stdout)
            self.assertEqual(set(re.findall(r"^--- tests/(.*?)：ok ", quick.stdout, re.MULTILINE)),
                             QUICK)
        full = self.run_suite()
        self.assertEqual(full.returncode, 1, full.stdout + full.stderr)
        self.assertIn("FAIL - slow fixture must not run", full.stdout)
        self.write_test("test-cli-naming.sh", "exit 0\n")
        broken = self.run_suite(arguments=("--quick",))
        self.assertEqual(broken.returncode, 1, broken.stdout + broken.stderr)
        self.assertIn("test-cli-naming.sh-floor", broken.stdout)

    def test_unknown_options_cannot_silently_select_a_suite(self):
        for arguments in (("--quik",), ("--quick", "--full"), ("unexpected",)):
            with self.subTest(arguments=arguments):
                result = self.run_suite(arguments=arguments)
                self.assertEqual(result.returncode, 64, result.stdout + result.stderr)
                self.assertNotIn("--- tests/", result.stdout)

    def test_serial_and_parallel_preserve_totals_and_output_order(self):
        for jobs in (1, 4):
            with self.subTest(jobs=jobs):
                result = self.run_suite(jobs)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertIn(f"通过 {len(FLOORS)}，失败 0", result.stdout)
                self.assertIn(f"ok {sum(FLOORS.values())}，FAIL 0，skip 0", result.stdout)
                self.assertEqual(re.findall(r"^--- tests/(.*?)：ok ", result.stdout,
                                            re.MULTILINE), sorted(FLOORS))

    def test_parallel_workers_respect_limit(self):
        trace = self.root / "trace.log"
        for name in sorted(FLOORS, key=FLOORS.get, reverse=True)[:3]:
            body = (self.tests / name).read_text(encoding="utf-8")
            self.write_test(name, f"printf 'start {name}\\n' >>trace.log\n"
                            "sleep 0.1\n" + body +
                            f"printf 'end {name}\\n' >>trace.log\n")
        for jobs in (1, 2):
            trace.unlink(missing_ok=True)
            result = self.run_suite(jobs)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            active = maximum = 0
            for event in trace.read_text(encoding="utf-8").splitlines():
                active += 1 if event.startswith("start ") else -1
                self.assertGreaterEqual(active, 0)
                maximum = max(maximum, active)
            self.assertEqual(active, 0)
            self.assertEqual(maximum, jobs)

    def test_nonzero_exit_and_failure_line_are_both_rejected(self):
        for name, suffix in (("test-audit-fixes.sh", "exit 7\n"),
                             ("test-audit-parse.sh", "printf 'FAIL - fixture\\n'\n")):
            body = (self.tests / name).read_text(encoding="utf-8")
            self.write_test(name, body + suffix)
        result = self.run_suite()
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("退出码 7", result.stdout)
        self.assertIn("退出码为 0 但有 1 条 FAIL 断言", result.stdout)
        self.assertIn("失败：tests/test-audit-fixes.sh", result.stdout)
        self.assertIn("失败：tests/test-audit-parse.sh", result.stdout)

    def test_zero_assertions_cannot_report_success(self):
        self.write_test("test-audit-fixes.sh", "exit 0\n")
        result = self.run_suite()
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("零 ok 断言", result.stdout)
        self.assertIn("test-audit-fixes.sh-floor", result.stdout)

    def test_missing_and_unregistered_files_are_rejected(self):
        (self.tests / "test-audit-fixes.sh").unlink()
        self.write_test("test-unregistered.sh", "printf 'ok - extra\\n'\n")
        result = self.run_suite()
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("test-audit-fixes.sh-missing", result.stdout)
        self.assertIn("test-unregistered.sh-unregistered", result.stdout)

    def test_unregistered_skips_rejected_even_with_large_global_budget(self):
        for name in ("test-audit-parse.sh", "test-config-parse.sh"):
            with (self.tests / name).open("a", encoding="utf-8") as stream:
                stream.write("echo 'skip - unexpected'\n")
        result = self.run_suite(TVM_MAX_SKIP="999")
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("test-audit-parse.sh-skip", result.stdout)
        self.assertIn("test-config-parse.sh-skip", result.stdout)
        self.assertIn("失败 2", result.stdout)

    def test_root_only_skip_reasons_cannot_repeat(self):
        path = self.tests / "test-config-parse.sh"
        reason = "echo 'skip - root 下 chmod 000 仍可读，跳过不可读断言'\n"
        with path.open("a", encoding="utf-8") as stream:
            stream.write(reason)
        result = self.run_suite()
        self.assertEqual(result.returncode, int(os.geteuid() != 0), result.stdout)
        with path.open("a", encoding="utf-8") as stream:
            stream.write(reason)
        result = self.run_suite()
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn("test-config-parse.sh-skip", result.stdout)

    def test_thresholds_can_only_tighten_quick_and_full_runs(self):
        for suite, names in (("--quick", QUICK), ("--full", FLOORS)):
            minimum = sum(FLOORS[name] for name in names)
            result = self.run_suite(arguments=(suite,), TVM_MIN_OK=str(minimum + 1))
            self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
            self.assertIn("assertion-floor", result.stdout)
            result = self.run_suite(arguments=(suite,), TVM_MIN_OK="1")
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        with (self.tests / "test-config-parse.sh").open("a", encoding="utf-8") as stream:
            stream.write("echo 'skip - root 下 chmod 000 仍可读，跳过不可读断言'\n")
        result = self.run_suite(TVM_MAX_SKIP="0")
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("skip-ceiling", result.stdout)

    def test_thresholds_reject_non_decimal_values_before_running(self):
        for setting in ("TVM_MAX_SKIP", "TVM_MIN_OK"):
            for value in ("-1", "10+2", "01", "9" * 80):
                with self.subTest(setting=setting, value=value):
                    result = self.run_suite(**{setting: value})
                    self.assertEqual(result.returncode, 1, result.stdout)
                    self.assertIn(setting, result.stderr)
                    self.assertNotIn("--- tests/", result.stdout)

    def test_tap_failures_with_zero_exit_are_detected(self):
        with (self.tests / "test-audit-parse.sh").open("a", encoding="utf-8") as stream:
            stream.write("echo 'not ok 1 - failed'\n")
        result = self.run_suite()
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn("FAIL 1", result.stdout)

    def test_missing_worker_result_is_a_failure(self):
        self.write_test("test-audit-fixes.sh", 'kill -KILL "$PPID"\n')
        result = self.run_suite()
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("输出或退出码缺失或异常", result.stdout)
        self.assertIn("退出码 125", result.stdout)
        self.assertIn("FAIL 1", result.stdout)

    def test_invalid_jobs_fail_before_starting_tests(self):
        for jobs in ("0", "-1", "01", "abc", "257", "9" * 80, "1+1"):
            with self.subTest(jobs=jobs):
                result = self.run_suite(jobs)
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertIn("须为 1-256 的整数", result.stderr)
                self.assertNotIn("--- tests/", result.stdout)

    def test_reports_retain_logs_timings_and_github_summary(self):
        report = self.root / "reports"
        summary = self.root / "summary.md"
        result = subprocess.run(
            [BASH, "--noprofile", "--norc", "tests/check.sh", "--full"],
            cwd=self.root, env={**self.environment(2), "TVM_REPORT_DIR": str(report),
                                "GITHUB_STEP_SUMMARY": str(summary)},
            capture_output=True, timeout=60,
        )
        self.assertEqual(result.returncode, 0, result.stderr.decode("utf-8"))
        runs = list(report.glob("run.*"))
        self.assertEqual(len(runs), 1)
        rows = (runs[0] / "results.tsv").read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(rows), len(FLOORS) + 1)
        self.assertEqual([row.split("\t")[0] for row in rows[1:]],
                         ["tests/" + name for name in sorted(FLOORS)])
        for name, floor in FLOORS.items():
            lines = (runs[0] / f"{name}.log").read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(lines), floor)
        self.assertIn("--- tests/test-firewall-guard.sh 开始", result.stdout.decode("utf-8"))
        self.assertIn(f"Files: {len(FLOORS)}; passed: {len(FLOORS)}; failures: 0",
                      summary.read_text(encoding="utf-8"))

    @unittest.skipUnless(os.name == "posix", "POSIX process groups required")
    def test_interruption_stops_descendants_and_cleans_logs(self):
        self.write_test("test-firewall-guard.sh",
                        'printf "%s\\n" "$$" >child.pid\n'
                        'sleep 60 &\nwait\n')
        temporary = self.root / "temporary"
        temporary.mkdir()
        environment = {**self.environment(1), "TMPDIR": str(temporary)}
        child = subprocess.Popen(
            [BASH, "--noprofile", "--norc", "tests/check.sh", "--full"],
            cwd=self.root, env=environment, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        try:
            deadline = time.monotonic() + 10
            marker = self.root / "child.pid"
            while not marker.exists() and time.monotonic() < deadline:
                time.sleep(0.02)
            self.assertTrue(marker.exists())
            descendant = int(marker.read_text(encoding="utf-8").strip())
            child.send_signal(signal.SIGTERM)
            stdout, stderr = child.communicate(timeout=10)
            self.assertEqual(child.returncode, 143, (stdout, stderr))
            self.assertEqual(list(temporary.iterdir()), [])
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline:
                try:
                    os.kill(descendant, 0)
                except ProcessLookupError:
                    break
                time.sleep(0.02)
            else:
                self.fail("test descendant survived runner interruption")
        finally:
            if child.poll() is None:
                child.kill()
                child.communicate(timeout=5)


if __name__ == "__main__":
    from assertion_lines import run_tests
    run_tests()
