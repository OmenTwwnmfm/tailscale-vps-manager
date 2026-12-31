"""Emit one result per unittest case for tests/check.sh, including skipped cases."""
import sys
import unittest


class AssertionLinesResult(unittest.TextTestResult):
    def addSuccess(self, test):
        super().addSuccess(test)
        self.stream.writeln(f"ok - {test.id()}")

    def addFailure(self, test, err):
        super().addFailure(test, err)
        self.stream.writeln(f"FAIL - {test.id()}")

    def addError(self, test, err):
        super().addError(test, err)
        self.stream.writeln(f"FAIL - {test.id()}")

    def addSubTest(self, test, subtest, err):
        super().addSubTest(test, subtest, err)
        if err is not None:
            self.stream.writeln(f"FAIL - {subtest.id()}")

    def addSkip(self, test, reason):
        super().addSkip(test, reason)
        self.stream.writeln(f"skip - {test.id()}: {reason}")


def run_tests():
    unittest.main(testRunner=unittest.TextTestRunner(
        stream=sys.stdout, resultclass=AssertionLinesResult, verbosity=0,
    ))
