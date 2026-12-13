"""Run required pytest checks and reject skip/xfail/xpass or zero executed tests.

Invoke inside the locked backend environment, where pytest is installed. Optional
live-provider checks belong in a separate explicitly authorized job.
"""
import sys

import pytest


class RequiredChecks:
    def __init__(self):
        self.passed = 0
        self.invalid = 0

    def pytest_runtest_logreport(self, report):
        if report.skipped or hasattr(report, "wasxfail"):
            self.invalid += 1
        if report.when == "call" and report.passed and not hasattr(report, "wasxfail"):
            self.passed += 1

    def pytest_collectreport(self, report):
        if report.skipped:
            self.invalid += 1


if __name__ == "__main__":
    gate = RequiredChecks()
    code = pytest.main(["-q", *sys.argv[1:]], plugins=[gate])
    if code != 0 or gate.passed == 0 or gate.invalid:
        print(f"Required test gate failed: exit={code}, passed={gate.passed}, skipped/xfail/xpass={gate.invalid}")
        raise SystemExit(1)
    raise SystemExit(0)
