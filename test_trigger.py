"""Tests for the decision rules and the polling logic. No network, no scanners.

Run with: python3 -m unittest -v
"""

import contextlib
import io
import json
import unittest
from pathlib import Path

import trigger

RULES = {
    "images": ["cgr.dev/example/app:latest"],
    "min_severity": "high",
    "watch_packages": ["glibc", "openssl"],
    "registry": "cgr.dev",
    "organization": "example",
}
A, B, C = ("sha256:" + ch * 64 for ch in "abc")


def comparison(**parts):
    base = {"packages": {"changed": [], "added": [], "removed": []},
            "cves": {"fixed": [], "introduced": []}, "config": []}
    for key, value in parts.items():
        section, _, field = key.partition("_")
        if field:
            base[section][field] = value
        else:
            base[section] = value
    return base


def quiet(fn, *args, **kwargs):
    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
        return fn(*args, **kwargs)


class Decide(unittest.TestCase):
    def test_nothing_changed_is_skip(self):
        self.assertEqual(trigger.decide(comparison(), RULES)[0], "SKIP")

    def test_fixed_cve_at_threshold_is_pull(self):
        diff = comparison(cves_fixed=[{"id": "CVE-1", "severity": "High"}])
        self.assertEqual(trigger.decide(diff, RULES), ("PULL", ["fixes CVE-1 (High)"]))

    def test_fixed_cve_below_threshold_is_skip(self):
        diff = comparison(cves_fixed=[{"id": "CVE-1", "severity": "Medium"}])
        self.assertEqual(trigger.decide(diff, RULES)[0], "SKIP")

    def test_introduced_cve_is_review(self):
        diff = comparison(cves_introduced=[{"id": "CVE-2", "severity": "Critical"}])
        self.assertEqual(trigger.decide(diff, RULES)[0], "REVIEW")

    def test_watched_package_new_version_is_pull(self):
        diff = comparison(packages_changed=[{"name": "openssl", "previous": "3.0.0-r0", "current": "3.0.1-r0"}])
        self.assertEqual(trigger.decide(diff, RULES)[0], "PULL")

    def test_watched_package_rebuild_is_review(self):
        diff = comparison(packages_changed=[{"name": "glibc", "previous": "2.40-r1", "current": "2.40-r2"}])
        decision, reasons = trigger.decide(diff, RULES)
        self.assertEqual(decision, "REVIEW")
        self.assertIn("rebuilt at the same version", reasons[0])

    def test_patch_bump_in_unwatched_package_is_skip(self):
        diff = comparison(packages_changed=[{"name": "zlib", "previous": "1.3.1-r0", "current": "1.3.2-r0"}])
        self.assertEqual(trigger.decide(diff, RULES)[0], "SKIP")

    def test_minor_jump_in_unwatched_package_is_review(self):
        diff = comparison(packages_changed=[{"name": "example-server", "previous": "1.2.0-r0", "current": "1.4.0-r0"}])
        self.assertEqual(trigger.decide(diff, RULES)[0], "REVIEW")

    def test_removed_package_is_review(self):
        self.assertEqual(trigger.decide(comparison(packages_removed=["busybox"]), RULES)[0], "REVIEW")

    def test_config_change_is_review(self):
        self.assertEqual(trigger.decide(comparison(config=['User: "65532" -> "0"']), RULES)[0], "REVIEW")

    def test_pull_keeps_the_review_reasons(self):
        diff = comparison(cves_fixed=[{"id": "CVE-1", "severity": "Critical"}], packages_removed=["busybox"])
        decision, reasons = trigger.decide(diff, RULES)
        self.assertEqual(decision, "PULL")
        self.assertIn("package removed: busybox", reasons)

    def test_example_comparison_file(self):
        diff = json.loads(Path(trigger.HERE, "examples", "synthetic-comparison.json").read_text())
        decision, reasons = trigger.decide(diff, RULES)
        self.assertEqual(decision, "PULL")
        self.assertIn("fixes CVE-0000-00001 (Critical)", reasons)
        self.assertFalse(any("CVE-0000-00002" in r for r in reasons))


class Helpers(unittest.TestCase):
    def test_split_version(self):
        self.assertEqual(trigger.split_version("2.40-r2"), ("2.40", "r2"))
        self.assertEqual(trigger.split_version("1.2.3"), ("1.2.3", ""))

    def test_parse_ref(self):
        self.assertEqual(trigger.parse_ref("cgr.dev/chainguard/nginx:latest"), ("cgr.dev", "chainguard/nginx", "latest"))
        self.assertEqual(trigger.parse_ref(f"cgr.dev/chainguard/nginx@{A}"), ("cgr.dev", "chainguard/nginx", A))
        with self.assertRaises(ValueError):
            trigger.parse_ref("nginx:latest")

    def test_diff_config(self):
        old = {"User": "65532", "Entrypoint": ["/usr/sbin/nginx"], "Env": ["PATH=/usr/bin", "A=1"]}
        new = {"User": "0", "Entrypoint": ["/usr/sbin/nginx"], "Env": ["PATH=/usr/bin:/bin", "B=2"]}
        self.assertEqual(trigger.diff_config(old, new), [
            'User: "65532" -> "0"',
            "environment variable removed: A",
            "environment variable added: B",
            "environment variable changed: PATH",
        ])


class Evaluate(unittest.TestCase):
    IMAGE = "cgr.dev/example/app:latest"

    def run_eval(self, state, new, diff):
        return quiet(trigger.evaluate, self.IMAGE, new, state, RULES, None,
                     comparer=lambda *_: diff)

    def test_first_look_records_a_baseline(self):
        state = {"images": {}}
        self.assertEqual(self.run_eval(state, A, comparison())["decision"], "BASELINE")
        self.assertEqual(state["images"][self.IMAGE], {"baseline": A, "seen": A})

    def test_same_build_twice_decides_nothing(self):
        state = {"images": {self.IMAGE: {"baseline": A, "seen": A}}}
        self.assertIsNone(self.run_eval(state, A, comparison()))

    def test_skipped_builds_keep_the_baseline(self):
        state = {"images": {self.IMAGE: {"baseline": A, "seen": A}}}
        self.assertEqual(self.run_eval(state, B, comparison())["decision"], "SKIP")
        self.assertEqual(state["images"][self.IMAGE], {"baseline": A, "seen": B})

    def test_pull_moves_the_baseline(self):
        state = {"images": {self.IMAGE: {"baseline": A, "seen": B}}}
        fixed = comparison(cves_fixed=[{"id": "CVE-1", "severity": "Critical"}])
        result = self.run_eval(state, C, fixed)
        self.assertEqual((result["decision"], result["baseline_digest"]), ("PULL", A))
        self.assertEqual(state["images"][self.IMAGE], {"baseline": C, "seen": C})

    def test_a_failed_comparison_is_review(self):
        def broken(*_):
            raise RuntimeError("syft is not installed or not on the PATH")
        state = {"images": {self.IMAGE: {"baseline": A, "seen": A}}}
        result = quiet(trigger.evaluate, self.IMAGE, B, state, RULES, None, comparer=broken)
        self.assertEqual(result["decision"], "REVIEW")


class Events(unittest.TestCase):
    def test_push_of_a_watched_tag(self):
        body = {"repository": "example/app", "tag": "latest", "digest": A, "type": "manifest"}
        self.assertEqual(trigger.image_from_event(body, RULES), ("cgr.dev/example/app:latest", A))

    def test_repository_given_as_an_id_uses_the_display_name(self):
        body = {"repository": "0" * 40 + "/" + "1" * 16, "display_name": "app",
                "tag": "latest", "digest": A, "type": "manifest"}
        self.assertEqual(trigger.image_from_event(body, RULES), ("cgr.dev/example/app:latest", A))

    def test_ignored_events(self):
        base = {"repository": "example/app", "tag": "latest", "digest": A, "type": "manifest"}
        for change in ({"type": "blob"}, {"tag": ""}, {"digest": "nope"},
                       {"error": {"status": 500}}, {"repository": "example/other"}):
            self.assertIsNone(trigger.image_from_event({**base, **change}, RULES)[0], change)

    def test_token_claims(self):
        self.assertEqual(trigger.token_problem({}, RULES), "no bearer token")
        self.assertEqual(trigger.token_problem({"Authorization": "Bearer x"}, RULES), "unreadable token")


if __name__ == "__main__":
    unittest.main()
