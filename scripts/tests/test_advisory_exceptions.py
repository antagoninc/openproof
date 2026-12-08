"""Advisory exceptions: the file, its conditions, and the comparison with the audit."""

import json, sys, tempfile, unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
import advisory_exceptions as ae

STABLE = "rustc 1.92.0 (ded5c06cf 2025-12-08)\nbinary: rustc\nrelease: 1.92.0\n"
ENTRY = {
    "id": "RUSTSEC-2026-0620",
    "package": "curve25519-dalek",
    "condition": "stable-rustc",
    "reason": "synthetic",
    "remove_when": "synthetic",
}


def report(*findings):
    return {
        "vulnerabilities": {
            "found": bool(findings),
            "list": [
                {
                    "advisory": {"id": i, "title": "synthetic"},
                    "package": {"name": p, "version": "1.0.0"},
                    "versions": {"patched": [">= 2.0.0"]},
                }
                for i, p in findings
            ],
        }
    }


FOUND = ("RUSTSEC-2026-0620", "curve25519-dalek")


class File(unittest.TestCase):
    def load(self, value):
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "exceptions.json"
            f.write_text(json.dumps(value))
            return ae.load(f)

    def test_the_committed_file_is_valid_and_each_exception_is_in_the_build_guide(self):
        guide = (ROOT / "docs/BUILD.md").read_text()
        for e in ae.load():
            self.assertIn(e["id"], guide)
            self.assertIn(e["package"], guide)

    def test_a_valid_entry_and_its_arguments(self):
        self.assertEqual(self.load([ENTRY]), [ENTRY])
        self.assertEqual(ae.ignore_arguments([ENTRY]), ["--ignore", ENTRY["id"]])
        self.assertEqual(self.load([]), [])
        self.assertEqual(ae.ignore_arguments([]), [])

    def test_refused_files(self):
        for bad in [
            {"id": ENTRY["id"]},
            [dict(ENTRY, condition="always")],
            [dict(ENTRY, id="CVE-2026-0001")],
            [dict(ENTRY, reason=" ")],
            [dict(ENTRY, extra="x")],
            [{k: v for k, v in ENTRY.items() if k != "remove_when"}],
            [ENTRY, dict(ENTRY)],
            ["RUSTSEC-2026-0620"],
        ]:
            with self.assertRaises(ValueError, msg=bad):
                self.load(bad)


class Compiler(unittest.TestCase):
    def test_only_a_release_without_a_pre_release_part_is_stable(self):
        self.assertTrue(ae.stable(STABLE))
        for release in [
            "1.94.0-nightly",
            "1.93.0-beta.3",
            "1.95.0-dev",
            "1.92",
            "nightly",
        ]:
            text = STABLE.replace("release: 1.92.0", "release: " + release)
            self.assertFalse(ae.stable(text), release)
        self.assertFalse(ae.stable("rustc 1.92.0\n"))
        self.assertFalse(ae.stable(STABLE + "release: 1.92.0\n"))


class Check(unittest.TestCase):
    def test_the_accepted_finding_gives_a_record(self):
        record = ae.check([ENTRY], STABLE, report(), report(FOUND))
        self.assertEqual(record["rustc_release"], "1.92.0")
        self.assertEqual([f["id"] for f in record["findings"]], [ENTRY["id"]])
        self.assertEqual(record["exceptions"], [ENTRY])
        self.assertEqual(ae.check([], STABLE, report(), report())["findings"], [])

    def test_a_compiler_that_is_not_stable_is_refused(self):
        nightly = STABLE.replace("release: 1.92.0", "release: 1.94.0-nightly")
        with self.assertRaisesRegex(RuntimeError, "stable compiler only"):
            ae.check([ENTRY], nightly, report(), report(FOUND))

    def test_a_finding_without_an_exception_is_refused(self):
        other = ("RUSTSEC-2026-0650", "serde_json")
        with self.assertRaisesRegex(RuntimeError, "without an exception"):
            ae.check([ENTRY], STABLE, report(other), report(FOUND, other))
        with self.assertRaisesRegex(RuntimeError, "without an exception"):
            ae.check([ENTRY], STABLE, report(), report(FOUND, other))
        with self.assertRaisesRegex(RuntimeError, "without an exception"):
            ae.check([], STABLE, report(), report(FOUND))

    def test_an_exception_that_matches_no_finding_is_refused(self):
        with self.assertRaisesRegex(RuntimeError, "match no finding"):
            ae.check([ENTRY], STABLE, report(), report())

    def test_an_exception_for_another_package_is_refused(self):
        with self.assertRaisesRegex(RuntimeError, "does not name"):
            ae.check([ENTRY], STABLE, report(), report((ENTRY["id"], "ed25519-dalek")))

    def test_the_summary_names_each_exception(self):
        self.assertIn(ENTRY["id"], ae.summary([ENTRY]))
        self.assertIn("1 recorded exception:", ae.summary([ENTRY]))
        two = [ENTRY, dict(ENTRY, id="RUSTSEC-2026-0001")]
        self.assertIn("2 recorded exceptions:", ae.summary(two))
        self.assertNotIn("exception", ae.summary([]))


if __name__ == "__main__":
    unittest.main()
