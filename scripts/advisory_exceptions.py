#!/usr/bin/env python3
"""The RustSec advisories that validation accepts, and the checks that keep each one true.

An exception is one entry in scripts/advisory-exceptions.json (docs/BUILD.md).
Validation gives its identifier to cargo-audit as --ignore. That alone would hide
the advisory, so three checks go with it:

- the condition of the exception holds for the compiler that makes the build;
- the audit with the exceptions finds nothing;
- the audit without the exceptions finds exactly the advisories in the file, so
  an exception that no longer matches a finding fails and is removed.
"""

import json, re
from pathlib import Path

FILE = Path(__file__).resolve().parent / "advisory-exceptions.json"
KEYS = {"id", "package", "condition", "reason", "remove_when"}
CONDITIONS = {"stable-rustc"}


def load(path=FILE):
    entries = json.loads(Path(path).read_text())
    if not isinstance(entries, list):
        raise ValueError("advisory exceptions: a list is required")
    for e in entries:
        if not isinstance(e, dict) or set(e) != KEYS:
            raise ValueError(f"advisory exception: members must be {sorted(KEYS)}")
        if any(not isinstance(v, str) or not v.strip() for v in e.values()):
            raise ValueError(f"advisory exception {e['id']!r}: empty member")
        if not re.fullmatch(r"RUSTSEC-\d{4}-\d{4}", e["id"]):
            raise ValueError(f"advisory exception: bad identifier {e['id']!r}")
        if e["condition"] not in CONDITIONS:
            raise ValueError(
                f"advisory exception {e['id']}: unknown condition {e['condition']!r}"
            )
    if len({e["id"] for e in entries}) != len(entries):
        raise ValueError("advisory exceptions: an identifier occurs twice")
    return entries


def ignore_arguments(entries):
    return [x for e in entries for x in ("--ignore", e["id"])]


def release(rustc_vv):
    """The release of the compiler, from the text of `rustc -vV`."""
    found = re.findall(r"^release: (\S+)$", rustc_vv, re.M)
    return found[0] if len(found) == 1 else None


def stable(rustc_vv):
    """True for a stable compiler only. curve25519-dalek 4.1.3 reads the channel
    from the same text: a release with a pre-release part (nightly, beta, dev)
    is not stable."""
    r = release(rustc_vv)
    return bool(r) and re.fullmatch(r"\d+\.\d+\.\d+", r) is not None


def found(report):
    return report["vulnerabilities"]["list"]


def check(entries, rustc_vv, with_exceptions, without_exceptions):
    """Return the record for the output directory, or raise.

    with_exceptions and without_exceptions are the two cargo-audit reports
    (parsed JSON) from the same advisory database."""
    for e in entries:
        if e["condition"] == "stable-rustc" and not stable(rustc_vv):
            raise RuntimeError(
                f"{e['id']}: the exception holds for a stable compiler only; "
                f"this compiler is {release(rustc_vv)!r}"
            )
    if with_exceptions["vulnerabilities"]["found"] or found(with_exceptions):
        ids = sorted(v["advisory"]["id"] for v in found(with_exceptions))
        raise RuntimeError(f"RustSec advisories without an exception: {ids}")
    accepted = {e["id"]: e for e in entries}
    findings = found(without_exceptions)
    ids = {v["advisory"]["id"] for v in findings}
    if ids - set(accepted):
        raise RuntimeError(
            f"RustSec advisories without an exception: {sorted(ids - set(accepted))}"
        )
    if set(accepted) - ids:
        raise RuntimeError(
            "Advisory exceptions that match no finding; remove them: "
            f"{sorted(set(accepted) - ids)}"
        )
    for v in findings:
        if v["package"]["name"] != accepted[v["advisory"]["id"]]["package"]:
            raise RuntimeError(
                f"{v['advisory']['id']}: found in {v['package']['name']}, "
                "which the exception does not name"
            )
    return {
        "rustc_release": release(rustc_vv),
        "exceptions": entries,
        "findings": [
            {
                "id": v["advisory"]["id"],
                "package": v["package"]["name"],
                "version": v["package"]["version"],
                "title": v["advisory"]["title"],
                "patched": v["versions"]["patched"],
            }
            for v in findings
        ],
    }


def summary(entries):
    if not entries:
        return "passed; database revision recorded in rustsec.json"
    ids = ", ".join(e["id"] for e in entries)
    noun = "exception" if len(entries) == 1 else "exceptions"
    return (
        f"passed with {len(entries)} recorded {noun}: {ids} "
        "(docs/BUILD.md, rustsec-exceptions.json); database revision recorded "
        "in rustsec.json"
    )
