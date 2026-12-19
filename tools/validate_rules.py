#!/usr/bin/env python3
"""Validate detection rules against the repository contract.

The contract is defined in docs/03-detection-engineering-standards.md. This script enforces
the machine-checkable parts of it. The parts requiring judgement are review criteria, not
validation rules, and are listed in section 9 of that document.

The most valuable checks here are the referential integrity ones. In most programmes the
analytic lives in the SIEM, the procedure lives in a wiki and the automation lives in the
SOAR platform, with nothing enforcing that they still refer to each other six months later.
Enforcing it at CI time is a small piece of engineering with a disproportionate effect on
programme health.

Usage:
    python tools/validate_rules.py            # report errors and warnings
    python tools/validate_rules.py --strict   # treat warnings as errors
    python tools/validate_rules.py --check-ids  # identifier uniqueness only
    python tools/validate_rules.py --json     # machine-readable output
"""

from __future__ import annotations

import argparse
import importlib
import json
import re
import sys
import uuid
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
# The SOAR package lives in soar/ and is importable from the repository root so that the
# referential integrity check on metadata.response.soar_entrypoint works without an
# install step in CI.
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "soar"))

import rulelib
from rulelib import DATA_DIR, PLAYBOOKS_DIR, REPO_ROOT, Rule, load_rules, load_yaml

REQUIRED_TOP_LEVEL = [
    "title", "id", "status", "description", "references", "author", "date",
    "tags", "logsource", "detection", "falsepositives", "level", "metadata",
    "conversions",
]
REQUIRED_METADATA = [
    "ref", "durability", "adversary_profile", "platforms", "mitre", "telemetry",
    "false_positives", "tuning", "severity_model", "triage", "response",
    "validation", "review",
]
ALLOWED_STATUS = {"experimental", "test", "deprecated"}
ALLOWED_DURABILITY = {"atomic", "tool", "technique", "behavioural"}
ALLOWED_LEVEL = {"informational", "low", "medium", "high", "critical"}
ALLOWED_AUTOMATION = {"observe", "enrich", "contain-auto", "contain-with-approval"}
ALLOWED_VALIDATION = {"validated", "logic-reviewed"}
ALLOWED_VOLUME = {"very-low", "low", "medium", "high", "very-high"}
BANNED_WORDS = ("sophisticated", "advanced persistent", "next-generation", "cutting-edge")

REF_PATTERN = re.compile(r"^DE-(ATK|ATL)-\d{4}$")


class Findings:
    def __init__(self) -> None:
        self.errors: list[tuple[str, str]] = []
        self.warnings: list[tuple[str, str]] = []

    def error(self, where: str, message: str) -> None:
        self.errors.append((where, message))

    def warn(self, where: str, message: str) -> None:
        self.warnings.append((where, message))

    @property
    def ok(self) -> bool:
        return not self.errors


# --------------------------------------------------------------------- checks

def check_structure(rule: Rule, findings: Findings) -> None:
    where = rule.relative_path
    for field in REQUIRED_TOP_LEVEL:
        if field not in rule.data:
            findings.error(where, f"missing required field: {field}")
    for field in REQUIRED_METADATA:
        if field not in rule.meta:
            findings.error(where, f"missing required metadata field: {field}")

    if rule.status not in ALLOWED_STATUS:
        findings.error(where, f"status {rule.status!r} not in {sorted(ALLOWED_STATUS)}")
    if rule.status == "stable":
        findings.error(where, "status 'stable' is not permitted in this repository")
    if rule.level not in ALLOWED_LEVEL:
        findings.error(where, f"level {rule.level!r} not in {sorted(ALLOWED_LEVEL)}")
    if rule.durability not in ALLOWED_DURABILITY:
        findings.error(where, f"durability {rule.durability!r} is not a permitted value")
    if rule.durability == "atomic":
        findings.warn(where, "atomic durability: indicator matching belongs in a threat "
                             "intelligence platform, not in a detection rule")

    if not REF_PATTERN.match(rule.ref):
        findings.error(where, f"ref {rule.ref!r} does not match DE-ATK-nnnn / DE-ATL-nnnn")
    try:
        parsed = uuid.UUID(rule.uuid)
        if parsed.version != 4 and parsed.version != 5:
            findings.warn(where, f"rule id is UUID version {parsed.version}")
    except (ValueError, AttributeError):
        findings.error(where, f"id {rule.uuid!r} is not a valid UUID")

    if len(rule.title) > 120:
        findings.error(where, f"title exceeds 120 characters ({len(rule.title)})")
    title_lower = rule.title.lower()
    if re.search(r"\bt\d{4}(\.\d{3})?\b", title_lower):
        findings.error(where, "title contains a technique ID; the mapping belongs in metadata")
    for word in BANNED_WORDS:
        if word in title_lower or word in rule.data.get("description", "").lower():
            findings.warn(where, f"marketing language in rule text: {word!r}")

    if not rule.data.get("references"):
        findings.error(where, "references must contain at least one entry")


def check_contract(rule: Rule, findings: Findings) -> None:
    """The six clauses of the rule contract, docs/03 section 2."""
    where = rule.relative_path
    meta = rule.meta

    rationale = " ".join(str(v) for v in (
        rule.data.get("description", ""), meta.get("rationale", "")))
    if len(rationale.strip()) < 120:
        findings.warn(where, "clause 1: description and rationale are thin (<120 chars)")

    telemetry = rule.telemetry
    if not telemetry:
        findings.error(where, "clause 2: telemetry must contain at least one source")
    for entry in telemetry:
        for field in ("source", "identifier", "default_state", "fields_used", "volume_class"):
            if field not in entry:
                findings.error(where, f"clause 2: telemetry entry missing {field}")
        if entry.get("volume_class") not in ALLOWED_VOLUME:
            findings.error(
                where, f"clause 2: volume_class {entry.get('volume_class')!r} invalid")
        if entry.get("default_state") in ("disabled", "not-installed", "not-present",
                                          "partial") and not entry.get("enabling_config"):
            findings.error(
                where,
                f"clause 2: {entry.get('source')} is not on by default and has no "
                "enabling_config; a rule with an unmet telemetry precondition is a "
                "logging requirement, not a detection")

    if not meta.get("false_positives"):
        findings.error(where, "clause 3: false_positives must contain at least one entry")
    for entry in meta.get("false_positives", []):
        for field in ("source", "discriminator", "handling"):
            if field not in entry:
                findings.error(where, f"clause 3: false positive entry missing {field}")
    tuning = meta.get("tuning", {}) or {}
    if tuning.get("permitted") and not tuning.get("forbidden"):
        findings.error(
            where,
            "clause 3: tuning.permitted without tuning.forbidden. The forbidden list is "
            "what stops a good rule being destroyed by an exclusion added under volume "
            "pressure")

    triage = meta.get("triage", []) or []
    if len(triage) < 2:
        findings.error(where, "clause 4: triage must contain at least two ordered steps")
    for step in triage:
        for field in ("step", "question", "data"):
            if field not in step:
                findings.error(where, f"clause 4: triage step missing {field}")

    response = meta.get("response", {}) or {}
    if not response.get("playbook"):
        findings.error(where, "clause 5: response.playbook is required")
    if response.get("automation_class") not in ALLOWED_AUTOMATION:
        findings.error(
            where, f"clause 5: automation_class {response.get('automation_class')!r} invalid")

    validation = meta.get("validation", {}) or {}
    if validation.get("status") not in ALLOWED_VALIDATION:
        findings.error(
            where, f"clause 6: validation.status {validation.get('status')!r} invalid")
    if validation.get("status") == "validated":
        if int(validation.get("independent_implementations", 0) or 0) < 2:
            findings.error(
                where,
                "clause 6: 'validated' requires at least two independent implementations. "
                "Single-implementation validation systematically overstates coverage")
        if not validation.get("atomic_tests"):
            findings.error(where, "clause 6: 'validated' requires a recorded test")


def check_mapping(rule: Rule, pins: dict[str, dict[str, str]], findings: Findings) -> None:
    where = rule.relative_path
    mitre = rule.meta.get("mitre", {}) or {}
    framework = mitre.get("framework")
    if framework not in ("attack", "atlas"):
        findings.error(where, f"mitre.framework {framework!r} must be attack or atlas")
        return

    tactic_slugs = {slug for _, _, slug in (
        rulelib.ATTACK_TACTICS if framework == "attack" else rulelib.ATLAS_TACTICS)}
    if rule.tactic_slug not in tactic_slugs:
        findings.error(
            where, f"directory {rule.tactic_slug!r} is not a {framework} tactic slug")
    if framework == "attack" and rule.tactic_slug == "defense-evasion":
        findings.error(
            where,
            "ATT&CK v19 split Defense Evasion into Stealth and Defense Impairment; "
            "use the post-split slug")

    pinned = pins.get(framework, {})
    for technique in rule.techniques:
        tid, name = technique.get("id"), technique.get("name")
        if tid not in pinned:
            findings.error(
                where,
                f"technique {tid} is not in the pinned {framework} reference; adding it "
                "must be a deliberate commit")
        elif pinned[tid] != name:
            findings.error(
                where,
                f"technique {tid} name {name!r} differs from the pinned name "
                f"{pinned[tid]!r}; this is how upstream renames are caught")

    tags = rule.data.get("tags", []) or []
    if not any(str(t).startswith(f"{framework}.") for t in tags):
        findings.warn(where, f"no {framework}.* tag present")


def check_references(rule: Rule, atomic_index: dict[str, Any],
                     findings: Findings) -> None:
    where = rule.relative_path

    playbook = rule.playbook
    if playbook and not (REPO_ROOT / playbook).exists():
        findings.error(where, f"response.playbook does not resolve: {playbook}")

    entrypoint = rule.soar_entrypoint
    if entrypoint:
        module_path, _, symbol = entrypoint.rpartition(".")
        try:
            module = importlib.import_module(module_path)
            if not hasattr(module, symbol):
                findings.error(
                    where, f"soar_entrypoint symbol not found: {entrypoint}")
        except ImportError as exc:
            findings.error(where, f"soar_entrypoint module not importable: {exc}")

    for test in rule.atomic_tests:
        if test not in atomic_index:
            findings.error(
                where, f"validation.atomic_tests references unknown test {test!r}")


def check_logic(rule: Rule, findings: Findings) -> None:
    where = rule.relative_path
    detection = rule.data.get("detection", {}) or {}
    if "condition" not in detection:
        findings.error(where, "detection block has no condition")
        return

    selections = [k for k in detection if k not in ("condition", "timeframe")]
    positives = [s for s in selections if not s.startswith("filter")]
    if not positives:
        findings.error(
            where,
            "detection is built entirely from filters; logic must start from a positive "
            "selection (docs/03 section 5.1)")

    if not rule.conversions:
        findings.error(where, "at least one platform conversion is required")
    expressiveness = rule.meta.get("expressiveness")
    if expressiveness and not expressiveness.get("sigma_complete", True):
        authoritative = expressiveness.get("authoritative_implementation", "")
        key = authoritative.split(".")[-1]
        if key not in rule.conversions:
            findings.error(
                where,
                f"authoritative_implementation {authoritative!r} is not present in "
                "conversions")
        if not expressiveness.get("reason"):
            findings.error(where, "expressiveness block requires a reason")

    body = str(detection)
    for match in re.finditer(r"\|re:\s*'([^']+)'", body):
        pattern = match.group(1)
        if not (pattern.startswith("^") or pattern.startswith("(?i)^")):
            findings.warn(where, f"unanchored regular expression: {pattern[:40]}")

    if "timeframe" in detection and not rule.meta.get("expressiveness"):
        findings.warn(
            where,
            "rule uses a timeframe but does not declare expressiveness; windowed logic is "
            "rarely fully expressible in Sigma")


def check_review(rule: Rule, findings: Findings) -> None:
    where = rule.relative_path
    review = rule.meta.get("review", {}) or {}
    interval = int(review.get("interval_days", 0) or 0)
    if not interval:
        findings.error(where, "review.interval_days is required")
    if rule.framework == "atlas" and interval > 90:
        findings.error(
            where,
            "ATLAS-mapped rules require a review interval of 90 days or less; the "
            "taxonomy and the techniques are moving faster than ATT&CK")
    if rule.status == "experimental" and interval > 180:
        findings.warn(where, "experimental rule with a review interval over 180 days")
    if not review.get("owner"):
        findings.error(where, "review.owner is required")


def check_uniqueness(rules: list[Rule], findings: Findings) -> None:
    for field, values in (
        ("ref", [r.ref for r in rules]),
        ("id", [r.uuid for r in rules]),
        ("title", [r.title for r in rules]),
        ("path", [r.relative_path for r in rules]),
    ):
        duplicates = [value for value, count in Counter(values).items() if count > 1]
        for value in duplicates:
            findings.error("repository", f"duplicate {field}: {value!r}")


def check_coverage_consistency(rules: list[Rule], findings: Findings) -> None:
    """Cross-cutting sanity checks on the rule set as a whole."""
    by_playbook: dict[str, int] = defaultdict(int)
    for rule in rules:
        by_playbook[rule.playbook] += 1
    for playbook in sorted(PLAYBOOKS_DIR.glob("PB-*.md")):
        relative = str(playbook.relative_to(REPO_ROOT))
        if relative.endswith("PB-0000-playbook-standard.md"):
            continue
        if by_playbook.get(relative, 0) == 0:
            findings.warn(
                "repository",
                f"playbook {playbook.name} is not referenced by any rule")

    validated = sum(1 for r in rules if r.validation_status == "validated")
    if validated and validated / len(rules) > 0.95:
        findings.warn(
            "repository",
            "over 95% of rules claim 'validated'; verify the claim is supported rather "
            "than aspirational")


# ----------------------------------------------------------------------- main

def load_pins() -> dict[str, dict[str, str]]:
    pins: dict[str, dict[str, str]] = {}
    for framework, filename in (("attack", "attack_v19_techniques.json"),
                                ("atlas", "atlas_techniques.json")):
        path = DATA_DIR / filename
        if path.exists():
            pins[framework] = json.loads(path.read_text())["techniques"]
        else:
            pins[framework] = {}
    return pins


def load_atomic_index() -> dict[str, Any]:
    data = load_yaml(REPO_ROOT / "tests" / "atomic" / "index.yml")
    return (data or {}).get("tests", {})


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--strict", action="store_true",
                        help="treat warnings as errors")
    parser.add_argument("--check-ids", action="store_true",
                        help="check identifier uniqueness only")
    parser.add_argument("--json", action="store_true", help="machine-readable output")
    args = parser.parse_args()

    rules = load_rules()
    findings = Findings()

    if not rules:
        print("no rules found", file=sys.stderr)
        return 1

    check_uniqueness(rules, findings)
    if not args.check_ids:
        pins = load_pins()
        atomic_index = load_atomic_index()
        for rule in rules:
            check_structure(rule, findings)
            check_contract(rule, findings)
            check_mapping(rule, pins, findings)
            check_references(rule, atomic_index, findings)
            check_logic(rule, findings)
            check_review(rule, findings)
        check_coverage_consistency(rules, findings)

    if args.json:
        print(json.dumps({
            "rules": len(rules),
            "errors": [{"where": w, "message": m} for w, m in findings.errors],
            "warnings": [{"where": w, "message": m} for w, m in findings.warnings],
        }, indent=2))
    else:
        for where, message in findings.errors:
            print(f"ERROR   {where}: {message}")
        for where, message in findings.warnings:
            print(f"WARNING {where}: {message}")
        print(f"\n{len(rules)} rules checked — "
              f"{len(findings.errors)} errors, {len(findings.warnings)} warnings")

    if findings.errors:
        return 1
    if args.strict and findings.warnings:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
