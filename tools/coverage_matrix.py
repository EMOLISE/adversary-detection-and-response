#!/usr/bin/env python3
"""Build ATT&CK Navigator layers and a prioritised gap analysis.

Two outputs:

* Navigator layer files under ``data/navigator/`` for visual coverage review.
* A gap analysis ranking uncovered or thinly covered techniques by the prioritisation
  function in ``docs/05-attack-coverage-analysis.md`` section 6.

The scoring deliberately distinguishes nominal from telemetry-adjusted coverage. A rule
whose data source is off by default scores lower, because in practice it contributes
nothing while still occupying a cell on the heatmap.

Usage:
    python tools/coverage_matrix.py --navigator      # write layer files
    python tools/coverage_matrix.py --gaps           # print the gap analysis
    python tools/coverage_matrix.py --summary        # print a coverage summary
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import rulelib
from rulelib import ATLAS_TACTICS, ATTACK_TACTICS, DATA_DIR, Rule, load_rules

NAVIGATOR_DIR = DATA_DIR / "navigator"

#: Navigator gradient: red through amber to green as coverage improves.
GRADIENT = ["#ff6666", "#ffe766", "#8ec843"]


def technique_score(rules: list[Rule]) -> int:
    """Score a technique 0-100 from the rules covering it.

    Inputs, in order of weight:

    * how many rules cover it (with diminishing returns after three);
    * how durable those rules are, since a tool-keyed rule has a short useful life;
    * whether validation was multi-implementation;
    * whether the telemetry those rules need is on by default.

    The last input is what makes the score honest. Nominal coverage counts rules;
    a rule that cannot fire because its source is not collected is not coverage.
    """
    if not rules:
        return 0
    score = min(len(rules), 3) * 15                    # 15-45

    durability_weight = {"behavioural": 25, "technique": 20, "tool": 8, "atomic": 2}
    score += max(durability_weight.get(r.durability, 0) for r in rules)

    if any(r.validation_status == "validated" for r in rules):
        score += 15
    if any(int((r.meta.get("validation", {}) or {}).get(
            "independent_implementations", 0) or 0) >= 3 for r in rules):
        score += 5

    telemetry_ready = 0
    for rule in rules:
        states = [t.get("default_state") for t in rule.telemetry]
        if all(state in ("enabled", "partial") for state in states):
            telemetry_ready += 1
    score += int(10 * telemetry_ready / len(rules))

    return max(0, min(100, score))


def build_layer(rules: list[Rule], framework: str) -> dict:
    by_technique: dict[str, list[Rule]] = defaultdict(list)
    for rule in rules:
        if rule.framework != framework:
            continue
        for tid in rule.technique_ids:
            by_technique[tid].append(rule)

    techniques = []
    for tid, covering in sorted(by_technique.items()):
        score = technique_score(covering)
        comment_lines = [f"{r.ref}: {r.title}" for r in sorted(covering, key=lambda r: r.ref)]
        comment_lines.append(
            "telemetry: " + ", ".join(sorted({
                f"{t.get('source')} ({t.get('default_state')})"
                for r in covering for t in r.telemetry})))
        techniques.append({
            "techniqueID": tid,
            "score": score,
            "color": "",
            "comment": "\n".join(comment_lines),
            "enabled": True,
            "metadata": [
                {"name": "rules", "value": str(len(covering))},
                {"name": "durability",
                 "value": ", ".join(sorted({r.durability for r in covering}))},
                {"name": "validation",
                 "value": ", ".join(sorted({r.validation_status for r in covering}))},
            ],
            "showSubtechniques": True,
        })

    domain = "enterprise-attack" if framework == "attack" else "atlas"
    version = "19" if framework == "attack" else "current"
    return {
        "name": f"Detection Portfolio Coverage — {framework.upper()}",
        "versions": {"attack": version, "navigator": "5.1.0", "layer": "4.5"},
        "domain": domain,
        "description": (
            "Coverage generated from rule metadata by tools/coverage_matrix.py. Score "
            "combines rule count, durability, validation rigour and telemetry readiness; "
            "see the docstring in that file for the weighting."),
        "filters": {"platforms": sorted({p for r in rules for p in r.platforms})},
        "sorting": 0,
        "layout": {"layout": "side", "showID": True, "showName": True},
        "hideDisabled": False,
        "techniques": techniques,
        "gradient": {"colors": GRADIENT, "minValue": 0, "maxValue": 100},
        "legendItems": [
            {"label": "0-40 thin or telemetry-blocked", "color": GRADIENT[0]},
            {"label": "41-70 partial", "color": GRADIENT[1]},
            {"label": "71-100 solid", "color": GRADIENT[2]},
        ],
        "showTacticRowBackground": True,
        "tacticRowBackground": "#dddddd",
        "selectTechniquesAcrossTactics": True,
    }


def gap_analysis(rules: list[Rule], framework: str) -> list[dict]:
    """Rank covered techniques by weakness, and list tactics with thin coverage.

    This deliberately does not enumerate every uncovered technique in the framework.
    A list of 200 uncovered techniques is not a plan; a short list of the weakest covered
    ones plus an argued statement of the deliberate gaps is.
    """
    tactics = ATTACK_TACTICS if framework == "attack" else ATLAS_TACTICS
    grouped = rulelib.group_by_tactic(rules, framework)

    findings = []
    for tactic_id, tactic_name, slug in tactics:
        tactic_rules = grouped.get(slug, [])
        by_technique: dict[str, list[Rule]] = defaultdict(list)
        for rule in tactic_rules:
            for tid in rule.technique_ids:
                by_technique[tid].append(rule)
        weakest = sorted(
            ((tid, technique_score(covering)) for tid, covering in by_technique.items()),
            key=lambda item: item[1])[:3]
        findings.append({
            "tactic": tactic_name,
            "tactic_id": tactic_id,
            "rules": len(tactic_rules),
            "techniques": len(by_technique),
            "mean_score": round(
                sum(technique_score(v) for v in by_technique.values())
                / max(len(by_technique), 1), 1),
            "weakest": weakest,
        })
    return sorted(findings, key=lambda f: (f["rules"], f["mean_score"]))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--navigator", action="store_true", help="write layer files")
    parser.add_argument("--gaps", action="store_true", help="print the gap analysis")
    parser.add_argument("--summary", action="store_true", help="print a coverage summary")
    args = parser.parse_args()
    if not any((args.navigator, args.gaps, args.summary)):
        args.summary = True

    rules = load_rules()

    if args.navigator:
        NAVIGATOR_DIR.mkdir(parents=True, exist_ok=True)
        for framework in ("attack", "atlas"):
            layer = build_layer(rules, framework)
            path = NAVIGATOR_DIR / f"{framework}-coverage.json"
            path.write_text(json.dumps(layer, indent=2) + "\n")
            print(f"wrote {path.relative_to(rulelib.REPO_ROOT)} "
                  f"({len(layer['techniques'])} techniques)")

    if args.summary:
        for framework in ("attack", "atlas"):
            subset = [r for r in rules if r.framework == framework]
            techniques = {t for r in subset for t in r.technique_ids}
            scores = []
            by_technique: dict[str, list[Rule]] = defaultdict(list)
            for rule in subset:
                for tid in rule.technique_ids:
                    by_technique[tid].append(rule)
            for covering in by_technique.values():
                scores.append(technique_score(covering))
            mean = sum(scores) / max(len(scores), 1)
            print(f"{framework}: {len(subset)} rules, {len(techniques)} techniques, "
                  f"mean technique score {mean:.1f}")

    if args.gaps:
        for framework in ("attack", "atlas"):
            print(f"\n=== {framework.upper()} gap analysis (weakest tactics first) ===")
            for finding in gap_analysis(rules, framework):
                weakest = ", ".join(f"{tid} ({score})" for tid, score in finding["weakest"])
                print(f"{finding['tactic']:<24} {finding['tactic_id']:<12} "
                      f"rules={finding['rules']:<3} techniques={finding['techniques']:<3} "
                      f"mean={finding['mean_score']:<6} weakest: {weakest or '—'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
