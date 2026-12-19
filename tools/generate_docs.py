#!/usr/bin/env python3
"""Generate the documentation appendices from rule metadata.

Three appendices are generated rather than written, because a hand-maintained catalog
drifts from the content it describes within weeks and a drifted catalog is worse than none:
it is confidently wrong. CI regenerates and diffs these files, so a rule change that is not
reflected in the documentation fails the build.

Usage:
    python tools/generate_docs.py            # write the appendices
    python tools/generate_docs.py --check    # fail if regeneration would change anything
"""

from __future__ import annotations

import argparse
import sys
from collections import Counter, defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import rulelib
from rulelib import ATLAS_TACTICS, ATTACK_TACTICS, DOCS_DIR, Rule, load_rules

GENERATED_BANNER = (
    "<!-- GENERATED FILE — do not edit by hand.\n"
    "     Produced by tools/generate_docs.py from rule metadata.\n"
    "     CI regenerates and diffs this file; edit the rules instead. -->\n")


def _escape(text: str) -> str:
    return str(text).replace("|", "\\|").replace("\n", " ").strip()


def _technique_list(rule: Rule) -> str:
    """Render a rule's technique mappings as `ID (Name)` pairs."""
    parts = [f"{t.get('id')} ({t.get('name')})" for t in rule.techniques]
    return ", ".join(parts) or "—"


def _coverage_band(rule_count: int, technique_count: int) -> str:
    if rule_count == 0:
        return "None"
    if rule_count <= 2:
        return "Low"
    if rule_count <= 4:
        return "Medium"
    if rule_count <= 6:
        return "Medium-High"
    return "High"


def _telemetry_adjustment(rules: list[Rule]) -> str:
    """Discount coverage where the rules depend on telemetry that is off by default.

    A rule whose data source is not attested as present contributes nothing in practice,
    and a coverage map that does not say so is the main reason claimed coverage and actual
    coverage differ by an order of magnitude.
    """
    if not rules:
        return "None"
    unmet = 0
    for rule in rules:
        states = [t.get("default_state") for t in rule.telemetry]
        if any(state in ("disabled", "not-installed", "not-present") for state in states):
            unmet += 1
    ratio = unmet / len(rules)
    if ratio >= 0.75:
        return "Blocked on telemetry"
    if ratio >= 0.4:
        return "Reduced"
    return "As stated"


# ------------------------------------------------------------- appendix C

def render_catalog(rules: list[Rule]) -> str:
    lines = [GENERATED_BANNER,
             "# Appendix C — Rule Catalog", "",
             f"**{len(rules)} rules** — "
             f"{sum(1 for r in rules if r.framework == 'attack')} mapped to MITRE ATT&CK "
             f"for Enterprise v19, "
             f"{sum(1 for r in rules if r.framework == 'atlas')} mapped to MITRE ATLAS.",
             "",
             "Every entry is generated from the rule file it names. The columns chosen are "
             "the ones that determine whether a rule is usable: what it targets, how "
             "durable that targeting is, what telemetry it needs, how it was validated, "
             "and what happens when it fires.",
             ""]

    for framework, tactics, heading in (
        ("attack", ATTACK_TACTICS, "MITRE ATT&CK for Enterprise (v19)"),
        ("atlas", ATLAS_TACTICS, "MITRE ATLAS"),
    ):
        subset = [r for r in rules if r.framework == framework]
        lines += [f"## {heading}", "",
                  f"{len(subset)} rules across "
                  f"{len({r.tactic_slug for r in subset})} tactics.", ""]
        grouped = rulelib.group_by_tactic(rules, framework)
        for tactic_id, tactic_name, slug in tactics:
            tactic_rules = sorted(grouped.get(slug, []), key=lambda r: r.ref)
            if not tactic_rules:
                continue
            lines += [f"### {tactic_name} ({tactic_id})", "",
                      f"{len(tactic_rules)} rules.", "",
                      "| Ref | Title | Techniques | Durability | Level | Validation | Automation |",
                      "|---|---|---|---|---|---|---|"]
            for rule in tactic_rules:
                techniques = ", ".join(rule.technique_ids) or "—"
                lines.append(
                    f"| [{rule.ref}](../{rule.relative_path}) | {_escape(rule.title)} "
                    f"| {techniques} | {rule.durability} | {rule.level} "
                    f"| {rule.validation_status} | {rule.automation_class} |")
            lines.append("")

            for rule in tactic_rules:
                lines += [f"#### {rule.ref} — {_escape(rule.title)}", "",
                          f"*{_escape(rule.data.get('description', ''))}*", "",
                          "| Property | Value |", "|---|---|",
                          f"| File | `{rule.relative_path}` |",
                          f"| Sigma ID | `{rule.uuid}` |",
                          f"| Status | {rule.status} |",
                          f"| Level | {rule.level} |",
                          f"| Durability | {rule.durability} |",
                          f"| Adversary profile | "
                          f"{', '.join(rule.meta.get('adversary_profile', []) or []) or '—'} |",
                          f"| Platforms | {', '.join(rule.platforms) or '—'} |",
                          f"| Techniques | {_technique_list(rule)} |",
                          f"| Data sources | {', '.join(rule.data_sources) or '—'} |",
                          f"| Sigma-complete | {'yes' if rule.sigma_complete else 'no'} |",
                          f"| Conversions | {', '.join(sorted(rule.conversions)) or '—'} |",
                          f"| Validation | {rule.validation_status} "
                          f"({rule.meta.get('validation', {}).get('independent_implementations', 0)} "
                          f"independent implementations) |",
                          f"| Tests | {', '.join(rule.atomic_tests) or '—'} |",
                          f"| Playbook | [{Path(rule.playbook).name}](../{rule.playbook}) |",
                          f"| SOAR entry point | `{rule.soar_entrypoint or '—'}` |",
                          f"| Automation class | {rule.automation_class} |",
                          f"| Review interval | {rule.review_interval} days |",
                          ""]
                forbidden = (rule.meta.get("tuning", {}) or {}).get("forbidden", [])
                if forbidden:
                    lines += ["**Must not be tuned by:**", ""]
                    lines += [f"- {_escape(item)}" for item in forbidden]
                    lines.append("")
    return "\n".join(lines).rstrip() + "\n"


# ------------------------------------------------------------- appendix D

def render_technique_index(rules: list[Rule]) -> str:
    index: dict[str, dict[str, object]] = {}
    for tid, name, rule in rulelib.iter_techniques(rules):
        entry = index.setdefault(tid, {"name": name, "rules": [], "framework": rule.framework})
        entry["rules"].append(rule)

    lines = [GENERATED_BANNER,
             "# Appendix D — Technique to Rule Index", "",
             f"{len(index)} distinct techniques are covered by {len(rules)} rules. "
             "A technique covered by more than one rule usually reflects the two-rule "
             "pattern in `docs/03` section 7: an inventory-boundary rule plus an "
             "anomalous-use rule for the same dual-use tooling.",
             ""]

    for framework, heading in (("attack", "MITRE ATT&CK for Enterprise (v19)"),
                               ("atlas", "MITRE ATLAS")):
        subset = {tid: entry for tid, entry in index.items()
                  if entry["framework"] == framework}
        lines += [f"## {heading}", "",
                  f"{len(subset)} techniques covered.", "",
                  "| Technique | Name | Rules | Durability |", "|---|---|---|---|"]
        for tid in sorted(subset):
            entry = subset[tid]
            rule_refs = ", ".join(
                f"[{r.ref}](../{r.relative_path})" for r in sorted(
                    entry["rules"], key=lambda r: r.ref))
            durabilities = sorted({r.durability for r in entry["rules"]})
            lines.append(f"| `{tid}` | {_escape(entry['name'])} | {rule_refs} "
                         f"| {', '.join(durabilities)} |")
        lines.append("")

    multi = {tid: entry for tid, entry in index.items() if len(entry["rules"]) > 1}
    lines += ["## Techniques with multiple rules", "",
              f"{len(multi)} techniques carry more than one rule.", ""]
    for tid in sorted(multi):
        entry = multi[tid]
        lines.append(f"- `{tid}` {_escape(entry['name'])}: "
                     + ", ".join(r.ref for r in sorted(entry["rules"], key=lambda r: r.ref)))
    lines.append("")
    return "\n".join(lines).rstrip() + "\n"


# ------------------------------------------------------------- appendix E

def render_coverage_tables(rules: list[Rule]) -> str:
    lines = [GENERATED_BANNER, "# Appendix E — Coverage Tables", "",
             "Coverage is reported two ways. The nominal column counts rules. The "
             "telemetry-adjusted column discounts rules whose data sources are off by "
             "default, because a rule with an unmet telemetry precondition contributes "
             "nothing and looks identical to a rule with no false positives.",
             ""]

    for framework, tactics, heading in (
        ("attack", ATTACK_TACTICS, "MITRE ATT&CK for Enterprise (v19)"),
        ("atlas", ATLAS_TACTICS, "MITRE ATLAS"),
    ):
        grouped = rulelib.group_by_tactic(rules, framework)
        lines += [f"## {heading}", "",
                  "| Tactic | ID | Rules | Techniques | Nominal | Telemetry-adjusted |",
                  "|---|---|---|---|---|---|"]
        for tactic_id, tactic_name, slug in tactics:
            tactic_rules = grouped.get(slug, [])
            techniques = {t for r in tactic_rules for t in r.technique_ids}
            lines.append(
                f"| {tactic_name} | `{tactic_id}` | {len(tactic_rules)} "
                f"| {len(techniques)} | {_coverage_band(len(tactic_rules), len(techniques))} "
                f"| {_telemetry_adjustment(tactic_rules)} |")
        lines.append("")

    lines += ["## Distribution by durability", "",
              "Durability is the expected useful life of a detection, set by how close its "
              "logic sits to something the technique requires rather than something the "
              "demonstration tool happened to do.",
              "", "| Durability | Rules | Share |", "|---|---|---|"]
    durability = Counter(r.durability for r in rules)
    for value in ("behavioural", "technique", "tool", "atomic"):
        count = durability.get(value, 0)
        lines.append(f"| {value} | {count} | {count / len(rules):.0%} |")
    lines.append("")

    lines += ["## Distribution by validation rigour", "",
              "| Validation | Rules | Share |", "|---|---|---|"]
    validation = Counter(r.validation_status for r in rules)
    for value, count in sorted(validation.items()):
        lines.append(f"| {value} | {count} | {count / len(rules):.0%} |")
    lines.append("")

    lines += ["## Distribution by severity", "",
              "| Level | Rules |", "|---|---|"]
    for level in ("critical", "high", "medium", "low", "informational"):
        count = sum(1 for r in rules if r.level == level)
        if count:
            lines.append(f"| {level} | {count} |")
    lines.append("")

    lines += ["## Distribution by automation class", "",
              "Automation class follows the blast-radius model in `docs/09` section 5, "
              "not detection confidence.",
              "", "| Automation class | Rules |", "|---|---|"]
    automation = Counter(r.automation_class for r in rules)
    for value in ("observe", "enrich", "contain-auto", "contain-with-approval"):
        lines.append(f"| {value} | {automation.get(value, 0)} |")
    lines.append("")

    lines += ["## Platform coverage", "", "| Platform | Rules |", "|---|---|"]
    platforms = Counter(p for r in rules for p in r.platforms)
    for platform, count in platforms.most_common():
        lines.append(f"| {platform} | {count} |")
    lines.append("")

    lines += ["## Data source dependency", "",
              "The number of rules each source unblocks is the input to the onboarding "
              "priority in `docs/04` section 10.",
              "", "| Data source | Rules depending | Default state |", "|---|---|---|"]
    sources: dict[str, set[str]] = defaultdict(set)
    states: dict[str, set[str]] = defaultdict(set)
    for rule in rules:
        for entry in rule.telemetry:
            sources[entry.get("source", "unknown")].add(rule.ref)
            states[entry.get("source", "unknown")].add(entry.get("default_state", "unknown"))
    for source, refs in sorted(sources.items(), key=lambda kv: -len(kv[1])):
        lines.append(f"| {source} | {len(refs)} | {', '.join(sorted(states[source]))} |")
    lines.append("")

    lines += ["## Playbook linkage", "",
              "| Playbook | Rules routed |", "|---|---|"]
    playbooks = Counter(r.playbook for r in rules)
    for playbook, count in sorted(playbooks.items()):
        name = Path(playbook).name
        lines.append(f"| [{name}](../{playbook}) | {count} |")
    lines.append("")

    lines += ["## Sigma expressiveness", "",
              "Rules whose real logic exceeds what Sigma expresses cleanly carry a native "
              "implementation as the authoritative version. Pretending Sigma covers "
              "everything is a common and avoidable dishonesty in public rule sets.",
              "", "| Sigma-complete | Rules | Share |", "|---|---|---|"]
    complete = sum(1 for r in rules if r.sigma_complete)
    lines.append(f"| yes | {complete} | {complete / len(rules):.0%} |")
    lines.append(f"| no | {len(rules) - complete} | "
                 f"{(len(rules) - complete) / len(rules):.0%} |")
    lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true",
                        help="fail if regeneration would change the committed files")
    args = parser.parse_args()

    rules = load_rules()
    outputs = {
        DOCS_DIR / "appendix-c-rule-catalog.md": render_catalog(rules),
        DOCS_DIR / "appendix-d-technique-index.md": render_technique_index(rules),
        DOCS_DIR / "appendix-e-coverage-tables.md": render_coverage_tables(rules),
    }

    changed = []
    for path, content in outputs.items():
        existing = path.read_text() if path.exists() else None
        if existing != content:
            changed.append(path.name)
            if not args.check:
                path.write_text(content)

    if args.check:
        if changed:
            print("generated documentation is out of date: " + ", ".join(changed))
            return 1
        print("generated documentation is current")
        return 0

    for path, content in outputs.items():
        print(f"wrote {path.relative_to(rulelib.REPO_ROOT)} "
              f"({len(content.splitlines())} lines)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
