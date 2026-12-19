#!/usr/bin/env python3
"""Render the whole portfolio as a single plain-text document.

Two problems make a naive `pandoc -t plain` unreadable, and this script solves both.

Headings: pandoc's plain writer flattens them, which loses the structure a reader needs
when scrolling a 20,000-line file. Headings are therefore extracted from the Markdown and
the corresponding lines in the plain output are re-decorated with rules and underlines, so
the hierarchy is visible without any markup.

Tables: pandoc emits simple tables when it can, and simple tables ignore --columns. A few
of the wider tables in this repository then run to 300 characters. Disabling simple and
multiline tables forces grid tables, which are the only style pandoc wraps.

It also generates the two rule-source appendices, so the text edition contains one complete
rule listing per tactic rather than only describing what a rule looks like.

Usage:
    python tools/make_plaintext.py [output.txt]
"""

from __future__ import annotations

import pathlib
import re
import subprocess
import sys

WIDTH = 96
ROOT = pathlib.Path(__file__).resolve().parents[1]

sys.path.insert(0, str(ROOT / "tools"))
from rulelib import ATLAS_TACTICS, ATTACK_TACTICS, load_rules  # noqa: E402


def rule_source_appendix(framework: str, tactics, title: str, intro: str) -> str:
    """One complete rule listing per tactic, so the contract can be read not described."""
    by_slug: dict[tuple[str, str], list] = {}
    for rule in load_rules():
        by_slug.setdefault((rule.framework, rule.tactic_slug), []).append(rule)

    lines = [f"# {title}", "", intro, ""]
    for tactic_id, name, slug in tactics:
        candidates = sorted(by_slug.get((framework, slug), []), key=lambda r: r.ref)
        if not candidates:
            continue
        chosen = candidates[0]
        lines += [
            f"## {name} ({tactic_id}) — {chosen.ref}", "",
            f"**{chosen.title}**", "",
            f"Source: `{chosen.relative_path}`", "",
            "```yaml", chosen.path.read_text(encoding="utf-8").rstrip(), "```", "",
        ]
    return "\n".join(lines)


FILES = (
    ["README.md"]
    + [f"docs/{p.name}" for p in sorted((ROOT / "docs").glob("*.md"))]
    + [f"playbooks/{p.name}" for p in sorted((ROOT / "playbooks").glob("*.md"))]
    + ["<appendix-f>", "<appendix-g>", "soar/README.md", "CONTRIBUTING.md"]
)


def strip_inline(text: str) -> str:
    """Reduce Markdown inline markup to the plain text pandoc will emit."""
    text = re.sub(r"\[([^\]]+)\]\([^)]*\)", r"\1", text)   # links
    text = text.replace("**", "").replace("`", "")
    text = re.sub(r"(?<!\w)\*(?!\s)(.+?)(?<!\s)\*(?!\w)", r"\1", text)
    return text.strip()


def headings(markdown: str) -> list[tuple[int, str]]:
    found = []
    in_fence = False
    for line in markdown.splitlines():
        if line.lstrip().startswith("```"):
            in_fence = not in_fence
            continue
        if in_fence:
            continue
        match = re.match(r"^(#{1,4})\s+(.*)$", line)
        if match:
            found.append((len(match.group(1)), strip_inline(match.group(2))))
    return found


def decorate(level: int, text: str) -> list[str]:
    if level == 1:
        return ["", "=" * WIDTH, text.upper(), "=" * WIDTH, ""]
    if level == 2:
        return ["", text, "-" * min(WIDTH, max(len(text), 8)), ""]
    if level == 3:
        return ["", f"  {text}", "  " + "." * min(WIDTH - 2, max(len(text), 6)), ""]
    return ["", f"    · {text}", ""]


def render(source: str) -> str:
    markdown = source
    markdown = re.sub(r"<!--.*?-->", "", markdown, flags=re.S)
    markdown = re.sub(r"^\[!\[.*$", "", markdown, flags=re.M)

    plain = subprocess.run(
        # Disabling simple and multiline tables forces grid tables, which are the only
        # table style pandoc wraps to --columns. Without this, wide tables run to 300+
        # characters and the text file becomes unreadable in a terminal.
        ["pandoc", "-f", "gfm", "-t", "plain-simple_tables-multiline_tables",
         f"--columns={WIDTH}"],
        input=markdown, capture_output=True, text=True, check=True).stdout

    wanted = headings(markdown)
    lookup: dict[str, list[int]] = {}
    for level, text in wanted:
        lookup.setdefault(text, []).append(level)

    out: list[str] = []
    for line in plain.splitlines():
        stripped = line.strip()
        levels = lookup.get(stripped)
        if levels:
            out.extend(decorate(levels.pop(0), stripped))
            if not levels:
                lookup.pop(stripped, None)
        else:
            out.append(line)

    # Collapse runs of blank lines introduced by the decoration.
    collapsed: list[str] = []
    for line in out:
        if not line.strip() and collapsed and not collapsed[-1].strip():
            continue
        collapsed.append(line.rstrip())
    return "\n".join(collapsed).strip("\n")


def centred(text: str) -> str:
    return text.center(WIDTH).rstrip()


def main() -> int:
    generated = {
        "<appendix-f>": rule_source_appendix(
            "attack", ATTACK_TACTICS, "Appendix F — Selected ATT&CK Rule Sources",
            "One complete rule listing per ATT&CK v19 tactic, reproduced in full so that "
            "the rule contract described in Chapter 03 can be read rather than described. "
            "The full set of 67 ATT&CK rules is in detections/attack/; the catalog in "
            "Appendix C indexes every one of them. Each listing shows all three regions of "
            "a rule: the Sigma standard fields, the portfolio metadata carrying the "
            "operational contract, and the platform conversions."),
        "<appendix-g>": rule_source_appendix(
            "atlas", ATLAS_TACTICS, "Appendix G — Selected ATLAS Rule Sources",
            "One complete rule listing per ATLAS tactic that carries coverage. These are "
            "reproduced in full because public detection content for ATLAS techniques is "
            "sparse, and the reasoning embedded in the metadata - particularly the "
            "telemetry preconditions and the forbidden tuning - is the part least likely "
            "to be found elsewhere. The full set of 30 ATLAS rules is in detections/atlas/."),
    }

    sections: list[tuple[str, str]] = []
    for rel in FILES:
        source = (generated[rel] if rel in generated
                  else (ROOT / rel).read_text(encoding="utf-8"))
        body = render(source)
        first = next((l for l in body.splitlines() if l.strip() and set(l.strip()) != {"="}), rel)
        sections.append((first.strip(), body))

    header = [
        "#" * WIDTH,
        "#" + " " * (WIDTH - 2) + "#",
        "#" + "ADVERSARY DETECTION & RESPONSE PORTFOLIO".center(WIDTH - 2) + "#",
        "#" + " " * (WIDTH - 2) + "#",
        "#" * WIDTH,
        "",
        centred("A Technical Portfolio of Independent Professional Research"),
        "",
        centred("MITRE ATT&CK v19 and MITRE ATLAS Detection Engineering"),
        centred("NIST SP 800-61r3 Incident Response Playbooks"),
        centred("Security Orchestration and Automated Response"),
        "",
        centred("Plain-text edition · 30 August 2026"),
        "",
        "-" * WIDTH,
        "",
        "  97 detection rules      67 MITRE ATT&CK v19 · 30 MITRE ATLAS",
        "  104 / 40 techniques     15 of 15 ATT&CK tactics · 14 of 16 ATLAS tactics",
        "  14 playbooks            13 incident response procedures plus a playbook standard",
        "  SOAR framework          ~7,100 LOC · 58 handlers · 287 tests · 84% coverage",
        "  Documentation           12 chapters · 7 appendices",
        "",
        "  This plain-text edition carries the complete written portfolio: every chapter,",
        "  every playbook, the generated rule catalog, technique index and coverage tables,",
        "  and one full rule listing per tactic. The machine-readable artefacts - all 97 rule",
        "  files, the Python SOAR package and the tooling - are in the repository archive.",
        "",
        "-" * WIDTH,
        "",
        "",
        "=" * WIDTH,
        "CONTENTS",
        "=" * WIDTH,
        "",
    ]

    for index, (title, _) in enumerate(sections, start=1):
        header.append(f"  {index:>2}. {title}")
    header += ["", "-" * WIDTH, ""]

    document = "\n".join(header) + "\n\n" + ("\n\n\n" + "-" * WIDTH + "\n\n\n").join(
        body for _, body in sections) + "\n"

    target = pathlib.Path(
        sys.argv[1] if len(sys.argv) > 1
        else ROOT / "build" / "Adversary-Detection-and-Response-Portfolio.txt")
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(document, encoding="utf-8")

    lines = document.count("\n")
    print(f"wrote {target}")
    print(f"  {lines:,} lines · {len(document.split()):,} words · "
          f"{len(document) / 1024:.0f} KB · {lines / 58:.0f} printed pages at 58 lines/page")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
