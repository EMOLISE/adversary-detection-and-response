"""Shared rule loading and model used by the repository tooling.

Kept separate from the validator and the generators so that all three agree on what a rule
is. Divergence between a validator's idea of a rule and a generator's is a common source of
documentation that does not match the content it describes.
"""

from __future__ import annotations

import dataclasses
import pathlib
from typing import Any, Iterator

import yaml

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]
DETECTIONS_DIR = REPO_ROOT / "detections"
PLAYBOOKS_DIR = REPO_ROOT / "playbooks"
DOCS_DIR = REPO_ROOT / "docs"
DATA_DIR = REPO_ROOT / "data"

#: ATT&CK v19 Enterprise tactics, in matrix order. v19 split the former Defense Evasion
#: tactic into Stealth (TA0005) and Defense Impairment (TA0112).
ATTACK_TACTICS: list[tuple[str, str, str]] = [
    ("TA0043", "Reconnaissance", "reconnaissance"),
    ("TA0042", "Resource Development", "resource-development"),
    ("TA0001", "Initial Access", "initial-access"),
    ("TA0002", "Execution", "execution"),
    ("TA0003", "Persistence", "persistence"),
    ("TA0004", "Privilege Escalation", "privilege-escalation"),
    ("TA0005", "Stealth", "stealth"),
    ("TA0112", "Defense Impairment", "defense-impairment"),
    ("TA0006", "Credential Access", "credential-access"),
    ("TA0007", "Discovery", "discovery"),
    ("TA0008", "Lateral Movement", "lateral-movement"),
    ("TA0009", "Collection", "collection"),
    ("TA0011", "Command and Control", "command-and-control"),
    ("TA0010", "Exfiltration", "exfiltration"),
    ("TA0040", "Impact", "impact"),
]

#: MITRE ATLAS tactics, in matrix order.
ATLAS_TACTICS: list[tuple[str, str, str]] = [
    ("AML.TA0002", "Reconnaissance", "reconnaissance"),
    ("AML.TA0003", "Resource Development", "resource-development"),
    ("AML.TA0004", "Initial Access", "initial-access"),
    ("AML.TA0000", "AI Model Access", "ai-model-access"),
    ("AML.TA0005", "Execution", "execution"),
    ("AML.TA0006", "Persistence", "persistence"),
    ("AML.TA0012", "Privilege Escalation", "privilege-escalation"),
    ("AML.TA0007", "Defense Evasion", "defense-evasion"),
    ("AML.TA0013", "Credential Access", "credential-access"),
    ("AML.TA0008", "Discovery", "discovery"),
    ("AML.TA0015", "Lateral Movement", "lateral-movement"),
    ("AML.TA0009", "Collection", "collection"),
    ("AML.TA0001", "AI Attack Staging", "ai-attack-staging"),
    ("AML.TA0014", "Command and Control", "command-and-control"),
    ("AML.TA0010", "Exfiltration", "exfiltration"),
    ("AML.TA0011", "Impact", "impact"),
]

SEVERITY_ORDER = ["informational", "low", "medium", "high", "critical"]


@dataclasses.dataclass
class Rule:
    path: pathlib.Path
    data: dict[str, Any]

    # -- convenience accessors ---------------------------------------------
    @property
    def ref(self) -> str:
        return self.meta.get("ref", "")

    @property
    def meta(self) -> dict[str, Any]:
        return self.data.get("metadata", {}) or {}

    @property
    def title(self) -> str:
        return self.data.get("title", "")

    @property
    def uuid(self) -> str:
        return str(self.data.get("id", ""))

    @property
    def status(self) -> str:
        return self.data.get("status", "")

    @property
    def level(self) -> str:
        return self.data.get("level", "")

    @property
    def framework(self) -> str:
        return self.meta.get("mitre", {}).get("framework", "attack")

    @property
    def tactic_slug(self) -> str:
        return self.path.parent.name

    @property
    def tactics(self) -> list[dict[str, str]]:
        return self.meta.get("mitre", {}).get("tactics", []) or []

    @property
    def techniques(self) -> list[dict[str, str]]:
        return self.meta.get("mitre", {}).get("techniques", []) or []

    @property
    def technique_ids(self) -> list[str]:
        return [t.get("id", "") for t in self.techniques if t.get("id")]

    @property
    def platforms(self) -> list[str]:
        return self.meta.get("platforms", []) or []

    @property
    def durability(self) -> str:
        return self.meta.get("durability", "")

    @property
    def validation_status(self) -> str:
        return self.meta.get("validation", {}).get("status", "")

    @property
    def atomic_tests(self) -> list[str]:
        return self.meta.get("validation", {}).get("atomic_tests", []) or []

    @property
    def playbook(self) -> str:
        return self.meta.get("response", {}).get("playbook", "")

    @property
    def soar_entrypoint(self) -> str:
        return self.meta.get("response", {}).get("soar_entrypoint", "")

    @property
    def automation_class(self) -> str:
        return self.meta.get("response", {}).get("automation_class", "")

    @property
    def telemetry(self) -> list[dict[str, Any]]:
        return self.meta.get("telemetry", []) or []

    @property
    def data_sources(self) -> list[str]:
        return [t.get("source", "") for t in self.telemetry if t.get("source")]

    @property
    def review_interval(self) -> int:
        return int(self.meta.get("review", {}).get("interval_days", 0) or 0)

    @property
    def sigma_complete(self) -> bool:
        expressiveness = self.meta.get("expressiveness")
        if not expressiveness:
            return True
        return bool(expressiveness.get("sigma_complete", True))

    @property
    def conversions(self) -> dict[str, str]:
        return self.data.get("conversions", {}) or {}

    @property
    def relative_path(self) -> str:
        return str(self.path.relative_to(REPO_ROOT))


def load_rules(root: pathlib.Path | None = None) -> list[Rule]:
    """Load every rule, sorted by reference so output ordering is stable."""
    root = root or DETECTIONS_DIR
    rules: list[Rule] = []
    for path in sorted(root.rglob("*.yml")):
        if "_deprecated" in path.parts:
            continue
        with path.open(encoding="utf-8") as handle:
            data = yaml.safe_load(handle)
        if isinstance(data, dict):
            rules.append(Rule(path=path, data=data))
    return sorted(rules, key=lambda r: r.ref)


def iter_techniques(rules: list[Rule]) -> Iterator[tuple[str, str, Rule]]:
    for rule in rules:
        for technique in rule.techniques:
            yield technique.get("id", ""), technique.get("name", ""), rule


def group_by_tactic(rules: list[Rule], framework: str) -> dict[str, list[Rule]]:
    tactics = ATTACK_TACTICS if framework == "attack" else ATLAS_TACTICS
    grouped: dict[str, list[Rule]] = {slug: [] for _, _, slug in tactics}
    for rule in rules:
        if rule.framework != framework:
            continue
        grouped.setdefault(rule.tactic_slug, []).append(rule)
    return grouped


def load_yaml(path: pathlib.Path) -> Any:
    if not path.exists():
        return None
    with path.open(encoding="utf-8") as handle:
        return yaml.safe_load(handle)
