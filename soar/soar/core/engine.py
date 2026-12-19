"""Playbook engine.

A playbook is an ordered list of steps. Each step is a callable taking a ``Context`` and
returning a ``StepResult``. The engine provides the behaviour that makes automation safe
to run against production: idempotency, bounded retries with backoff, dry-run, approval
gating through the policy engine, and an audit ledger entry for every action.

The engine is deliberately small. Complexity in an orchestration engine tends to move the
interesting logic out of the playbooks and into the framework, where it is harder to
review. Everything the engine does is something every playbook needs.
"""

from __future__ import annotations

import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable, Iterable

from soar.core.ledger import AuditLedger
from soar.models import ActionRecord, Alert, Case, Severity
from soar.policy import PolicyEngine


class ApprovalRequired(Exception):
    """Raised when a gated action is attempted without an approval token."""


class StepFailed(Exception):
    """Raised by a step to signal an unrecoverable failure."""


@dataclass
class Context:
    """Everything a step needs, and the place it records what it found."""

    alert: Alert
    case: Case
    connectors: dict[str, Any]
    ledger: AuditLedger
    policy: PolicyEngine
    run_id: str
    dry_run: bool = False
    approvals: dict[str, str] = field(default_factory=dict)
    facts: dict[str, Any] = field(default_factory=dict)
    _idempotency: set[str] = field(default_factory=set)

    # -- fact helpers -------------------------------------------------------
    def set_fact(self, key: str, value: Any) -> None:
        self.facts[key] = value
        self.ledger.append(self.run_id, "note", {"fact": key, "value": _summarise(value)})

    def fact(self, key: str, default: Any = None) -> Any:
        return self.facts.get(key, default)

    # -- action execution ---------------------------------------------------
    def execute(self, action: str, target: str, **kwargs: Any) -> ActionRecord:
        """Execute a connector action under policy, idempotency and audit.

        ``action`` is a dotted ``connector.method`` name that must be registered in
        ``soar.policy.ACTION_POLICIES``. Unregistered actions are refused: an action with
        no declared blast radius has no authority.
        """
        connector_name, _, method_name = action.partition(".")
        idem_key = f"{action}:{target}:{self.alert.fingerprint}"

        record = ActionRecord(action=action, target=target,
                              connector=connector_name, dry_run=self.dry_run)

        if idem_key in self._idempotency:
            record.complete("skipped", {"reason": "already executed in this run"})
            self.case.actions.append(record)
            self.ledger.append(self.run_id, "result", _record_payload(record))
            return record

        decision = self.policy.evaluate(action, alert=self.alert)
        self.ledger.append(self.run_id, "decision", {
            "action": action, "target": target,
            "allowed": decision.allowed,
            "requires_approval": decision.requires_approval,
            "reason": decision.reason,
        })

        if not decision.allowed:
            record.complete("failed", error=decision.reason)
            self.case.actions.append(record)
            self.ledger.append(self.run_id, "result", _record_payload(record))
            return record

        if decision.requires_approval and action not in self.approvals:
            record.status = "awaiting-approval"
            record.detail["reason"] = decision.reason
            self.case.actions.append(record)
            self.case.add_note(
                f"action {action} on {target} awaiting approval: {decision.reason}")
            self.ledger.append(self.run_id, "result", _record_payload(record))
            return record

        record.approval_ref = self.approvals.get(action)
        self.ledger.append(self.run_id, "request", _record_payload(record))

        if self.dry_run or self.policy.global_dry_run:
            record.dry_run = True
            record.complete("succeeded", {"simulated": True})
            self._idempotency.add(idem_key)
            self.case.actions.append(record)
            self.ledger.append(self.run_id, "result", _record_payload(record))
            return record

        connector = self.connectors.get(connector_name)
        if connector is None:
            record.complete("failed", error=f"no connector registered: {connector_name}")
            self.case.actions.append(record)
            self.ledger.append(self.run_id, "result", _record_payload(record))
            return record

        try:
            result = retry(lambda: getattr(connector, method_name)(target, **kwargs))
            record.complete("succeeded", {"result": _summarise(result)})
            self._idempotency.add(idem_key)
        except Exception as exc:  # noqa: BLE001 - the ledger records the failure
            record.complete("failed", error=str(exc))
        self.case.actions.append(record)
        self.ledger.append(self.run_id, "result", _record_payload(record))
        return record


@dataclass
class StepResult:
    ok: bool = True
    summary: str = ""
    facts: dict[str, Any] = field(default_factory=dict)
    stop: bool = False           # halt the playbook without marking it failed

    @classmethod
    def done(cls, summary: str = "", **facts: Any) -> "StepResult":
        return cls(ok=True, summary=summary, facts=facts)

    @classmethod
    def halt(cls, summary: str) -> "StepResult":
        return cls(ok=True, summary=summary, stop=True)

    @classmethod
    def failed(cls, summary: str) -> "StepResult":
        return cls(ok=False, summary=summary)


StepFn = Callable[[Context], StepResult]


@dataclass
class Step:
    name: str
    run: StepFn
    optional: bool = False
    description: str = ""


@dataclass
class Playbook:
    name: str
    description: str
    steps: list[Step]
    triggers: list[str] = field(default_factory=list)   # rule refs

    def __call__(self, alert: Alert, **kwargs: Any) -> "PlaybookResult":
        return Engine().run(self, alert, **kwargs)


@dataclass
class PlaybookResult:
    playbook: str
    run_id: str
    ok: bool
    case: Case
    steps: list[tuple[str, StepResult]] = field(default_factory=list)
    started_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    finished_at: datetime | None = None

    @property
    def pending_approvals(self) -> list[ActionRecord]:
        return [a for a in self.case.actions if a.status == "awaiting-approval"]

    @property
    def summary(self) -> str:
        executed = sum(1 for a in self.case.actions if a.status == "succeeded")
        pending = len(self.pending_approvals)
        return (f"{self.playbook}: {len(self.steps)} steps, {executed} actions executed, "
                f"{pending} awaiting approval, severity {self.case.severity.name}")


def retry(fn: Callable[[], Any], *, attempts: int = 3, base_delay: float = 0.05,
          retryable: tuple[type[BaseException], ...] = (TimeoutError, ConnectionError)) -> Any:
    """Bounded retry with exponential backoff.

    Only transport-level errors are retried. A connector that raises a domain error - a
    host that does not exist, an identity that cannot be disabled - is not retried, because
    repeating the call will produce the same answer and delay the rest of the playbook.
    """
    delay = base_delay
    last: BaseException | None = None
    for attempt in range(attempts):
        try:
            return fn()
        except retryable as exc:
            last = exc
            if attempt == attempts - 1:
                break
            time.sleep(delay)
            delay *= 2
    raise last if last else RuntimeError("retry exhausted without an exception")


class Engine:
    """Runs playbooks. One engine instance may run many playbooks concurrently."""

    def __init__(self, connectors: dict[str, Any] | None = None,
                 ledger: AuditLedger | None = None,
                 policy: PolicyEngine | None = None) -> None:
        self.connectors = connectors or {}
        self.ledger = ledger or AuditLedger()
        self.policy = policy or PolicyEngine()

    def run(self, playbook: Playbook, alert: Alert, *, case: Case | None = None,
            dry_run: bool = False, approvals: dict[str, str] | None = None) -> PlaybookResult:
        run_id = uuid.uuid4().hex[:16]
        case = case or Case(
            case_id=f"CASE-{run_id[:8].upper()}",
            title=alert.title,
            severity=alert.severity,
        )
        case.alerts.append(alert)
        case.playbook_runs.append(playbook.name)

        ctx = Context(
            alert=alert, case=case, connectors=self.connectors, ledger=self.ledger,
            policy=self.policy, run_id=run_id, dry_run=dry_run,
            approvals=approvals or {},
        )

        self.ledger.append(run_id, "note", {
            "event": "playbook.start", "playbook": playbook.name,
            "rule_ref": alert.rule_ref, "fingerprint": alert.fingerprint,
            "dry_run": dry_run,
        })

        result = PlaybookResult(playbook=playbook.name, run_id=run_id, ok=True, case=case)

        for step in playbook.steps:
            try:
                outcome = step.run(ctx)
            except StepFailed as exc:
                outcome = StepResult.failed(str(exc))
            except Exception as exc:  # noqa: BLE001
                outcome = StepResult.failed(f"unhandled error: {exc}")

            result.steps.append((step.name, outcome))
            ctx.facts.update(outcome.facts)
            self.ledger.append(run_id, "note", {
                "event": "step.complete", "step": step.name,
                "ok": outcome.ok, "summary": outcome.summary,
            })

            if not outcome.ok and not step.optional:
                result.ok = False
                case.add_note(f"playbook halted at step {step.name}: {outcome.summary}")
                break
            if outcome.stop:
                case.add_note(f"playbook stopped at step {step.name}: {outcome.summary}")
                break

        result.finished_at = datetime.now(timezone.utc)
        self.ledger.append(run_id, "note", {
            "event": "playbook.end", "playbook": playbook.name,
            "ok": result.ok, "severity": case.severity.name,
        })
        return result


def _record_payload(record: ActionRecord) -> dict[str, Any]:
    return {
        "action": record.action, "target": record.target, "status": record.status,
        "dry_run": record.dry_run, "approval_ref": record.approval_ref,
        "error": record.error,
    }


def _summarise(value: Any, limit: int = 400) -> Any:
    """Keep the ledger readable and avoid writing secrets or large blobs into it."""
    if isinstance(value, (str, bytes)):
        text = value.decode("utf-8", "replace") if isinstance(value, bytes) else value
        return text if len(text) <= limit else text[:limit] + f"...<{len(text)} chars>"
    if isinstance(value, dict):
        return {k: _summarise(v, 120) for k, v in list(value.items())[:20]}
    if isinstance(value, (list, tuple, set)):
        items = list(value)
        return [_summarise(v, 120) for v in items[:20]] + (
            [f"...<{len(items)} items>"] if len(items) > 20 else [])
    return value
