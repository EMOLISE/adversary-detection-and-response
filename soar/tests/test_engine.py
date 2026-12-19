import pytest

from soar.core.engine import (
    Context, Engine, Playbook, Step, StepResult, StepFailed, retry,
)
from soar.models import Alert, Asset, Identity, Severity


def _pb(*steps, name="test/playbook"):
    return Playbook(name=name, description="test", steps=list(steps))


def test_engine_runs_steps_in_order(engine, alert):
    order = []
    pb = _pb(
        Step("one", lambda c: (order.append("one"), StepResult.done())[1]),
        Step("two", lambda c: (order.append("two"), StepResult.done())[1]),
    )
    result = engine.run(pb, alert)
    assert result.ok and order == ["one", "two"]


def test_failed_required_step_halts_the_playbook(engine, alert):
    reached = []
    pb = _pb(
        Step("bad", lambda c: StepResult.failed("nope")),
        Step("after", lambda c: (reached.append(1), StepResult.done())[1]),
    )
    result = engine.run(pb, alert)
    assert not result.ok and reached == []


def test_failed_optional_step_does_not_halt(engine, alert):
    reached = []
    pb = _pb(
        Step("bad", lambda c: StepResult.failed("nope"), optional=True),
        Step("after", lambda c: (reached.append(1), StepResult.done())[1]),
    )
    result = engine.run(pb, alert)
    assert result.ok and reached == [1]


def test_step_exception_is_captured_not_propagated(engine, alert):
    def boom(ctx):
        raise RuntimeError("kaboom")

    result = engine.run(_pb(Step("boom", boom)), alert)
    assert not result.ok
    assert "kaboom" in result.steps[0][1].summary


def test_step_failed_exception_is_treated_as_failure(engine, alert):
    def boom(ctx):
        raise StepFailed("explicit failure")

    result = engine.run(_pb(Step("boom", boom)), alert)
    assert not result.ok


def test_halt_stops_without_failing(engine, alert):
    reached = []
    pb = _pb(
        Step("stop", lambda c: StepResult.halt("nothing to do")),
        Step("after", lambda c: (reached.append(1), StepResult.done())[1]),
    )
    result = engine.run(pb, alert)
    assert result.ok and reached == []


def test_auto_approved_action_executes(engine, alert):
    pb = _pb(Step("isolate",
                  lambda c: StepResult.done(status=c.execute(
                      "edr.isolate_host", "WKSTN-001").status)))
    result = engine.run(pb, alert)
    assert result.case.actions[0].status == "succeeded"


def test_gated_action_awaits_approval(engine, alert):
    pb = _pb(Step("kill",
                  lambda c: StepResult.done(status=c.execute(
                      "edr.kill_process", "WKSTN-001", pid=1).status)))
    result = engine.run(pb, alert)
    assert result.pending_approvals
    assert result.case.actions[0].status == "awaiting-approval"


def test_supplied_approval_unblocks_a_gated_action(engine, alert):
    pb = _pb(Step("kill",
                  lambda c: StepResult.done(status=c.execute(
                      "edr.kill_process", "WKSTN-001", pid=1).status)))
    result = engine.run(pb, alert, approvals={"edr.kill_process": "APPR-1"})
    assert result.case.actions[0].status == "succeeded"
    assert result.case.actions[0].approval_ref == "APPR-1"


def test_dry_run_marks_actions_simulated_and_calls_nothing(engine, alert, transport):
    pb = _pb(Step("isolate",
                  lambda c: StepResult.done(status=c.execute(
                      "edr.isolate_host", "WKSTN-001").status)))
    before = len(transport.calls)
    result = engine.run(pb, alert, dry_run=True)
    assert result.case.actions[0].dry_run
    assert result.case.actions[0].status == "succeeded"
    assert len(transport.calls) == before


def test_idempotency_skips_a_repeated_action(engine, alert):
    def twice(ctx):
        first = ctx.execute("edr.isolate_host", "WKSTN-001")
        second = ctx.execute("edr.isolate_host", "WKSTN-001")
        return StepResult.done(first=first.status, second=second.status)

    result = engine.run(_pb(Step("twice", twice)), alert)
    statuses = [a.status for a in result.case.actions]
    assert statuses == ["succeeded", "skipped"]


def test_unregistered_action_fails_closed(engine, alert):
    pb = _pb(Step("bad",
                  lambda c: StepResult.done(status=c.execute("edr.nuke", "x").status)))
    result = engine.run(pb, alert)
    assert result.case.actions[0].status == "failed"


def test_ledger_records_request_and_result(engine, alert):
    pb = _pb(Step("isolate", lambda c: StepResult.done(
        status=c.execute("edr.isolate_host", "WKSTN-001").status)))
    engine.run(pb, alert)
    kinds = [e.kind for e in engine.ledger]
    assert "decision" in kinds and "request" in kinds and "result" in kinds
    assert engine.ledger.verify()


def test_retry_retries_transport_errors_then_succeeds():
    attempts = {"n": 0}

    def flaky():
        attempts["n"] += 1
        if attempts["n"] < 3:
            raise ConnectionError("transient")
        return "ok"

    assert retry(flaky, base_delay=0) == "ok"
    assert attempts["n"] == 3


def test_retry_does_not_retry_domain_errors():
    attempts = {"n": 0}

    def bad():
        attempts["n"] += 1
        raise ValueError("no such host")

    with pytest.raises(ValueError):
        retry(bad, base_delay=0)
    assert attempts["n"] == 1


def test_result_summary_is_informative(engine, alert):
    pb = _pb(Step("isolate", lambda c: StepResult.done(
        status=c.execute("edr.isolate_host", "WKSTN-001").status)))
    result = engine.run(pb, alert)
    assert "actions executed" in result.summary
