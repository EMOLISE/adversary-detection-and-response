# Contributing

This is a portfolio repository, so contribution in the usual sense is not expected. The
document exists because the working practices it describes are part of what the portfolio
demonstrates, and because a reviewer reproducing the checks should know what they enforce.

## Before opening a change

```bash
python tools/validate_rules.py --strict     # expect 0 errors, 0 warnings
python tools/generate_docs.py               # regenerate the appendices
cd soar && python -m pytest -q              # expect 287 passed
```

CI runs all three plus a documentation drift check. A rule change that is not reflected in
the generated appendices fails the build, which is deliberate: a hand-maintained catalog
drifts within weeks and a drifted catalog is worse than none, because it is confidently
wrong.

## Adding a rule

Follow the loop in [`docs/01-methodology.md`](docs/01-methodology.md), in order. The
ordering matters more than it looks:

1. **Threat model** — name the behaviour and why it matters here.
2. **Behaviour selection** — identify the invariant. Ask what must remain true for the
   technique to work at all.
3. **Telemetry check** — confirm the source, its default state and its enabling
   configuration. If the telemetry does not exist, the output is a logging requirement, not
   a rule.
4. **False positive model** — write this *before* the detection logic. Writing it first
   changes the logic that gets written, because you are forced to design the discriminator
   before committing to logic that cannot express it.
5. **Author** — positive selection first, filters second.
6. **Validate** — two independent implementations, or the rule is `logic-reviewed`.
7. **Operationalise** — triage block, response binding, review interval.

Then satisfy the six contract clauses in
[`docs/03-detection-engineering-standards.md`](docs/03-detection-engineering-standards.md)
§2. The validator enforces them; §12 of that document is the definition of done.

## Review criteria

A reviewer approving a rule is attesting to the seven questions in
[`docs/03`](docs/03-detection-engineering-standards.md) §9. The two that most often reject a
change:

- **Name the cheapest modification that evades this rule.** If the answer is "rename the
  binary", the rule is a tool detection wearing a technique's label.
- **Does any permitted exclusion create a path an adversary can reach?** Specifically: can an
  adversary place a file in an excluded directory, or run under an excluded account?

## Adding a playbook

Playbooks follow the structure in
[`playbooks/PB-0000-playbook-standard.md`](playbooks/PB-0000-playbook-standard.md).
Preconditions are mandatory: a playbook that assumes capabilities the organisation does not
have fails at the moment it is needed, and stating what degrades when a precondition is
unmet is more useful than assuming it holds.

## Adding SOAR automation

Handlers live in `soar/soar/playbooks/`, one module per tactic, assembled from the step
library in `_common.py`. Two rules:

- **Every connector action needs an entry in `ACTION_POLICIES`.** An action with no declared
  blast radius has no authority and is refused. This is fail-closed by design.
- **Connectors contain no decision logic.** Decisions belong in playbooks, where they are
  reviewable alongside the rest of the response procedure.

The smoke suite runs every handler against a minimal alert in both live-simulation and
dry-run modes. A new handler that reads a field the minimal alert does not carry will fail
it, which is the point: a handler that crashes during an incident is worse than one that
does nothing.

## Style

- YAML: 2-space indent, LF, UTF-8, trailing newline, keys in the order given in
  [`docs/03`](docs/03-detection-engineering-standards.md) §4.
- Python: standard library where practical; type hints on public functions; docstrings that
  explain *why* rather than restating the signature.
- Prose: plain language. "Sophisticated", "advanced" and "next-generation" must not appear in
  rule text, and the validator warns on them.
