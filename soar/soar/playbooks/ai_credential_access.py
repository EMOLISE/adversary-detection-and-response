"""Credential material in AI systems — PB-0003."""

from __future__ import annotations

from soar.core.engine import Context, StepResult
from soar.models import Severity
from soar.playbooks._common import build, handler, step_custom, step_note


def _secret_triage(ctx: Context) -> StepResult:
    """A secret that passed through a prompt has been exposed to the provider and the log.

    Liveness determines urgency, not whether the secret was exposed - it was. The rotation
    decision follows from what it grants access to.
    """
    match_type = ctx.alert.raw.get("match_type", "unknown")
    fingerprint = ctx.alert.raw.get("match_fingerprint", "")
    siem = ctx.connectors.get("siem")
    inventory = {}
    if siem is not None and fingerprint:
        inventory = siem.search(
            f'index=credential_inventory fingerprint="{fingerprint}"')
    live = bool(inventory.get("results"))
    ctx.case.enrichment["secret"] = {
        "type": match_type, "fingerprint": fingerprint, "live": live}
    if live:
        ctx.case.raise_severity(
            Severity.P1_CRITICAL,
            f"live {match_type} credential exposed through prompt content")
    ctx.case.add_note(
        "the alert carries a fingerprint rather than the secret; do not paste the secret "
        "into the case")
    return StepResult.done(f"{match_type} live={live}", live=live)


handle_secret_in_prompt = handler(build(
    "ai-credential-access/secret-in-prompt",
    "Credential material present in prompt content or an agent workspace (PB-0003).",
    ["DE-ATL-0022"],
    [
        step_custom("secret-triage", _secret_triage,
                    description="Establish liveness and what the credential grants"),
        step_note("rotate regardless of liveness result where the credential grants "
                  "production access; it passed through prompt logging and a provider"),
        step_note("scan model responses for the same fingerprint; if the model repeated "
                  "it, the exposure widens to everyone who received that response"),
    ],
))
