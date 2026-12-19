"""AI defence evasion response — PB-0012."""

from __future__ import annotations

from soar.core.engine import Context, StepResult
from soar.models import Severity
from soar.playbooks._common import (
    build, handler, step_custom, step_note, step_preserve_evidence,
)


def _obfuscation_assessment(ctx: Context) -> StepResult:
    """Normalise the input and assess what the obfuscation was concealing."""
    zero_width = str(ctx.alert.raw.get("contains_zero_width", "")).lower() == "true"
    bidi = str(ctx.alert.raw.get("contains_bidi_control", "")).lower() == "true"
    encoded_ratio = float(ctx.alert.raw.get("encoded_block_ratio", 0) or 0)
    if zero_width or bidi:
        ctx.case.raise_severity(
            Severity.P2_HIGH,
            "zero-width or bidirectional control characters present; these have no "
            "legitimate purpose in user prompt content")
    return StepResult.done(
        f"zero_width={zero_width} bidi={bidi} encoded={encoded_ratio:.2f}",
        zero_width=zero_width, bidi=bidi, encoded_ratio=encoded_ratio)


def _markup_assessment(ctx: Context) -> StepResult:
    """A data-bearing URL in rendered output is an exfiltration channel.

    Rendering the output issues the request. No tool access is required, and a client
    without a content security policy will make the request silently.
    """
    hosts = ctx.alert.raw.get("url_hosts", []) or []
    siem = ctx.connectors.get("siem")
    approved: set[str] = set()
    if siem is not None:
        results = siem.search('index=registry type=approved_content_host').get("results", [])
        approved = {r.get("host") for r in results if r.get("host")}
    unapproved = [h for h in hosts if h not in approved]
    if unapproved:
        ctx.case.raise_severity(
            Severity.P1_CRITICAL,
            f"data-bearing URL to unapproved host(s): {', '.join(unapproved[:3])}")
        for host in unapproved[:5]:
            ctx.execute("proxy.block_destination", host, reason=ctx.case.case_id)
    return StepResult.done(f"{len(unapproved)} unapproved hosts",
                           unapproved_hosts=unapproved)


handle_prompt_obfuscation = handler(build(
    "ai-defense-evasion/prompt-obfuscation",
    "Encoding, homoglyphs or zero-width characters in prompt content (PB-0012).",
    ["DE-ATL-0020"],
    [
        step_custom("obfuscation-assessment", _obfuscation_assessment,
                    description="Assess what the obfuscation conceals"),
        step_note("decode and normalise before judging; the content, not the encoding, "
                  "determines the verdict"),
        step_preserve_evidence(),
    ],
))

handle_output_markup_exfiltration = handler(build(
    "ai-defense-evasion/output-markup",
    "Model output containing markup that triggers an outbound request (PB-0012).",
    ["DE-ATL-0021"],
    [
        step_custom("markup-assessment", _markup_assessment,
                    description="Check destination hosts and block unapproved ones"),
        step_note("check the egress proxy for whether any client actually rendered the "
                  "output and issued the request"),
        step_preserve_evidence(),
    ],
))
