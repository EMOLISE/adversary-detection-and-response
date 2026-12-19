"""AI supply chain helpers — PB-0013."""

from __future__ import annotations

from typing import Any


def trace_lineage(*, connectors=None, dataset: str | None = None,
                  model_name: str | None = None, version: str | None = None,
                  **kwargs) -> dict[str, Any]:
    """Trace artefact lineage forward or backward.

    Forward from a dataset gives every training run, model version and deployment it
    affected; backward from a model gives the training run and datasets behind it. Where
    lineage is incomplete, the correct scope is every model trained since the artefact
    entered the environment, and this function says so rather than returning a falsely
    narrow answer.
    """
    connectors = connectors or {}
    registry = connectors.get("model_registry")
    if registry is None:
        return {"available": False}
    result = registry.lineage(model_name=model_name, version=version, dataset=dataset)
    complete = bool(result.get("training_run_id") or result.get("dependent_models"))
    return {
        "available": True,
        "lineage": result,
        "complete": complete,
        "scope_note": (
            "lineage complete; scope is the listed artefacts" if complete else
            "lineage incomplete; scope is every model trained since the artefact entered "
            "the environment"),
    }


def sweep_artifact_hash(artifact_sha256: str, *, connectors=None,
                        **kwargs) -> dict[str, Any]:
    """Search every registry, cache and mirror for an artefact hash."""
    connectors = connectors or {}
    registry = connectors.get("model_registry")
    if registry is None:
        return {"available": False, "locations": []}
    result = registry.search_hash(artifact_sha256)
    return {"available": True, "sha256": artifact_sha256,
            "locations": result.get("locations", [])}
