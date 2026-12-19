"""Model registry and MLOps connector."""

from __future__ import annotations

from typing import Any

from soar.connectors.base import Connector


class ModelRegistryConnector(Connector):
    name = "model_registry"

    def quarantine_artifact(self, artifact_sha256: str, *, reason: str = ""
                            ) -> dict[str, Any]:
        return self._call("POST", "/artifacts/quarantine",
                          json={"sha256": artifact_sha256, "reason": reason})

    def block_artifact_load(self, artifact_sha256: str, *, reason: str = ""
                            ) -> dict[str, Any]:
        return self._call("POST", "/policy/block-load",
                          json={"sha256": artifact_sha256, "reason": reason})

    def rollback_deployment(self, model_name: str, *, to_version: str,
                            reason: str = "") -> dict[str, Any]:
        """Roll a deployment back to a known-good version.

        For behavioural compromise this is the containment action, and PB-0013 takes it on
        suspicion rather than on proof: the cost of running an older model is a quality
        regression, the cost of running a backdoored one is unbounded.
        """
        return self._call("POST", f"/models/{model_name}/rollback",
                          json={"to_version": to_version, "reason": reason})

    def model_version(self, model_name: str, version: str) -> dict[str, Any]:
        return self._call("GET", f"/models/{model_name}/versions/{version}")

    def lineage(self, *, model_name: str | None = None, version: str | None = None,
                dataset: str | None = None) -> dict[str, Any]:
        """Trace artefact lineage forward or backward.

        Forward from a dataset: every training run, model version, and deployment it
        affected. Backward from a model: the training run and dataset versions behind it.
        """
        return self._call("GET", "/lineage",
                          params={"model": model_name, "version": version,
                                  "dataset": dataset})

    def dataset_version(self, dataset: str, version: str) -> dict[str, Any]:
        return self._call("GET", f"/datasets/{dataset}/versions/{version}")

    def quarantine_dataset_version(self, dataset: str, *, version: str,
                                   reason: str = "") -> dict[str, Any]:
        return self._call("POST", f"/datasets/{dataset}/versions/{version}/quarantine",
                          json={"reason": reason})

    def scan_artifact(self, artifact_sha256: str) -> dict[str, Any]:
        """Scan for unsafe serialisation and embedded code."""
        return self._call("POST", "/artifacts/scan", json={"sha256": artifact_sha256})

    def search_hash(self, artifact_sha256: str) -> dict[str, Any]:
        """Sweep every registry, cache, and mirror for an artefact hash."""
        return self._call("GET", "/artifacts/search",
                          params={"sha256": artifact_sha256})

    def evaluation_results(self, model_name: str, *, version: str,
                           suite: str = "behavioural") -> dict[str, Any]:
        return self._call("GET", f"/models/{model_name}/versions/{version}/evaluations",
                          params={"suite": suite})
