<!--
Companion detection note for the NVIDIA Triton MLflow plugin model-name traversal Sigma rule.
Accuracy source: resources/examples/collection/observed_nvidia_triton_mlflow_model_name_traversal_t1005.yml
Source: NVIDIA's own security bulletin, fetched directly via
`gh api repos/NVIDIA/product-security/contents/2026/5860/5860.md`.
Detection/defense only, no exploit/PoC reproduced beyond what the vendor bulletin already published.
-->

# Detecting the NVIDIA Triton MLflow Plugin Path Traversal (CVE-2026-47487, CVSS 4.4)

NVIDIA Triton Inference Server's MLflow plugin let a caller-supplied model name reach outside the model repository — a straightforward path-traversal bug in a plugin that manages model artifacts.

## What the flaw actually does

The Triton MLflow plugin accepts a caller-supplied model name that's used to build a filesystem path under the configured model repository, with no confinement check on the result. NVIDIA's own bulletin: "a user could cause files outside the model repository to be read, written to, or modified by providing a path in the model name to the Triton MLflow plugin," leading to denial of service and information disclosure. This is a standard CWE-22 (path traversal) shape, reached specifically through the MLflow plugin's model-management interface — not the core inference API.

## The detection signal

The plugin is a client of the MLflow deployments command line, not a network service. The rule flags an `mlflow deployments` create, update or delete for the `triton` target whose `--name` holds `/` or is exactly `..`, the two the upstream fix (commit `04af2a624`) rejects.

## Known limitation

Deployments made from Python code leave no such command line. On a release that contains the fix the command fails and nothing is written.

## What to do right now

1. Upgrade to Triton Server r26.03 or later. NVIDIA's bulletin lists 0.0-26.02 as affected and 26.03 as fixed.
2. If you cannot upgrade immediately, restrict who can run deployments with the plugin and against which model repository.
3. Deploy the rule on process-creation telemetry of the hosts that run these deployments.

---

*Detection content from WinstonRedGuard (WRG-11). Defensive detection of a vendor-disclosed, now-patched vulnerability. Reference: [NVIDIA Security Bulletin 5860](https://github.com/NVIDIA/product-security/tree/main/2026/5860).*
