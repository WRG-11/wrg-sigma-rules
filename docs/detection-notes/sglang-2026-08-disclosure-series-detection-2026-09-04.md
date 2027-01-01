<!--
Companion detection note covering SIX sibling Sigma rules from the same coordinated SGLang disclosure
series (the rules themselves cross-reference each other as siblings, sharing the
wrg.observed.cluster.sglang_2026_08_disclosure_series tag):
- resources/examples/execution/observed_sglang_lora_adapter_safeunpickler_bypass_rce_t1059_006.yml
- resources/examples/execution/observed_sglang_dumper_subsystem_sandbox_escape_t1059_006.yml
- resources/examples/execution/observed_sglang_weights_from_disk_pickle_rce_t1059_006.yml
- resources/examples/initial_access/observed_sglang_expert_backup_zeromq_pull_rce_t1190.yml
- resources/examples/credential_access/observed_sglang_server_info_credential_leak_t1552.yml
- resources/examples/exfiltration/observed_sglang_nccl_weight_broadcast_exfil_t1048.yml
Advisory sources: the four SGLang advisories listed under References (read on 2027-01-01). The first version
of this note cited GHSA-2wvm-gjg7-5jfm / GHSA-h6rf-77vv-9mvj / GHSA-wf98-gv64-5wrf / GHSA-jx7q-p32r-7wx8,
which still return 404. Also
https://thoughts.apoorvdayal.com/posts/sglang-disclosures/ (covers the five GitHub flaws) and
https://www.kb.cert.org/vuls/id/326070 (fetched directly, confirms CVE-2026-14890) plus direct source
verification for the expert-backup rule.
Detection/defense only, no exploit/PoC reproduced beyond what the published sources already contain.
-->

# Detecting the SGLang 2026-08 Disclosure Series: Six Vulnerabilities (CVSS 7.5-9.8)

SGLang, a high-performance LLM/VLM serving engine, shipped six distinct vulnerabilities disclosed in the same coordinated research window. Four are unauthenticated RCE paths sharing one root cause class: trusting Python's `pickle` module — or a denylist meant to restrict it — on network-reachable input, instead of avoiding `pickle` for that input entirely. The other two are credential-leak and exfiltration bugs from the SAME series, sharing the corpus's own cluster tag with the first four. This note covers all six together because the corpus rules themselves are written as siblings.

## What each flaw actually does

**1. LoRA adapter loader — SafeUnpickler denylist bypass (CVE-2026-15969, CVSS 9.8).** `/load_lora_adapter_from_tensors` accepts a caller-supplied, base64-encoded pickle payload with no authentication. The endpoint's `SafeUnpickler` is meant to restrict which classes a pickle stream can reconstruct. The independent researcher write-up that corroborates this disclosure notes that the allowlist includes the `builtins` namespace. That enables dynamic import and attribute lookup without ever naming a denied function directly. A crafted payload using that path reaches arbitrary code execution during deserialization.

**2. Dumper subsystem — opt-in debug port sandbox escape (CVE-2026-15971, CVSS 9.8).** Setting the `DUMPER_SERVER_PORT` environment variable enables a debug/introspection subsystem reachable through ordinary inference requests once active. The corroborating write-up's finding here is conceptual and applies beyond this one bug: "removing `__builtins__` does not create a Python sandbox," because objects still expose their classes and the subclass graph. The same object-graph traversal is behind the RAGFlow Jinja2 SSTI covered in a separate note in this corpus. This one requires the feature to be explicitly enabled; it is not on by default.

**3. `update_weights_from_disk` — unsafe `torch.load` fallback (CVE-2026-15976, CVSS 9.8).** SGLang loads model weight files a caller can direct it to fetch from a HuggingFace repository. The corroborating write-up says the unsafe fallback is deliberate for **legacy tar-format weight files**. For that path SGLang disables PyTorch's safe `weights_only=True` mode and falls back to full pickle deserialization. PyTorch's own documentation calls that unsafe for untrusted input. A `.bin` file crafted as a malicious pickle stream, disguised as model weights, executes the moment SGLang loads it. Note: this path is source-analyzed in the corroborating write-up, not demonstrated end-to-end with a working PoC — treat it as verified-by-code-reading rather than verified-by-exploitation.

**4. Expert-backup ZeroMQ PULL socket — no-auth deserialization on a routable interface (CVE-2026-14890, CVSS 9.1).** `python/sglang/srt/elastic_ep/expert_backup_manager.py` binds a ZeroMQ PULL socket to a **routable** network interface, not to loopback. CERT/CC's own vulnerability note confirms this directly: "binding to an external IP address with no authentication." The only gate before the socket processes incoming data is a plain count of connected clients against `server_args.tp_size`; there is no authentication and no deserialization safeguard on what it receives. This one is mechanistically distinct from the other three: it is reached over a raw ZeroMQ TCP socket, not an HTTP endpoint.

**5. `/server_info` returns secrets it was never gated to protect (CVE-2026-15977, CVSS 7.5).** Some deployments set only `--admin-api-key`. This is common where admin functions are gated and the regular inference API is expected to stay open or to be secured separately. In that case the `/server_info` diagnostic endpoint returns API keys and SSL keyfile paths in its response. The corroborating write-up confirms the endpoint "returned a dictionary built from the complete server configuration." The information disclosure was not gated on the same admin credential it was meant to protect: a caller who can merely REACH `/server_info` gets secrets, not one who holds the admin key.

**6. NCCL weight broadcast — internal-cluster trust extended to any caller (CVE-2026-15978, CVSS 7.5).** When no API key is configured, two endpoints called in sequence exfiltrate the entire served model's weights. The first triggers distributed weight broadcasting over NCCL, the GPU-to-GPU library normally used internally for multi-GPU inference. The second starts a data transfer. The corroborating write-up's framing is the useful part: "a caller-selected peer was treated as a cluster member without an independent identity or membership check." No deserialization bug is needed here, unlike #1/#2/#3 — only the absence of the API-key gate that was meant to protect these two endpoints from callers outside the trusted cluster.

## The detection signals

Each rule targets its own trigger surface rather than a shared signature, because the six vulnerabilities are reached through different protocols:

- Tensor upload (webserver logsource): a `POST` to `/load_lora_adapter_from_tensors` or `/update_weights_from_tensor`. The same bypass works through both.
- Dumper subsystem (process-creation logsource): an SGLang process whose command line sets `DUMPER_SERVER_PORT`; this flags the precondition (feature enabled), not a specific exploitation payload, since none is quoted in any source checked for this note.
- Weight loading (webserver logsource): a `POST` to `/update_weights_from_disk` or `/update_weights_from_huggingface`.
- Expert-backup socket (network-connection logsource): an inbound connection to a port between 10000 and 10100 (the default base is 10000; see limitation below) to an SGLang process.
- `/server_info` (webserver logsource): a `GET` to `/server_info` or its older name `/get_server_info`; every request is flagged, since access logs typically cannot inspect the response body or the deployment's configured auth mode.
- NCCL weight broadcast (webserver logsource): a request to one of the five routes the advisory names. `/init_weights_send_group_for_remote_instance` and `/send_weights_to_remote_instance` broadcast the weights. `/init_weights_update_group`, `/update_weights_from_distributed` and `/get_weights_by_name` read or replace them. Trainers for reinforcement learning call the update routes in ordinary work.

## Known limitations (apply across all six)

**Four of the six are fixed upstream** (checked on 2027-01-01). On a version with the fix, a hit is a rejected attempt or an ordinary request, not a successful attack. For the other two no advisory with a fixed version was found, so every match deserves review.

| Flaw | Fixed in |
|---|---|
| Tensor upload (CVE-2026-15969 and CVE-2026-86793) | 0.5.21 |
| Dumper subsystem (CVE-2026-15971) | not found |
| `update_weights_from_disk` (CVE-2026-15976) | 0.5.23 |
| Expert-backup socket (CVE-2026-14890) | not found |
| `/server_info` (CVE-2026-15977) | 1.0.0 |
| NCCL weight broadcast (CVE-2026-15978) | 1.0.0 |

The dumper-subsystem rule flags configuration state, not an attack. A deliberate, network-isolated debugging session on a loopback-only host also matches. Check whether the configured port is actually exposed on the network before you treat a hit as a real risk.

The expert-backup rule assumes the default base port. SGLang 1.0.1 sets `SGLANG_BACKUP_PORT_BASE` to 10000 and adds two for each node. If you set another base, change the range. Exclude known cluster-node source addresses too, or you will alert on your own nodes' normal expert-parallel weight synchronization.

The two RCE webserver-logsource rules (LoRA adapter, weight loading) flag every request to their endpoints, whatever the payload. Access logs typically cannot inspect decoded pickle opcodes or the source repository's trust status. Correlate with network exposure; these endpoints should not be internet-reachable at all. For weight loading, also use an allowlist of approved HuggingFace repositories.

**`/server_info`** cannot distinguish the specific vulnerable configuration (admin-api-key-only) from any other auth setup by request pattern alone — every request is flagged. **NCCL weight broadcast** cannot tell legitimate internal multi-node weight synchronization from an external attacker by endpoint name alone. Compare the caller's source address with known internal cluster nodes.

## What to do right now

Upgrade to SGLang 1.0.0 or later; it has the four fixes listed above. CERT/CC's note states the SGLang maintainers did not respond during the coordination window for the expert-backup issue. For that issue and for the dumper subsystem the mitigations below are operational:

1. Disable pickle-based IPC where you can. CERT/CC's note names a specific knob for the expert-backup path: set `SGLANG_USE_PICKLE_IPC` to `false` in `environ.py`. The maintainers are reportedly working toward a `msgpack`-based refactor, but pickle IPC remains enabled by default today.
2. Do not set `DUMPER_SERVER_PORT` in production. The dumper subsystem is opt-in; the simplest mitigation for that one path is to leave it disabled outside active debugging.
3. Configure both `--api-key` and `--admin-api-key`, even on deployments believed to be internal-only. Before 1.0.0 that is not enough: `/server_info` and `/get_server_info` disclose the admin key. Block both routes at a reverse proxy and rotate any keys that may have been exposed.
4. Network-isolate every SGLang deployment. None of these six endpoints/sockets should be reachable from outside a trusted cluster network: restrict access at the network layer (firewall rules, security groups) rather than relying on any authentication these code paths currently lack.
5. Curate the HuggingFace repositories SGLang is allowed to fetch weights from, and reject `.bin` files from anything outside that allowlist for the `update_weights_from_disk`/`update_weights_from_huggingface` paths.
6. Deploy the six detection rules above against the appropriate log source for each (webserver, process-creation, network-connection). Record the SGLang version of each host, so that you can tell a hit on a fixed version from one that needs a response.

---

*Detection content from WinstonRedGuard (WRG-11). Defensive detection of a coordinated, multi-CVE disclosure series.*

References:

- [SGLang GHSA-fpcf-r8v9-57v9](https://github.com/sgl-project/sglang/security/advisories/GHSA-fpcf-r8v9-57v9) (CVE-2026-15969)
- [GHSA-f4vj-wx52-xw47](https://github.com/sgl-project/sglang/security/advisories/GHSA-f4vj-wx52-xw47) (CVE-2026-15976)
- [GHSA-r8xv-p3w3-58q4](https://github.com/sgl-project/sglang/security/advisories/GHSA-r8xv-p3w3-58q4) (CVE-2026-15977)
- [GHSA-cpqq-22v3-2wfm](https://github.com/sgl-project/sglang/security/advisories/GHSA-cpqq-22v3-2wfm) (CVE-2026-15978)
- [independent disclosure write-up](https://thoughts.apoorvdayal.com/posts/sglang-disclosures/)
- [CERT/CC VU#326070](https://www.kb.cert.org/vuls/id/326070) (CVE-2026-14890)
