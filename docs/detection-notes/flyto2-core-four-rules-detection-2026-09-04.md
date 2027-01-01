# Detecting Four Flyto2 Core SSRF/File-Write/Secret-Leak Vulnerabilities (CVSS 8.5-10.0)

<!-- NOTE-RULES -->
| Rule | Id | Level | Techniques |
|---|---|---|---|
| [observed_flyto2_image_download_arbitrary_file_write_t1105](../../resources/examples/command_and_control/observed_flyto2_image_download_arbitrary_file_write_t1105.yml) | `138c0966-8764-4279-8dc6-52ec65c33d19` | medium | T1105 |
| [observed_flyto2_env_interpolation_denylist_bypass_t1552](../../resources/examples/credential_access/observed_flyto2_env_interpolation_denylist_bypass_t1552.yml) | `9962434e-e9d4-4334-8e51-e77c2227f1df` | medium | T1552 |
| [observed_flyto2_http_redirect_ssrf_revalidation_gap_t1190](../../resources/examples/initial_access/observed_flyto2_http_redirect_ssrf_revalidation_gap_t1190.yml) | `1e1e13a9-d9cb-41a8-8323-8a538d87070d` | low | T1190 |
| [observed_flyto2_sibling_modules_missing_ssrf_guard_t1190](../../resources/examples/initial_access/observed_flyto2_sibling_modules_missing_ssrf_guard_t1190.yml) | `511e1f08-b378-4796-9ffe-ca46cf2f9523` | medium | T1190 |
<!-- /NOTE-RULES -->

Flyto2 Core (`flyto-core`) is a workflow engine reachable through both an API and an MCP agent surface — meaning the caller supplying attack input can be an LLM processing untrusted content, not necessarily a human operator. Four CVEs from the same disclosure batch share a pattern: a real security guard exists in the codebase, and each bug finds a specific way around it.

All four are fixed in flyto-core 2.26.7. The redirect rule (#3) has level `low`, the other three `medium`: the CVSS score rates the flaw, and the level rates what one hit tells you.

## What each flaw actually does

**1. `image.download` — the validation base is caller-controlled too (CVE-2026-67429, CVSS 10.0).** Most Flyto2 file-writing modules use a central `validate_path_with_env_config()` guard confining writes to `FLYTO_SANDBOX_DIR`. `image.download` instead checks its target path against `output_dir` — a parameter the SAME caller also controls. Setting `output_dir` to `/` makes `os.path.commonpath()` accept any absolute target: the caller chooses both the value being validated and the base it's validated against, so the check is self-defeating. The HTTP response body — fully attacker-controlled bytes, since the source URL is only SSRF-checked, not content-checked — is written verbatim to the resulting path. Twelve sibling modules (`image.convert`, `excel.write`, `pdf.fill_form` and others) write to a caller-supplied path with no check at all, though their content is format-constrained; `image.download` is the strongest because the written bytes are arbitrary.

**2. `${env.VAR}` interpolation bypasses the module denylist entirely (CVE-2026-67427, CVSS 8.6).** Flyto2 denies the `env.get` module by default specifically because it reads arbitrary host environment variables. But `VariableResolver` expands `${env.VAR}` template syntax for ANY variable with no allowlist and no policy check — the interpolation happens earlier in the engine than the module-policy enforcement, so it is never subject to the denylist at all. A workflow parameter containing `${env.AWS_SECRET_ACCESS_KEY}` resolves to the live secret in plaintext.

**3. The SSRF guard checks the URL, not where the URL redirects to (CVE-2026-67424, CVSS 8.5).** `http.get`/`http.request`/`http.batch` correctly call the project's own SSRF guard, `validate_url_with_env_config()` — unlike the modules in flaw #4 below. But the guard validates only the caller-supplied URL, and the subsequent request call carries no `allow_redirects=False`, so the HTTP client's default of following redirects transparently follows any 3xx response into internal or cloud-metadata address space with no re-validation of the `Location` target.

**4. A metadata tag that enforces nothing (CVE-2026-67428, CVSS 8.5).** The SSRF guard from #3 is applied per-module with no global egress interception — and a long list of HTTP-emitting modules (`core.api.http_get`, `graphql.query`, `monitor.http_check`, several notification senders, an Anthropic vision-analysis path, and more) never call it at all. Each carries only an `ssrf_protected` metadata tag string that enforces nothing; the advisory's own source grep for guard-related calls in the affected modules returns zero hits.

## The shared lesson

None of these four is "no SSRF/path guard exists." Three of the four (#1, #3, #4) are cases where a real guard is present and working *somewhere in the codebase*, and the specific bug is that a sibling code path either checks the wrong thing (#1: validates against a caller-controlled base), stops checking too early (#3: only the first hop), or was simply never wired up (#4: metadata tag, no call). #2 is the odd one structurally — the bypass is a matter of execution order (interpolation before policy enforcement), not a missing guard call — but it shares the family trait: a real, working control (`env.get`'s denylist) that a different code path routes around entirely. If you build a workflow/agent engine with per-module security guards, the actionable question these four raise is: does EVERY code path that reaches the sensitive operation actually call the guard, or does only the one you tested?

## The detection signals

Each rule targets its specific module/parameter shape:

- **#1 (webserver logsource, `cs-body`):** a `POST` to `/v1/execute`, `/v1/workflow/run` or `/mcp` that carries an `image.download` or sibling file-writing module call whose output path targets a filesystem root, `/etc`, `/home` or `/root`, or escapes with `..`.
- **#2 (webserver logsource, `cs-body`):** a `POST` to `/v1/workflow/run` or `/mcp` whose body contains the literal `${env.` interpolation syntax.
- **#3 (network-connection logsource):** a connection from a Flyto2 process to a private, loopback or link-local address, which is where a followed redirect lands. The log does not show the redirect, so a workflow that asks for an internal address directly matches too. The process path must contain `flyto`.
- **#4 (webserver logsource, `cs-body`):** a `POST` to `/v1/execute`, `/v1/workflow/run` or `/mcp` that calls one of the advisory's named unguarded modules whose URL parameter targets the cloud metadata address or a private range directly (no redirect needed).

## Known limitations (per rule)

**#1, #2 and #4 need request bodies in the log** (`cs-body`). Flyto2 does not write module parameters itself (read in 2.26.6), so a proxy or gateway in front of it has to record them.

**On 2.26.7 or later** a hit is an attempt or ordinary use. On an older version, review every match.

**#2** additionally cannot distinguish a legitimate, operator-intended non-sensitive variable interpolation (a public region name, a feature flag) from a genuine secret read by syntax alone — application logs would need to capture which specific variable name was requested to tell the two apart.

**#4**'s affected modules have no SSRF protection by design in the vulnerable version, so a legitimate internal-monitoring use case is indistinguishable from abuse without a policy-level allowlist this rule cannot see.

## What to do right now

Upgrade to flyto-core 2.26.7 or later. If you cannot do that yet:

1. **Treat `image.download` and its file-writing siblings as unsandboxed**: do not rely on `output_dir`-based confinement for anything security-relevant.
2. **Audit workflow content reaching Flyto2 for `${env.` syntax** before it executes, especially content originating from the MCP agent surface (untrusted-content-to-LLM-to-workflow is the realistic attack path the advisory itself calls out).
3. **Restrict outbound network access from the Flyto2 host at the network layer** (not just the application-level SSRF guard) to internal and metadata address ranges — this compensates for both #3 (redirect gap) and #4 (missing guard entirely) at once, since neither depends on the application-level check working correctly.
4. Deploy the four detection rules above against the log source each requires, with the application-level logging caveat addressed first.

---

*Detection content from WinstonRedGuard (WRG-11). Defensive detection of four vendor-disclosed vulnerabilities, fixed in 2.26.7. References: [GHSA-2956-977x-2w3r](https://github.com/advisories/GHSA-2956-977x-2w3r), [GHSA-hr7p-wg7r-hg9m](https://github.com/advisories/GHSA-hr7p-wg7r-hg9m), [GHSA-c9hr-64h3-gxpc](https://github.com/advisories/GHSA-c9hr-64h3-gxpc), [GHSA-pgwh-4jj4-qm8v](https://github.com/advisories/GHSA-pgwh-4jj4-qm8v).*
