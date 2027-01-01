# Detecting Six Flowise Sandbox-Escape and RCE Bugs: The Incomplete-Fix Pattern

<!-- NOTE-RULES -->
| Rule | Id | Level | Techniques |
|---|---|---|---|
| [observed_flowise_mcp_npm_config_yes_env_bypass_t1687](../../resources/examples/defense_impairment/observed_flowise_mcp_npm_config_yes_env_bypass_t1687.yml) | `92cdfe55-3f01-433f-880a-fdd413b3dd7d` | medium | T1687 |
| [observed_flowise_python_validator_unicode_homoglyph_bypass_t1027_010](../../resources/examples/stealth/observed_flowise_python_validator_unicode_homoglyph_bypass_t1027_010.yml) | `5bff24e3-2065-4a42-b103-16b36d667037` | medium | T1027.010 |
| [observed_flowise_sqlite_recordmanager_database_path_override_rce_t1190](../../resources/examples/initial_access/observed_flowise_sqlite_recordmanager_database_path_override_rce_t1190.yml) | `338cc747-61fd-4426-8db6-6e1939e6e47d` | high | T1190 |
| [observed_flowise_typeorm_datasource_entities_rce_t1059_007](../../resources/examples/execution/observed_flowise_typeorm_datasource_entities_rce_t1059_007.yml) | `9f9dcafa-d257-465d-9fe7-750400b377ac` | medium | T1059.007 |
| [observed_flowise_nodevm_options_spread_sandbox_escape_t1068](../../resources/examples/privilege_escalation/observed_flowise_nodevm_options_spread_sandbox_escape_t1068.yml) | `14a11700-3cd6-4086-be70-c972d9920df2` | high | T1068 |
| [observed_flowise_ipv4_mapped_ipv6_ssrf_bypass_t1190](../../resources/examples/initial_access/observed_flowise_ipv4_mapped_ipv6_ssrf_bypass_t1190.yml) | `0b0b9c89-75b5-475a-8791-574714f808ab` | medium | T1190 |
<!-- /NOTE-RULES -->

Six more Flowise vulnerabilities, all reaching code execution or SSRF by getting past a security control that was clearly INTENDED to block exactly this — four of the six are explicitly incomplete fixes for prior CVEs.

## What each flaw actually does

**1. An environment variable reproduces a blocked flag, by name it wasn't on the list (CVE-2026-69263 — incomplete fix for CVE-2025-8943).** The prior patch blocks `-y`/`--yes` on `npx` and denies exactly four hardcoded env var names. `npm` reads config from `npm_config_*` variables; `npm_config_yes=true` reproduces `--yes` exactly and isn't in the four-item blocklist. An attacker-supplied MCP config with `env: {"npm_config_yes": "true"}` auto-installs and executes an arbitrary package — even with the security check enabled.

**2. A word-boundary regex computed against the wrong character class (CVE-2026-70470 — reopens two prior CVEs: GHSA-3hjv-c53m-58jj, GHSA-v38x-c887-992f).** The Python code validator blacklists patterns like `\b__class__\b`, but JavaScript's `\b` is ASCII-only — a Unicode mathematical-bold letter (U+1D41A) is treated as non-word, so `__cl𝐚ss__` never matches. Python's PEP 3131 NFKC-normalizes it back to `__class__` at parse time. The attacker reaches `catch_warnings` → `__subclasses__` → assembles `__import__` from `chr()` calls to dodge string-literal blacklist entries → gets the `js` module → `child_process.execSync`.

**3. A spread operator places attacker input after the intended value (CVE-2026-69259).** `SQLiteRecordManager_RecordManager.init()` builds TypeORM options as `{ database, ...additionalConfiguration, type: 'sqlite' }` — the caller-controlled config is spread AFTER `database`, silently overwriting it. Combined with a SQLite binary-encoding trick to smuggle a quote character past a regex filter, an attacker redirects the database write to a system config path, achieving RCE when a later Chromium config read executes the crafted bytes.

**4. The same spread-order bug, reaching TypeORM's own code-loading options (CVE-2026-69251 — sibling to #3, five affected nodes).** `additionalConfig` reaches TypeORM's `entities`/`subscribers`/`migrations` options — filesystem paths TypeORM loads and EXECUTES as JavaScript. Upload a reverse-shell file through the ordinary File Loader, set `additionalConfig.entities` to that path, trigger a DataSource init — confirmed root RCE.

**5. A default sandbox configuration, overridable by the caller (CVE-2026-69254).** `executeJavaScriptCode()`'s NodeVM sandbox restricts `require.builtin` via `{ ...defaultNodeVMOptions, ...nodeVMOptions }` — caller-supplied options are spread AFTER the safe defaults, silently overriding them. From inside one correctly-sandboxed execution, an attacker requires a Flowise internals file by absolute path (bypassing the module allowlist since it's loaded, not required through the restricted API), gets a reference to `executeJavaScriptCode()` itself, and calls it again with `require.builtin: ["*"]` — re-enabling `child_process` inside the nested VM. Verified root RCE, including reading the credential-encryption key.

**6. A library function reports the wrong address family for a specific address form (CVE-2026-69257 — incomplete fix for CVE-2026-31829).** `isDeniedIP()` compares `.kind()` between a resolved IP and each deny-list entry before CIDR-matching. `::ffff:169.254.169.254` (IPv4-mapped IPv6) reports `.kind() === 'ipv6'`; a deny entry like `169.254.0.0/16` reports `'ipv4'` — the kinds never match, so EVERY IPv4 deny rule is silently skipped for this address form, across all 8+ HTTP-emitting Flowise components.

## The shared lesson

Four of these six (#1, #2, #4-as-sibling-of-#3, #6) are explicitly SECOND attempts at closing something a prior fix believed it had closed — a blocklist checked the wrong thing (name vs. behavior, ASCII vs. Unicode, ipv4-kind vs. mapped-ipv6-form). The other two (#3, #5) are the same "spread AFTER the safe value" bug shape appearing in two unrelated subsystems (database config, sandbox options) — worth a dedicated code-search for in any codebase using `{ ...defaults, ...callerInput }` patterns, since the order determines whether caller input can override security-relevant defaults. The meta-lesson: fixing a vulnerability by blocking the SPECIFIC observed exploitation shape (a flag name, an ASCII pattern, one address representation) tends to leave the general vulnerability class open — the fourth bypass in a four-item blocklist, the homoglyph after the ASCII fix, the mapped-IPv6 after the plain-IPv4 fix.

## The detection signals

- **#1 (application logsource):** MCP server config whose `env` sets `npm_config_yes` or five sibling bypass variables.
- **#2 (application logsource):** Python source to CSVAgent/AirtableAgent containing a dunder identifier with a non-ASCII character, written as it is or as a `\u` escape. The flow is saved as JSON text, so the client chooses between the two.
- **#3 (application logsource):** SQLite Record Manager config whose `additionalConfig` sets `database` to a system path (`/etc/...`).
- **#4 (application logsource):** Record Manager/Agent Memory config setting `entities`, `subscribers`, or `migrations`.
- **#5 (application logsource):** custom-function request referencing the utils module path together with `nodeVMOptions` and `builtin`.
- **#6 (network-connection logsource):** a Flowise process connection to an IPv4-mapped IPv6 address (`::ffff:` prefix) that holds a loopback, private or link-local address. Mapped public addresses do not match, because ordinary IPv4 connections are logged that way too.

## Known limitations (per rule)

**#1 to #5** read the Flowise request log and need `DEBUG=true`. Without it Flowise leaves the request body out (read in 3.0.13). The number of false alerts is not measured.

**#2** needs both a dunder name and a non-ASCII character in it, so ordinary code with foreign letters does not match.

**#6** needs network telemetry that logs the literal destination address form rather than a normalized/resolved equivalent — not all monitoring preserves this distinction.

All six are fixed in 3.1.3. On that version or later a hit is an attempt.

## What to do right now

1. **Upgrade to Flowise 3.1.3 or later** — all six fixed in the same release.
2. **If you maintain a blocklist-based security control anywhere** (flag names, character patterns, address forms), assume it will need a second bypass fix — audit for the SPECIFIC observed-exploitation-shape trap: does the fix address the general vulnerability class, or only the one payload form that was reported?
3. **Search your own codebase for `{ ...defaults, ...callerInput }` patterns** where `callerInput` can be attacker-influenced — the spread order determines whether caller input silently overrides security-relevant defaults, and this exact bug shape appeared twice independently in this batch.
4. Deploy the six detection rules above against the log sources each requires.

---

*Detection content from WinstonRedGuard (WRG-11). Defensive detection of six vendor-disclosed, now-patched vulnerabilities. References: [FlowiseAI/Flowise GHSA-xc48-889x-5qmw](https://github.com/FlowiseAI/Flowise/security/advisories/GHSA-xc48-889x-5qmw), [GHSA-52fh-8v99-63c2](https://github.com/FlowiseAI/Flowise/security/advisories/GHSA-52fh-8v99-63c2), [GHSA-x3hf-7cj6-3r4m](https://github.com/FlowiseAI/Flowise/security/advisories/GHSA-x3hf-7cj6-3r4m), [GHSA-g32j-mmxr-gfq5](https://github.com/FlowiseAI/Flowise/security/advisories/GHSA-g32j-mmxr-gfq5), [GHSA-3769-jgqc-cxm7](https://github.com/FlowiseAI/Flowise/security/advisories/GHSA-3769-jgqc-cxm7), [GHSA-c6xh-wv4j-ppv5](https://github.com/FlowiseAI/Flowise/security/advisories/GHSA-c6xh-wv4j-ppv5).*
