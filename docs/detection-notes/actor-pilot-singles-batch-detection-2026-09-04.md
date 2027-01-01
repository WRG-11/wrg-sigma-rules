<!--
Companion detection note covering FIVE unrelated, individually-distinct Sigma rules, grouped for
one page (each stands alone, no shared vendor/campaign/mechanism):
- resources/examples/initial_access/observed_tanstack_pwn_request_actions_cache_poisoning_t1195_002.yml
- resources/examples/persistence/observed_ollama_windows_update_rce_startup_t1547_001.yml
- resources/examples/credential_access/observed_storm_2949_azure_mgmt_plane_credential_harvest_t1552.yml
- resources/examples/collection/observed_github_copilot_fetchpage_file_uri_exfil_t1005.yml
- resources/examples/command_and_control/observed_ncentral_cve_2026_18577_cloudflared_persistence_t1572.yml
Sources: TanStack's own official postmortem + Orca Security + InfoQ (TanStack) / cert.pl CVE-2026-42248
+CVE-2026-42249 (Ollama) / Microsoft Threat Intelligence + SC Media/TheCyberExpress/SOCPrime/Specops
(Storm-2949) / blindcyber.com + Microsoft's own confirmation (GitHub Copilot) / CISA KEV + Huntress +
Rapid7 cross-verified (N-central).
Detection/defense only, no exploit/PoC reproduced beyond what the source disclosures already published.
-->

# Five Distinct High-Signal Disclosures: TanStack's Pwn Request Postmortem, Ollama's Unsigned Updater, Storm-2949's Cloud Credential Harvest, Copilot's fetchPage Bypass, N-central's In-the-Wild RMM Bypass

This note covers five unrelated disclosures. They are a vendor's own official postmortem, two chained CERT-coordinated CVEs, a named Microsoft threat-intelligence campaign, a cross-verified tool-scope bypass, and an RMM auth bypass. The last one is actively exploited and listed in CISA KEV. Each stands alone; they share no theme.

## What each disclosure actually documents

**1. TanStack's own postmortem: a textbook "Pwn Request" chained into OIDC token theft (2026-05-11, 19:20-19:26 UTC).** An attacker published 84 malicious versions across 42 `@tanstack/*` npm packages in under six minutes (later expanded, per Orca's tracking, to 373 malicious versions across 169 npm packages and 2 PyPI packages). TanStack's own postmortem and, independently, Orca Security describe the same attack chain:

1. The attacker opens a pull request from a fork against a workflow with the `pull_request_target` trigger. This is the well-known "Pwn Request" GitHub Actions misconfiguration. Such a workflow runs with the base repository's elevated permissions and secrets, although untrusted fork content triggered it.
2. The attacker poisons the GitHub Actions cache with a malicious pnpm store.
3. A legitimate maintainer's later merge triggers the release workflow, which restores the poisoned cache. Attacker-controlled code then extracts the workflow's OIDC token directly from the runner process's own memory (`/proc/<pid>/mem`).
4. The stolen OIDC token publishes malicious versions with valid npm provenance attestations. No long-lived credential was stolen. Provenance verification alone would not have caught this.

 This rule targets the initiating, detectable event every source agrees the chain requires: a `pull_request_target`-triggered workflow run whose PR originates from a fork.

**2. Ollama for Windows: two independently-real bugs chain into unattended persistent code execution (CVE-2026-42248 + CVE-2026-42249, cert.pl, affecting 0.12.10-0.17.5).** First bug: unlike other platforms, Ollama for Windows' update-verification routine unconditionally returns success — no signature or trust validation runs before an update payload is staged or executed. Second bug: the client builds the local staging file path from values in the HTTP response headers and passes them to `filepath.Join` with no validation. A header with `../` traversal sequences therefore resolves outside the intended staging directory. Chained, the two bugs work like this. An attacker on the network path, or one who controls or spoofs the update endpoint, writes an arbitrary executable to any location the current user can reach. That includes the Windows Startup folder. Ollama for Windows updates silently, with no user interaction, so the malicious executable lands straight in Startup. It runs on the next login with no signature check and no prompt. No patched version was confirmed by maintainers as of the write-up.

**3. Storm-2949: SSPR-abuse account takeover into Azure management-plane credential harvesting (2026-05-18, Microsoft Threat Intelligence).** Microsoft's own advisory and at least one independent write-up confirm the initial access: abuse of Microsoft Entra ID's Self-Service Password Reset (SSPR) flow. The actor starts an SSPR request against a target account. Posing as internal IT support, the actor talks the victim into approving the resulting MFA prompt. The actor can then reset the password and strip the existing authentication methods, which removes MFA as a control entirely. The actor then uses Microsoft Graph API plus custom Python (Azure SDK) scripts to enumerate users/roles/service principals/applications, searches OneDrive/SharePoint for IT-ops files and VPN configs, and installs a renamed ScreenConnect for persistent access. This rule targets the credential-harvesting stage only. It uses exact Azure Resource Manager operation names published in Microsoft's advisory:

- publishing-profile retrieval (`publishxml/action`), which returns FTP/WebDeploy cleartext credentials;
- SQL firewall-rule creation, which opens external DB access;
- storage-account key listing (`listkeys/action`), which harvests long-lived access keys.

**4. GitHub Copilot's `fetchPage` tool: a shared web-fetch tool that skips the workspace-boundary check its sibling tool enforces (CVE-2025-66389, blindcyber.com).** VS Code's `fetchPage` tool is designed for fetching web pages and is shared between HTTP(S) and `file://` schemes. Copilot invokes it as a thin wrapper. The wrapper does not re-apply the explicit workspace/open-tab containment check that its own `readFile` tool enforces. The source cites the exact line, `fetchPageTool.ts:152`. An indirect prompt injection is content the agent reads from elsewhere, not a direct user instruction. Here it can steer Copilot into fetching a local path outside the workspace; the write-up's example is `file:///etc/passwd`. The user-approval gate that untrusted web URLs would need does not apply. The documented exfiltration path adds a second VS Code behavior. Content written into a JSON file's `$schema` field triggers an automatic IntelliSense fetch of that URL. An attacker-controlled schema endpoint therefore receives file content appended to the URL, as a side effect of normal editor behavior. Corroborated by Microsoft's own confirmation and fix.

**5. N-central: an actively-exploited-in-the-wild RMM auth-bypass, added to CISA KEV within 48 hours of vendor disclosure (CVE-2026-18577, an incomplete fix for CVE-2026-18556).** Added to CISA's Known Exploited Vulnerabilities catalog 2026-08-03 after N-able's own advisory disclosed in-the-wild exploitation since 2026-08-01. Cross-verified against two independent incident-response/threat-intel vendors (Huntress and Rapid7), which report MATCHING post-exploitation artifacts — not just the same narrative, the same specific indicators. After the auth bypass, attackers abuse N-central's Take Control functionality, through the legitimate "MSP Support" account, to reach managed downstream endpoints. They then establish persistence with a Cloudflare Tunnel registered as a Windows service named "Cloudflared." They also plant a suspicious `svchost.exe` binary in the compromised user's Documents folder. It masquerades as the legitimate Windows `svchost.exe`, which never legitimately runs from a user profile path. Both artifacts, the Documents-folder `svchost.exe` and the Cloudflared service name, appear identically in Huntress's and Rapid7's independent write-ups. Both sources also list a handful of static IPs. The rule leaves those out on purpose. Both sources note that most of them resolve to shared Mullvad/NordVPN exit nodes, not to attacker-exclusive hosting.

## The detection signals

- #1 (github/audit logsource): a `workflows.created_workflow_run` event whose `event` is `pull_request_target`. The audit log does not record whether the pull request came from a fork (revised 2026-12-22).
- #2 (file_event logsource): a new executable created inside a user's Startup folder (`...\Microsoft\Windows\Start Menu\Programs\Startup\`), attributed to a process image containing `ollama`.
- #3 (azure activitylogs logsource): any single occurrence of the three named ARM operations (publish-profile retrieval, SQL firewall-rule write, storage-account key listing). The level is `high`, not `critical`, because each is a real admin action on its own. True correlation (same caller, multiple operations, short window) needs a Sigma correlation document, which this rule does not have.
- #4 (file_access logsource): a `Code.exe`/`code.exe`-attributed process reading a sensitive out-of-workspace path (`/etc/passwd`, `/etc/shadow`, `.ssh/id_`, `.aws/credentials`). File telemetry records the resolved path, so the `file://` scheme itself is not visible to the rule.
- #5 (process_creation logsource): an `svchost.exe`-named image running from a `\Documents\` path (masquerade) OR a command line containing `cloudflared`/`Cloudflared` (tunnel persistence); either condition alone is sufficient.

## Known limitations (per rule)

#1 fires on every `pull_request_target` run, including hardened and labelling workflows: it is a review queue, not an alert. Confirm the fork origin and the workflow's checkout behavior before escalating.

**#2** has no fixed-version negative case — treat every match as needing manual review. A user or admin may have configured Ollama's own updater to place a shortcut in Startup, and the rule cannot fully rule that out. Ordinary updates replace the existing binary and add no new Startup entry. A log source that cannot tell "new Startup file" from "existing file rewritten" may confuse the two.

**#3** cannot tell the credential-harvest stage from legitimate automation. A DevOps/CI identity doing routine publish-profile or key-rotation operations looks the same. So does IaC tooling (Terraform/Bicep/ARM) that runs from a shared automation identity. Expect single-operation matches on legitimate automation, and compare `CallerIpAddress`/`Caller` across hits before escalating. The exact Defender-disabling PowerShell cmdlets and renamed ScreenConnect service name are described narratively by the sources but no verbatim string was published by either — deliberately left out of this rule's detection logic rather than guessed.

**#4** has no specific patched version documented in available sources, unlike most rules in this corpus that name an exact cutoff — re-evaluate once an authoritative advisory with a version range is published. This rule also only detects the read/access half of the chain, not the JSON-schema exfiltration half, since no log-observable signature for the schema-fetch step is documented in the source material.

**#5** cannot fully rule out legitimate, sanctioned use of Cloudflare Tunnel for remote access elsewhere in the environment — verify against a known-tunnel inventory before escalating on the Cloudflared selection alone. A user manually saving/extracting an unrelated file literally named `svchost.exe` into Documents is rare but not impossible; the real distinguishing signal is EXECUTION, not presence, which this rule (process_creation logsource) already captures correctly.

## What to do right now

1. **#1**: audit every workflow that uses `pull_request_target` and check whether it checks out or executes fork content. If it does, it has the misconfiguration that TanStack's postmortem documents. Consider moving to `pull_request` plus a separate, permission-scoped follow-up job.
2. **#2**: no patch confirmed — restrict Ollama for Windows' network path to the legitimate update endpoint, or disable silent auto-update until a fix ships.
3. **#3**: if you haven't already, review how well your Entra ID SSPR flow resists social engineering. Does approving an MFA prompt actually require the requester to be who they claim? This is the root cause; the three ARM operations come after it.
4. **#4**: no patch is confirmed in the available sources. Any AI coding assistant that shares a single "fetch" tool across web and local-file schemes may have the same scope bypass. Check whether your own tooling re-applies workspace containment on every code path that can reach a `file://` target, not just on the ones an operator remembers to gate.
5. **#5**: patch or upgrade per N-able's advisory immediately if you have not done so; exploitation is confirmed, not theoretical. Also audit for existing Cloudflare Tunnel services and Documents-folder executables as a compromise assessment, whether or not this rule has fired. The CISA KEV listing means you should assume that opportunistic scanning for this CVE is ongoing.
6. Deploy all five detection rules above against the log sources each requires.

---

*Detection content from WinstonRedGuard (WRG-11). Defensive detection of five independently-disclosed, high-signal incidents.*

References:

- [TanStack: npm supply chain compromise postmortem](https://tanstack.com/blog/npm-supply-chain-compromise-postmortem)
- [Orca Security: TanStack npm supply chain worm](https://orca.security/resources/blog/tanstack-npm-supply-chain-worm/)
- [cert.pl CVE-2026-42248](https://cert.pl/en/posts/2026/04/CVE-2026-42248/)
- [Microsoft Security: Storm-2949](https://www.microsoft.com/en-us/security/blog/2026/05/18/storm-2949-turned-compromised-identity-into-cloud-wide-breach/)
- [blindcyber.com: Copilot fun](https://blindcyber.com/2025/10/28/copilot-fun/)
- [CISA KEV catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)
- [Huntress: N-able vulnerability exploitation](https://www.huntress.com/blog/n-able-vulnerability-exploitation)
- [Rapid7: CVE-2026-18577](https://www.rapid7.com/blog/post/etr-cve-2026-18577-n-able-n-central-authentication-bypass-exploited-in-the-wild/)
