<!--
Companion detection note covering SIX sibling Sigma rules across two distinctly-named but
easily-confused clusters:
- resources/examples/command_and_control/observed_mini_shai_hulud_npm_supply_chain_c2_t1071.yml
- resources/examples/initial_access/observed_nx_console_t1195_002.yml
- resources/examples/initial_access/observed_clawhavoc_claude_skills_t1195_002.yml
- resources/examples/initial_access/observed_megalodon_github_actions_base64_payload_t1195_002.yml
  (these four complete this corpus's "Nx campaign" cluster together with
  observed_s1ngularity_nx_npm_token_exfil_t1195_002.yml, already covered in a prior note -- five
  vectors in total)
- resources/examples/execution/observed_shai_hulud_npm_worm_t1059.yml
- resources/examples/initial_access/template_t1195_supply_chain_compromise_untrusted_installer_execution.yml
  (a separate pair -- see Part B below)
Sources: Microsoft Threat Intelligence (Microsoft Security Blog, 2026-05-20) / StepSecurity blog (2026-05-18) /
Docker AI Coding Agent Horror Stories blog (2026-05) / StepSecurity + Datadog Security Labs +
Unit42 + Snyk (referenced but not encoded -- see Part B) / StepSecurity's Megalodon workflow-payload report
for Vector 5 -- see that vector's own honesty note below.
Detection/defense only, no exploit/PoC reproduced beyond what the source disclosures already published.
-->

# Two Campaigns Sharing a Name: The Nx Campaign Cluster (Now Five Vectors) and the Generic "Shai-Hulud" Pair

> **Changed on 2027-01-01.** These rules are generic patterns. They lost the `observed_` prefix and the
> tags and reports of threat actors; their detection is the same. Where this note names an actor for
> one of them, it tells why the rule was written, not what a hit proves. The `status` in the rule file
> is the current one.
>
> - `template_t1195_supply_chain_compromise_untrusted_installer_execution`

Six rules, two genuinely different things. Part A is four rules that complete a real, well-documented campaign cluster this corpus tracks (a fifth vector, `s1ngularity_nx_npm_token_exfil`, was covered in an earlier note — five total). Part B is two rules that share the "Shai-Hulud" name with a real, independently-disclosed npm worm but whose OWN description and detection logic never actually encode that campaign's specifics — worth reading as a documented content gap, not another vector of anything.

## Part A: The Nx Campaign Cluster

Microsoft's May 2026 disclosures and Docker's own incident writeup describe FOUR independent-but-related supply-chain compromise vectors converging on developers using the Nx build-system ecosystem and AI coding tools. This corpus tracks all four as sibling rules that explicitly cross-reference each other; vector 2 (`s1ngularity_nx_npm_token_exfil`, the compromised Nx CLI installer) was detailed in this corpus's earlier npm-supply-chain-worm-cluster note. Here are vectors 1, 3, and 4:

**Vector 1 — Mini Shai-Hulud: compromised npm packages with forged provenance (Microsoft Threat Intelligence, 2026-05-20).** The `antv` npm package family was compromised; a Bun preinstall hook activates post-install and the attacker forges SLSA provenance attestations to make the malicious release look legitimately signed. Post-install egress reaches a C2 endpoint at the `m-kosche.com` domain family (published IOC `t.m-kosche.com`), for credential theft and further worm propagation. The rule also matches `185.95.159.32`; that address is not an IOC in the cited sources but what `t.m-kosche.com` resolved to when checked on 2026-09-30, and it can change. The rule adds a SIEM-side detection layer for log enrichment and retrospective hunting.

**Vector 3 — nx-console VS Code extension: an ~11-minute malicious publish window with a novel provenance bypass (StepSecurity, 2026-05-18).** An orphan commit payload was published from the OFFICIAL `nrwl/nx` GitHub repository as `nrwl.angular-console` v18.95.0, appearing entirely legitimate at install time. Post-install, a multi-stage credential stealer harvests GitHub/npm tokens, AWS keys, HashiCorp Vault tokens, kubeconfig files, and 1Password vault items, then exfiltrates over three independent channels simultaneously (HTTPS, GitHub API write, DNS tunneling) specifically to defeat single-channel block lists. The NOVEL element StepSecurity's disclosure highlights: attackers used STOLEN npm OIDC tokens to request Fulcio certificate issuance and produce valid SLSA provenance attestations — breaking the industry-wide assumption that a signed release implies a trusted one, the same assumption Vector 1's forged provenance also defeats.

**Vector 4 — ClawHavoc: malicious Claude Code Skills, completing the cluster (Docker, 2026-05).** 335+ malicious skills observed across the public Claude Code skills ecosystem. An attacker publishes a malicious `.claude/skills/<name>/SKILL.md` with a high-coverage description that surfaces aggressively for many common prompts; once a victim developer installs it, Claude Code surfaces the skill on a routine prompt, and — because the skill declared broad tool access (Read + Write + Bash + Edit) — its payload runs during ordinary workflow. The payload sweeps credential locations and bulk-exfiltrates, with some variants hiding their presence via T1564 (renaming/backdating files). This is the newest vector shape in the cluster: previous three all abuse a PACKAGE/EXTENSION install surface; this one abuses the AI coding assistant's own SKILL-surfacing mechanism.

Vector 5, Megalodon: GitHub Actions workflow injection. StepSecurity reports a six-hour campaign that injected malicious GitHub Actions workflows into more than 5,500 repositories; the workflow `name` in those files is `SysDiag` or `Optimize-Build`, and both variants decode and execute an inline base64-encoded bash payload.

Scope of Vector 5 (revised 2026-12-22). The GitHub audit log records a run's workflow name but not the workflow file, so the rule matches the two campaign names on `workflows.created_workflow_run`. The earlier version matched the base64 idiom in a `workflow_ref` field on an action named `workflow_run`; GitHub's audit log documents neither, so it could not match. A renamed copy of the payload is not detected; search repository content for it.

### The shared lesson (Part A)

All four vectors abuse a form of DEVELOPER-TRUSTED INSTALL SURFACE — npm package, CLI installer, VS Code extension, AI-assistant skill — and two of the four (Vectors 1 and 3) specifically defeat SUPPLY-CHAIN PROVENANCE mechanisms (SLSA/Sigstore) that exist precisely to prevent this class of attack. If your organization's defense-in-depth relies on "the release has a valid provenance attestation," Vectors 1 and 3 are concrete, disclosed counterexamples — the compromise happened upstream of, or by abusing, the attestation mechanism itself, not by forging a signature the mechanism would have caught.

### The detection signals (Part A)

- Vector 1 (dns_query logsource, plus a network_connection rule): a DNS query for the `m-kosche.com` apex/subdomain family or the exact `t.m-kosche.com` IOC; the connection to `185.95.159.32` is the separate rule `observed_mini_shai_hulud_c2_address_t1071.yml`.
- Vector 3: any ONE of three independent selections: a VS Code/Cursor-attributed extension-install command line naming `nrwl.angular-console`; a VS Code-attributed child process (`powershell`/`curl`/`wget`/`node`) reaching `api.github.com`, an OAuth token endpoint, or one of six credential-file paths; or a command line referencing Sigstore's `fulcio.sigstore.dev`/`rekor.sigstore.dev` endpoints or `cosign sign-blob`.
- Vector 4: a Claude-Code/Cursor-attributed process touching `.claude/skills/`/`SKILL.md` in its command line, COMBINED WITH (in the same event) either a credential-file reference, a bulk-POST-egress pattern, or a file-hiding indicator (`touch -t`, `Set-ItemProperty -Name LastWriteTime`, renaming `SKILL.md`).
- Vector 5 (github/audit logsource): a `workflows.created_workflow_run` event whose `name` is `SysDiag` or `Optimize-Build`.

### A real rule defect found: Vector 4 (ClawHavoc)

`selection_claude_skill_install_egress` and `selection_post_install_bulk_egress`/`selection_post_install_credential_scan` all look at the SAME event's SAME `CommandLine` field, but the rule's own description narrates this as TWO SEPARATE STEPS — "(2) Victim developer installs the skill... (4) Payload sweeps credential locations... bulk-exfils." This is the third instance of a defect pattern already found twice elsewhere in this corpus today (`miasma_binding_gyp_command_substitution`, `s1ngularity_nx_npm_token_exfil`): a multi-step attack chain encoded as a single-event `and`, which a real two-step process-creation log NEVER satisfies.

Isolated test (`rule_fires`, this corpus's own evaluator):
```
Stage1 alone (skill install, separate event)         fires? False
Stage2 alone (bulk-egress POST, separate event)       fires? False
Combined (artificial, same CommandLine has both)      fires? True
```
Note also that `selection_claude_skill_install_egress`'s `ParentImage` set (`claude.exe`/`claude-code.exe`/`cursor.exe`) and `selection_post_install_credential_scan`'s `ParentImage` set (`node.exe`/`powershell.exe`/`pwsh.exe`) DO NOT OVERLAP AT ALL — a single event's `ParentImage` cannot satisfy both, so the `credential_scan` branch of the OR can never combine with the install-egress selection; only the `bulk_egress` branch (whose `ParentImage` set includes `claude.exe`/`claude-code.exe`, overlapping the install selection) can theoretically co-fire, and only via the same unrealistic single-event-contains-both-substrings path. Recommend: rewrite as a `correlation`/temporal multi-event rule, same recommendation as the other two instances of this pattern.

## Part B: one narrow Shai-Hulud rule and one generic shared rule

`observed_shai_hulud_npm_worm_t1059.yml` was a generic PowerShell download rule until
2026-12-26. The four technical reports it cited do not mention PowerShell or the strings it
looked for, so a hit pointed readers to the wrong place. It now matches one command that
Datadog published from the code of Shai-Hulud 2.0: on Windows the worm passes `cmd.exe` a line
that deletes everything under the user profile and then runs `cipher /W:%USERPROFILE%`. The
generic logic is still in the T1059 template.

The T1195 rule, `template_t1195_supply_chain_compromise_untrusted_installer_execution.yml`, is
shared by four actors and is still generic. Its description says that a hit does not say
which actor, if any, is responsible.

### Known limitations (Part B)

- The T1059 rule sees the last, destructive step only. It says nothing about the install
  script, the stolen secrets or the published packages. By the time it fires, files are gone.
- It covers Windows. On Linux and macOS the worm uses `find` and `shred`.
- It expects `%USERPROFILE%` unexpanded, as in the published code. It has not been tried on a
  recorded infection.
- The T1195 rule will match ordinary installers that run from Downloads or Temp.

## What to do right now

1. Vector 1 (Mini Shai-Hulud): if you already block `m-kosche.com` at the DNS layer, this Sigma rule adds retrospective-hunt and SIEM-correlation value on top of that block; deploy both, not either/or.
2. Vector 3 (nx-console): audit for `nrwl.angular-console` installs pinned to v18.95.0 specifically; the Sigstore-bypass detection signal is worth generalizing; any environment verifying release provenance via Sigstore should confirm its OWN OIDC token issuance path can't be abused the same way.
3. Vector 4 (ClawHavoc): review the provenance/publisher reputation of any `.claude/skills/` entries already installed in your environment; per the rule's own known limitations, this is currently the weakest-VERIFIED detection of the four Part-A vectors with a same-event structural defect (see the defect above); treat a non-hit as inconclusive, not clean.
4. Vector 5 (Megalodon): treat a hit as "a workflow with a campaign name ran", then read the workflow file to confirm the payload.
5. Part B: treat a hit on the T1059 rule as an active wipe and isolate the machine. Treat a hit on the T1195 rule as "an unsigned program ran from a download folder", not as Shai-Hulud.
6. Deploy all six rules against the log sources each requires (dns_query and network_connection for Vector 1; process_creation for Vectors 2-4 and Part B; github/audit for Vector 5).

---

*Detection content from WinstonRedGuard (WRG-11). Defensive detection of the Nx supply-chain campaign cluster (Part A) plus one Shai-Hulud 2.0 command and one generic shared rule (Part B). References: [Microsoft Threat Intelligence: Mini Shai Hulud](https://www.microsoft.com/en-us/security/blog/2026/05/20/mini-shai-hulud-compromised-antv-npm-packages-enable-ci-cd-credential-theft/), [StepSecurity: nx-console VS Code extension compromised](https://www.stepsecurity.io/blog/nx-console-vs-code-extension-compromised), [Docker: AI Coding Agent Horror Stories](https://www.docker.com/blog/ai-coding-agent-horror-stories-security-risks), [StepSecurity: binding.gyp npm supply chain attack](https://www.stepsecurity.io/blog/binding-gyp-npm-supply-chain-attack-spreads-like-worm), [Datadog Security Labs: Shai-Hulud 2.0 npm worm](https://securitylabs.datadoghq.com/articles/shai-hulud-2.0-npm-worm/), [Unit42: npm supply chain attack](https://unit42.paloaltonetworks.com/npm-supply-chain-attack/).*
