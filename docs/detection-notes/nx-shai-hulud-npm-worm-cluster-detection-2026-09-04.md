# Four Separate Supply-Chain Attacks, One Shai-Hulud Command and One Generic Rule

<!-- NOTE-RULES -->
| Rule | Id | Level | Techniques |
|---|---|---|---|
| [observed_mini_shai_hulud_npm_supply_chain_c2_t1071_001](../../resources/examples/command_and_control/observed_mini_shai_hulud_npm_supply_chain_c2_t1071_001.yml) | `6d9183d6-562c-5445-987a-1df5f450f9af` | high | T1071.001 |
| [observed_nx_console_t1195_001](../../resources/examples/initial_access/observed_nx_console_t1195_001.yml) | `e8b66877-6d6f-4fee-92a6-96248e91e242` | medium | T1195.001 |
| [observed_clawhavoc_claude_skills_t1195_001](../../resources/examples/initial_access/observed_clawhavoc_claude_skills_t1195_001.yml) | `b0e7961a-f220-41ad-9d65-dab19c15239c` | medium | T1195.001, T1059.004 |
| [observed_megalodon_github_actions_base64_payload_t1195_001](../../resources/examples/initial_access/observed_megalodon_github_actions_base64_payload_t1195_001.yml) | `4133ef67-73f3-4b48-94db-b5489422b0cc` | medium | T1195.001 |
| [observed_shai_hulud_npm_worm_t1059_003](../../resources/examples/execution/observed_shai_hulud_npm_worm_t1059_003.yml) | `2163f040-cbb7-5941-bbde-f01c58800b2c` | high | T1059.003, T1485 |
| [template_t1204_002_unsigned_executable_from_download_folder](../../resources/examples/execution/template_t1204_002_unsigned_executable_from_download_folder.yml) | `002bd902-f6ee-54dc-9693-235badec6aaf` | low | T1204.002 |
| [observed_mini_shai_hulud_c2_address_t1071_001](../../resources/examples/command_and_control/observed_mini_shai_hulud_c2_address_t1071_001.yml) | `a46284f5-7e84-5400-9a1b-d4b920c3ce40` | medium | T1071.001 |
| [template_t1059_command_and_scripting_interpreter_generic_shell_spawn](../../resources/examples/execution/template_t1059_command_and_scripting_interpreter_generic_shell_spawn.yml) | `f838962e-3d75-5544-a99a-5b84ac31d935` | medium | T1059 |
<!-- /NOTE-RULES -->

> **Corrected on 2027-01-01** after a comparison with the cited pages. This note used to present the first four attacks,
> together with the s1ngularity attack on Nx, as vectors of one "Nx campaign cluster". **No cited source makes that
> link.** The Microsoft page does not mention Nx and the Docker page does not connect ClawHavoc with Nx. The tags
> `wrg.observed.cluster.nx_campaign_4_vector` and `..._complete` are gone from the rules. StepSecurity does connect two
> of them: it calls the nx-console attack the second one against the Nx ecosystem in under a year.
>
> `template_t1204_002_unsigned_executable_from_download_folder` is a generic pattern and names no actor.

## Part A: four separate attacks

**Mini Shai-Hulud: npm packages of the `antv` family (Microsoft, 2026-05-20).** A preinstall hook runs the payload with
Bun, steals CI/CD credentials and spreads to more packages. The command server is `t.m-kosche.com`. The address
`185.95.159.32` is not in the source: it is what the name resolved to on 2026-09-30, and it can change.

**nx-console: a VS Code extension that was malicious for about 11 minutes (StepSecurity, 2026-05-18).** Version 18.95.0
of `nrwl.angular-console` ran `npx -y github:nrwl/nx#558b09d7...` when a workspace opened. That commit holds a stealer
for GitHub, npm, AWS, Vault, Kubernetes and 1Password secrets. It sends them over HTTPS, the GitHub API and DNS, and
leaves a Python backdoor in `.local/share/kitty/cat.py`. The payload also contains code that requests Sigstore
certificates, so stolen npm tokens could publish packages with valid provenance.

**ClawHavoc: malicious skills for the OpenClaw agent (Docker).** Koi Security found 341 malicious skills on the ClawHub
registry; 335 belonged to this campaign. The skill text told the user to run a setup command, which fetched Atomic
Stealer for macOS. All 335 skills used the server `91.92.242.30`. The name of the rule file still says
`claude_skills`; the attack was not about Claude Code.

**Megalodon: injected GitHub Actions workflows (StepSecurity).** In six hours the attacker added malicious workflows to
more than 5,500 repositories. The workflow `name` is `SysDiag` or `Optimize-Build`, and the file decodes and runs a
base64 script. The GitHub audit log records the workflow name but not the file, so the rule matches the two names. A
renamed copy is not detected; search repository content for it.

### What the rules look for

- Mini Shai-Hulud: a DNS query for `m-kosche.com` or a name under it. The address is in the separate rule
  `observed_mini_shai_hulud_c2_address_t1071_001.yml`.
- nx-console: a command line with the malicious version, the commit `558b09d7`, or the backdoor file.
- ClawHavoc: a ClawHub install, then within five minutes on the same Mac a command with `91.92.242.30` or a `curl`
  download piped to a shell.
- Megalodon: a `workflows.created_workflow_run` event with one of the two names.

### Known limitations

- The nx-console rule knows one version of one extension. An update inside VS Code writes no install command.
- The ClawHavoc source prints the server address but not the setup command. The install command and the pipe to a shell
  are our reading. Legitimate skills can have such a setup step.
- No rule here was tried on a recorded infection; the samples are written by hand.

## Part B: one narrow Shai-Hulud rule and one generic shared rule

`observed_shai_hulud_npm_worm_t1059_003.yml` was a generic PowerShell download rule until
2026-12-26. The four technical reports it cited do not mention PowerShell or the strings it
looked for, so a hit pointed readers to the wrong place. It now matches one command that
Datadog published from the code of Shai-Hulud 2.0: on Windows the worm passes `cmd.exe` a line
that deletes everything under the user profile and then runs `cipher /W:%USERPROFILE%`. The
generic logic is in `template_t1059_command_and_scripting_interpreter_generic_shell_spawn`.

The T1204.002 rule, `template_t1204_002_unsigned_executable_from_download_folder.yml`, is
generic and `low`. It matches an unsigned `.exe` or `.dll` that is loaded from a Temp,
Downloads or Installers folder, and needs Sysmon event 7. A hit says nothing about who did it.

### Known limitations (Part B)

- The wipe rule (T1059.003, T1485) sees the last, destructive step only. It says nothing about the install
  script, the stolen secrets or the published packages. By the time it fires, files are gone.
- It covers Windows. On Linux and macOS the worm uses `find` and `shred`.
- It expects `%USERPROFILE%` unexpanded, as in the published code. It has not been tried on a
  recorded infection.
- The T1204.002 rule matches ordinary installers and developer tools: 230 times in 6,410,875
  events from seven clean Windows machines, counted on 2027-01-01 (see
  [rule-evidence.json](../rule-evidence.json)).

## What to do right now

1. Mini Shai-Hulud: block `m-kosche.com` in DNS and search old DNS logs with the rule.
2. nx-console: look for `nrwl.angular-console` 18.95.0 and for the folder `.local/share/kitty`. If either is there,
   replace every secret the machine could read.
3. ClawHavoc: list the OpenClaw skills in use and who published them. No hit does not mean clean.
4. Megalodon: a hit means that a workflow with a campaign name ran. Read the workflow file to confirm.
5. Part B: treat a hit on the wipe rule as an active wipe and isolate the machine. Treat a hit on the T1204.002 rule as
   "an unsigned program ran from a download folder", not as Shai-Hulud.

---

*Detection content from WinstonRedGuard (WRG-11).*

References:

- [Microsoft Threat Intelligence: Mini Shai Hulud](https://www.microsoft.com/en-us/security/blog/2026/05/20/mini-shai-hulud-compromised-antv-npm-packages-enable-ci-cd-credential-theft/)
- [StepSecurity: nx-console VS Code extension compromised](https://www.stepsecurity.io/blog/nx-console-vs-code-extension-compromised)
- [Docker: AI Coding Agent Horror Stories](https://www.docker.com/blog/ai-coding-agent-horror-stories-security-risks)
- [StepSecurity: binding.gyp npm supply chain attack](https://www.stepsecurity.io/blog/binding-gyp-npm-supply-chain-attack-spreads-like-worm)
- [Datadog Security Labs: Shai-Hulud 2.0 npm worm](https://securitylabs.datadoghq.com/articles/shai-hulud-2.0-npm-worm/)
- [Unit42: npm supply chain attack](https://unit42.paloaltonetworks.com/npm-supply-chain-attack/)
