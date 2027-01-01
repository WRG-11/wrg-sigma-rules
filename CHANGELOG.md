# Changelog

All notable changes to the WRG-11 Sigma detection corpus are documented here.

The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this corpus
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

> **Scope note:** this repository is a Sigma **detection corpus**, not a pip
> package. A "release" here is a GitHub tag that marks a public-corpus
> milestone — there is no PyPI artifact, and the detection logic is already
> live on `main`.

## [Unreleased]

### Summary: what changes for you since 2.1.0

The sections below have the details. Counts compare the rule files with the 2.1.0 release.

- **Size.** 294 rule files became 389: 140 are new and 45 are gone.
- **Removed rules.** 34 of the 45 were merged or replaced. The rule that took over lists the old id
  under `related`. The other 11 have no successor: nine could not give a true alert, and two
  searched domain names for made-up words. `docs/retired-rule-ids.json` has the ids that no rule
  lists any more, with the reasons.
- **Renamed rules.** 14 files from 2.1.0 have a new name and the same id. 13 are in the tables under
  "33 generic rules are templates now" and "what `observed_*` means"; the other is the Windows account
  rule, now `template_t1136_windows_account_creation_burst`. Update any path you point to.
- **Titles and author.** Most titles changed and `author` is the same in every rule. Look rules up
  by `id`.
- **Levels.** 131 rules have a lower `level` and two a higher one. If you only alert on `high` and
  `critical`, some rules no longer reach you.
- **Detection.** Most rules that stayed have a changed detection, correlation or log source. Convert
  your queries again and compare them before you deploy.
- **Actor tags.** Generic rules no longer carry `wrg.observed.actor.*` tags. A filter on them finds
  fewer rules.
- **Severity tag.** `wrg.severity.*` is gone. Filter on `level` instead.
- **Status.** 31 rules are `test`, each with a recorded event. The others are `experimental`.
- **Converter.** It needs pySigma 2.5 or later. Queries differ from the 1.x output for many rules.

### Fixed: the Miasma npm worm rule now reads Linux logs too

`observed_miasma_binding_gyp_command_substitution_t1195_002` read Windows events only, but the process list that
StepSecurity recorded comes from a Linux runner. The file now has a second correlation for Linux: a node-gyp build
followed within five minutes by the worm's command from `binding.gyp`, or by curl or wget saving a Bun release under
`/tmp/b-`. The recorded command lines are matching samples. An ordinary build and the official Bun installer do not
match. The Windows part is the same.

- `scripts/sample_match_gate.py` checks every correlation in a file, not only the last one.
- `docs/log-sources.md` counts such a file once, under its last correlation.

### Added: a new sample must say where it comes from

CI rejects a new or changed entry in a `.sample.json` file that has no `origin`. The older ones without it are listed in
`resources/examples/UNLABELLED_SAMPLE_BASELINE.json`. That list can only get shorter: a sample that gets an origin has to
leave it, and `--prune-sample-origin-baseline` takes it out.

### Changed: where the `observed_` samples come from

We went through 220 `observed_` rules whose samples did not all say where they come from. A sample got an
`origin` only when something shows it:

- **`synthetic`, 161 samples.** A detection note says the samples were written from the report, or the event
  holds a value no real system logs: a reserved name such as `example.org`, a documentation address, a cut-off
  hash or user id, or a made-up user name.
- **`documented`, 7 samples for five rules.** The source prints the command or request in full and says it ran
  or was received. Three of these samples are new. A command with a placeholder does not count. Where the source does not print the program path, we added it
  and `origin_ref` says so.
- **No origin, 447 samples.** Nothing shows whether they were recorded or written by hand.

No existing event changed and no rule changed.

### Changed: the AI application server rule covers the attacks Wiz recorded

`observed_ai_app_server_shell_recon_or_download_t1059_004` missed the attacks in a Wiz report of
27 August 2026. Convert its query again.

- **Four new signs.** Python code that downloads with `urlretrieve`, a command that names an `oast.*`
  callback domain, base64 text decoded into a shell, and a program started from a `.claude` folder.
- **Three more servers.** Flowise, Node-RED and Open WebUI, for these four signs only. `id`, `whoami`,
  `curl`, `wget` and `/etc/passwd` are still looked for in Langflow, LiteLLM and n8n only.
- **New title.** "AI Application Server Runs Reconnaissance, a Download or a Hidden Command". The file
  name and the id are the same.

The samples are written by hand. The number of false alerts on a real server is not measured.

### Fixed: 12 rules that a file name could silence

These rules skip a known program, but they looked only at its file name or at a folder that anyone can
write to. An attacker who gave a program that name was missed. The rules now check the full path. Convert
these queries again. If you install one of these programs elsewhere, add your path to the filter.

| Rule | What is skipped now |
|---|---|
| `template_t1114_001_local_email_collection_ost_pst_access` | Outlook under `Program Files\Microsoft Office`, and Windows Search in the system folders |
| `template_t1552_004_unsecured_credentials_private_keys_key_file_access` | `msiexec.exe` in the system folders |
| `template_t1555_credentials_from_password_stores_browser_cred_files` | Chrome, Edge and Firefox under `Program Files` |
| `template_t1588_obtain_capabilities_threat_intel_lookup_dns` | The same, and the folders Chrome and Firefox use when installed for one user |
| `observed_brain_cipher_t1685_001_event_log_channel_disabled` | `wevtutil.exe` in the system folders |
| `template_t1059_001_powershell_encoded_command_execution`, `template_t1027_obfuscated_files_or_information_encoded_payload` | `CcmExec.exe` in `C:\Windows\CCM` and `C:\Program Files\SMS_CCM` |
| `template_t1486_data_encrypted_for_impact_ransomware_extension_marker`, `template_t1486_t1490_ransomware_chain_temporal` | Files in a Tcl `encoding` folder with no other extension before `.enc` |
| `template_t1491_defacement_web_root_content_modification` | IIS and the Linux web servers by path. On Windows, Apache and nginx still only by name |
| `observed_terminalfix_dui70_sideload_t1574`, `observed_uat11587_slc_dll_sideload_t1574` | The library in the two system folders, not in all of `C:\Windows` |

### Added: one page that says how far each rule was checked

`docs/rule-evidence.md` has one line per rule, and `docs/rule-evidence.json` has the same for programs.
Each line says whether the rule was compared with its source, where its matching sample comes from, how
many detections it gave on clean Windows logs, and whether a stock installation writes its log.

- There is no score. "0", "not measured" and "cannot be measured" are three different answers.
- A count belongs to one version of a rule. When the detection changes, the page says "measured on an
  older version" until someone counts again.
- On 2027-01-01, 153 of the 389 rules could be measured on the clean logs: 17 gave 422 detections and
  136 gave none. The other 236 could not, mostly because the recordings hold no such log.
- `scripts/rule_evidence.py` writes both files, and a test fails when they are out of date.

### Fixed: Flowise and Open WebUI rules run against the real logs

Flowise 3.0.13 and Open WebUI v0.9.5 ran on one computer without internet access. The requests the rules
look for were sent with harmless text in place of an attack, and the lines the applications wrote were
matched with the rules. Two rules have a changed detection. Convert these queries again:

| Rule | What the real log shows | What the rule does now |
|---|---|---|
| `observed_open_webui_vega_resource_loader_ssrf_t1190` | `request_uri` holds the address of the server itself | No longer matches every chart when that address is internal or `localhost` |
| `observed_flowise_python_validator_unicode_homoglyph_bypass_t1027` | A saved flow can carry the letter as a `\u` escape | Also matches the escape |

`observed_open_webui_terminal_identity_spoofing_unsigned_forward_t1548` needs one more setting. With the
defaults, Open WebUI v0.9.5 writes no line for a WebSocket.

`docs/application-log-fields.md` has a new Flowise section. In the Open WebUI part,
`AUDIT_EXCLUDED_PATHS` is now `/none`: the old value `/folders` left out folder deletes.

### Fixed: 21 advisory rules that did not match their source

64 rules built on a security advisory were compared with it. 21 had an error.

**11 rules have a changed detection.** Convert these queries again:

| Rule | What the source shows | What the rule does now |
|---|---|---|
| `observed_banks_prompt_jinja2_ssti_t1059` | The payload is only the template text | Also matches text with `{{` or `{%`, without `Prompt(` |
| `observed_open_webui_terminal_identity_spoofing_unsigned_forward_t1548` | The delimiter has to survive one decode | Also matches `%253F` and `%2526` |
| `observed_nvidia_triton_mlflow_model_name_traversal_t1005` | The fix refuses `/` and the exact name `..` | No longer matches names such as `model..1` |
| `observed_apostrophecms_apos_create_password_injection_t1059_004` | `$()` also runs a command; CLI 3.6.1 has the fix | Also matches `$(`; no longer says there is no fix |
| `observed_autogpt_redis_pickle_cache_poisoning_rce_t1059` | The official container runs Python 3.13 | Matches any `python3.x` and `python -m backend.` |
| `observed_gpt_sovits_webui_shell_injection_t1059` | The shell expands `$()` inside quotes | Also matches `$(` and a backtick in a quoted argument |
| `observed_open_webui_katex_stack_overflow_xss_t1059_007` | 100000 `{` come before the markup | Also matches a run of 100 `{` after `$` |
| `observed_open_webui_automation_recurrence_dos_t1499` | Hourly rules cost 0.34 s and are not a real risk | Matches minutely rules only |
| `observed_open_webui_channel_message_cross_channel_overwrite_t1565_001` | The request names the message as `id` | Also matches `id` |
| `observed_open_webui_vega_resource_loader_ssrf_t1190` | An image mark can load a URL too | Also matches such a mark and `localhost` |
| `observed_claude_code_worktree_git_confusion_t1546_004` | The worktree is named `.git` | Also matches a path that ends in `/.git` |

**10 rules have a changed text only.** pgAdmin 9.16 is the fixed version, not an affected one. The
Open WebUI image permission flaw has a version range, 0.7.0 until 0.11.0. The others said that the
rule or its source does something it does not do.

`docs/source-reviews/2027-01-01-advisory-rules.yml` has one record for each of the 64 rules. The
source of one of them, a post on X, was not read.

### Fixed: 62 web server and proxy rules compared with their sources

Each rule was compared with the text it cites. The request from the source, and an ordinary request
to the same path, went through a local nginx 1.31.6 without network access; the log line was then
matched with the rule. All samples are synthetic. No vulnerable product was run.

- **Missed the request in the source.** The three Flyto2 rules for a web server log now read calls
  through `/mcp`, and two of them list every module the advisories name. The AgenticMail rule
  has all 12 master key tools. The GitLab MCP rule has four more tools. The Open WebUI `url_idx` rule
  reads the `/ollama/v1/` routes. The Falcon C2 rule reads `/html`. The Marimo rule and the MCP
  Toolbox rule accept a header that was not sent in a JSON log, where nginx writes an empty text.
- **Address that does not exist.** The SGLang weight update rule no longer names
  `/update_weights_from_huggingface`; the source of the server has no such path.
- **vLLM prompt embeddings.** A text prompt, even an empty one, hid the request. It no longer does.
- **Matched ordinary use.** The Flowise upsert history rule no longer matches the history of one
  flow, and the Open WebUI sync rule no longer matches the compare step. The Flowise Custom MCP rule
  is `medium` now, because the web interface sends the same header.
- **Claude Code null byte.** The two rules no longer read DNS queries. The name is cut before the
  query is sent, so a DNS log cannot hold the null byte.
- **Text only.** Fixed versions or facts in the RAGFlow, vLLM audio, Langflow, and three Open WebUI
  rules.

The records are in `docs/source-reviews/2027-01-01-web-rules.yml`. Three sources did not open and were
not read; the records of the three rules that cite them say so.

The 17 template rules for web server and proxy logs went through the same nginx, without a source to
compare. One changed: the SQL injection rule for sign-in pages now reads `+` as a space and an encoded
form body.

### Fixed: rules that did not match the incident report they cite

All 138 rules that are built on an incident report were compared with the page they cite. Each has a
`comparison` record: 135 in `docs/source-reviews/2027-01-01-incident-report-rules.yml` and three in the
older file. 26 rules changed. No human has reviewed the records.

**Could not match, or matched the wrong thing**

- **LockBit wallet.** The rule looked for an address that OFAC does not list and that is not a valid
  Bitcoin address. It now has the ten addresses OFAC lists for two LockBit affiliates.
- **Four AI-fingerprint rules** (`ansi_color_class`, `decoy_block`, `docstring_density`,
  `hallucinated_cvss`). They looked for the text of our own sample. The scanner writes something else,
  so they never matched its output. They now use the detector name; `decoy_block` also leaves out
  findings about unused imports.
- **ClawHavoc.** The source describes skills for the OpenClaw agent and a macOS stealer. The rule looked
  for Claude Code on Windows. It now looks on macOS for a ClawHub install followed by a download that is
  piped to a shell, or by the address of the command server.
- **s1ngularity (Nx).** The second step was any command with a credential file or an HTTP POST. It is now an
  AI agent started with its safety prompts off, which is what the source describes.
- **nx-console.** The rule matched every `cosign` signing command and any install of the extension. It now
  looks for the malicious version, the commit it fetches and the backdoor file.

**Matched ordinary work**

- **SharePoint CVE-2026-58644.** `csc.exe` is gone: ASP.NET compiles pages with it on healthy servers. The
  description no longer calls the signal corroborated, because no cited source prints a process record.
- **NemesIIS certutil.** A `cmd.exe` parent now needs an application pool account or the web root. Before, any
  certutil download from a command prompt matched.
- **N-central.** `cloudflared` now has to be set up or run as a service. The description says that Huntress did
  not see these signs and that both reports repeat the vendor.

**Missed published indicators**

- Names added to six domain rules: AI espionage on Linux (2), Blinder Tunnel (2), fake PDF Viewer (2), Latin
  America DuckDNS (1), commodity loader (11), counterfeit installers (16).
- GSocket: the path `/usr/bin/systemd-remount-d`.

**Wrong text, same detection**

- **Lazarus wallet.** OFAC lists the address for the Lazarus Group since 2022-04-14, not for Blender.io.
- **axios.** Neither cited source describes two weeks of deepfake calls. The text and its tag are gone.
- **"Nx campaign cluster".** No source links Mini Shai-Hulud, ClawHavoc, nx-console and s1ngularity as one
  campaign. The tags `wrg.observed.cluster.nx_campaign_4_vector` and `..._complete` are gone from the four
  rules; a filter on them finds nothing now. The Miasma text no longer mentions the cluster.
- Storm-2949 (the level in the text), Copilot fetchPage (a version number and a path that the source does not
  have), and two GSocket and mail server rules that said "the same intrusions" without naming them.

T1564 left the coverage matrix: only ClawHavoc had the tag, and its source does not describe the technique.

### Changed: source reviews say who did them

- Every record in `docs/source-reviews/` now has a `review_kind`. `comparison` means the rule was
  compared with the text of its source; `human` means a human read the source. The ledger format is
  now `schema_version: 2`, and a record without a kind is rejected.
- `scripts/observed_evidence_inventory.py` counts compared and not compared rules separately. Only a
  complete `human` record lowers `awaiting_human_source_review`.
- The three records from 1.11.0 are marked `comparison`, because nothing in the repository shows that
  a human read those sources. The count of rules waiting for a human review is now all 264.

### Changed: a shorter README

- The README starts with how to find and use a rule, and has a table of what was tested and what was
  not. The log table moved to `docs/log-sources.md`.
- It no longer tells you to run Hayabusa on `rules/`. Hayabusa 4.6.1 does not read `logsource`, so it
  runs a rule on events the rule was not written for. On seven clean Windows machines, 7,680 of 8,102
  detections came from that. The other 422 are the number our own evaluator finds.
- Tests now compare the sample counts and the sigma-cli example with the repository.

### Changed: one form for titles and one author name

- **Titles.** 360 titles changed. They no longer hold the ATT&CK technique number, which is in
  `tags`, or the word `Template`, and none is longer than 110 characters. Long ones were shortened; the
  description has the details. If your alerts or dashboards look for a title, switch to the rule `id`,
  which did not change.
- **Author.** `author` is `WinstonRedGuard` in every rule. It had 17 spellings, some of which said what
  a rule was built from. The description, `references` and tags say that.
- `tests/test_rule_titles_and_author.py` checks both, and `CONTRIBUTING.md` has the form.

### Added: log settings and a field mapping for AI application rules

- `docs/application-log-fields.md` says how to log what these rules read in Open WebUI, nginx and
  Apache, and what that log then holds about your users.
- `convert_rule` takes `{"pipeline": "open-webui"}`. The rules read `Message`, which the Open WebUI
  audit log does not have; the pipeline maps it to the address and the body. Without it, queries for
  that log find nothing. sigma-cli can use the same file, `resources/pipelines/open-webui-audit-log.yml`.
- With headers, host and request size in the log, 43 of the 64 web server rules can match instead of
  37. The other 21 need the request body.

### Fixed: three Open WebUI rules compared with its source

- `observed_open_webui_shared_chat_file_ownership_bypass_t1005` looked for two words in one record,
  and Open WebUI does not write them together. It is a correlation now: a user shares a chat, then
  requests a stored file within an hour. Opening your own file after sharing matches too. The id is
  the same. Only the `splunk` and `eql` targets can convert it.
- `observed_open_webui_terminal_identity_spoofing_unsigned_forward_t1548` needs no extra logging: the
  standard output of Open WebUI already has the line. The detection is the same.
- `observed_open_webui_signin_timing_account_enumeration_t1087` now says that the audit log leaves out
  the sign-in address from v0.12.0 on.

### Changed: rules recounted on recorded logs

All rules ran on seven clean Windows machines (6.4 million events), 124 attack recordings of OTRF
Security-Datasets and 883 attack steps of CAM-LDS. These are test machines, so the counts are not the
alert rate of a company network.

- **Less noise.** The T1082 template no longer matches the two commands that Evernote runs to read the
  system drive. The Rundll32 template (T1218.011) no longer matches the "Open with" window of Windows.
  Both still match the same attack recordings.
- **Lower levels.** Nine templates moved from `medium` to `low`, because one ordinary action is enough
  to match: archive tool on user paths (T1005), SMB admin shares (T1021.002), process discovery
  (T1057), system discovery (T1082), new account (T1136), web page written (T1491), key file created
  (T1552.004), service started (T1569.002) and unsigned DLL from Temp (T1574). The service from a
  user-writable path (T1543.003) moved from `high` to `medium`; an antivirus installer does the same.
- **Recorded samples.** 14 more templates have a sample copied from a recording and are `test` now:
  T1003.001, T1021.002, T1021.006, T1047, T1053.005, T1136, T1190 (path traversal and XSS), T1204,
  T1548.002, T1552.004, T1558.003, T1569.002 and T1595.002. T1057, T1059 and T1082 also have one, but
  from event 4688 with two fields renamed, so they stay `experimental`.
- Three rules for npm and skill attacks had `status: test` on their base events without a recording.
  They say `experimental` now, like the rule that alerts.

### Fixed: five AI-fingerprint templates now match what the scanner writes

`ai_prose`, `ai_provenance`, `hallucinated_import`, `prompt_artifacts` and `unicode_watermark` looked for one
fixed text. We compared them with real scanner output, 2,698 findings in 778 Python files: `prompt_artifacts`
and `unicode_watermark` matched none of their 76 and 51 findings, `ai_prose` 5 of 240 and `ai_provenance` 15
of 52. The rules now use the detector name and match all of them.

- **Expect more matches.** To get only some findings, add a condition on `evidence`.
- `unicode_watermark` moved from `medium` to `low`, because one curly quote is enough to match.
- The samples are scanner output for test files we wrote, so they stay `synthetic`.

### Changed: the nine AI-fingerprint rules claim only what has a source

We compared each description and false-positive list with the scanner's code and with the cited page.

- Claims without a source or a measurement are gone, such as a false-flag rate of about 30% and "near-zero
  false positives".
- Every description now says what the detector looks for, that the rule matches every finding, and that one
  finding does not prove that a model wrote the code.
- Four templates cited a Google report that does not mention their pattern. They now cite a source that does.
- `hallucinated_cvss` has a new title, because the scanner does not check whether the score is real.
- `hallucinated_cvss` and `decoy_block` moved from `medium` to `low`. Any CVE ID in a comment matches the first,
  and one unused parameter matches the second.
- ATT&CK tags that did not fit are gone, and each remaining tag was checked on the MITRE page. Six rules now
  have T1588.007, `decoy_block` T1027.016, `hallucinated_import` T1195.001 and `unicode_watermark` only T1036.

### Changed: 106 template samples say where they come from

80 template sample files had 288 entries without an `origin`. 106 entries have one now:

- 102 are `synthetic`. The notes of the people who added them say so, or the entry itself shows it, for
  example with an address reserved for documentation.
- 4 are `capture`. Three are harmless events that were found again, field by field, in the clean Windows
  logs. One is an Entra audit event from splunk/attack_data, and its rule,
  `template_entra_audit_service_principal_credential_t1098_001`, is `test` now.
- 182 have no proof either way and stay without a label.

Labelling changed no event. The entries of the five AI-fingerprint templates above were replaced after that.

### Added: recorded samples for two more templates

Seven rules matched a recorded attack but had no sample from one. Two have it now and are `test`:

- `template_t1218_011_rundll32_user_writable_dll`: rundll32 opens a control panel file from
  `C:\ProgramData`.
- `template_t1620_dotnet_reflection_assembly_load`: PowerShell loads an assembly from memory. The
  payload is cut out of the command line, and the sample says so.

The other five matched for a different reason than the rule describes, so they got no sample. The
SharePoint rule (CVE-2026-58644) matched an attack on Exchange.

### Changed: two discovery templates cover more tools

- `template_t1046_nmap_network_service_discovery` now finds NetExec, masscan, Advanced IP Scanner and
  Advanced Port Scanner too. Expect more matches if your IT team scans the network.
- `template_t1482_domain_trust_discovery` now finds SharpHound, `Invoke-BloodHound`,
  `--CollectionMethods`, `nltest /trusted_domains`, and AdFind or dsquery queries for trust objects.
- No new match in 2,187,202 events from clean Windows logs. The added programs never ran there, so
  their false alarms are not measured.
- Both have new titles and a synthetic sample for each tool. File names and ids are the same.

### Fixed: printer addresses without a source

Two rules looked for seven addresses on printers. Only `/cgi-bin/dynamic` had a source. It is
narrowed to the settings pages of Lexmark and Dell printers, and the Kyocera address is now the one
that CVE-2022-1026 uses. The other addresses are gone, some of which ordinary applications could use.

- `template_t1552_unsecured_credentials_multi_vendor_printer_admin`
- `template_t1552_printer_credential_page_burst`

### Fixed: SGLang rules compared with the new advisories

SGLang has published advisories for four of the six flaws since the rules were written.

- The rules name the fixed versions: 0.5.21 (CVE-2026-15969), 0.5.23 (CVE-2026-15976) and 1.0.0
  (CVE-2026-15977 and CVE-2026-15978). No fix was found for CVE-2026-15971 and CVE-2026-14890.
- `observed_sglang_nccl_weight_broadcast_exfil_t1041` covers all five endpoints of its advisory. The
  three new ones are also used by trainers in ordinary work.
- `observed_sglang_server_info_credential_leak_t1552` also matches `/get_server_info`.
- `observed_sglang_lora_adapter_safeunpickler_bypass_rce_t1059` also matches
  `/update_weights_from_tensor`, which the same bypass reaches (CVE-2026-86793). Trainers use it too.
- `observed_sglang_expert_backup_zeromq_pull_rce_t1190` looks at ports 10000 to 10100. SGLang's
  default is 10000, which the old range did not hold.

### Fixed: nine rules that did not fit the record they read

Each was compared with the source or the advisory of its product. Seven missed the real record, and
two alerted on ordinary ones. All nine now have samples for both sides.

- `observed_flowise_sqlite_recordmanager_database_path_override_rce_t1059` and
  `observed_flowise_typeorm_datasource_entities_rce_t1059`: quotes that JSON inside JSON escapes.
- `observed_flowise_nodevm_options_spread_sandbox_escape_t1611`: the request in the advisory, which
  never writes `require.builtin` as one word.
- `observed_flowise_mcp_npm_config_yes_env_bypass_t1685`: the input name Flowise uses,
  `mcpServerConfig`.
- `observed_flowise_python_validator_unicode_homoglyph_bypass_t1027`: the non-ASCII character has to
  be inside the `__name__`. Flowise starts every log line with an emoji, so the old test always held.
- `observed_flowise_overrideconfig_ungated_flow_context_injection_t1565_001`: the field has to be
  inside `overrideConfig`. Ordinary chats send `chatId` too.
- `observed_aws_api_mcp_server_policy_load_failure_silent_bypass_t1685`: the message that
  CVE-2026-16584 leaves, `Failed to load read operations index`. The old one is a second failure.
- `template_t1098_003_account_manipulation_aws_iam_wildcard_admin_policy_created`: reads
  `requestParameters.policyDocument`, with or without spaces and with `["*"]`.
- `template_t1552_001_unsecured_credentials_in_files_kyocera_kmaddrbook`: the address that
  CVE-2022-1026 uses. The old addresses had no source, and the browser filter hid scanners.

### Fixed: the setting that puts request bodies in the Flowise log

Seven Flowise rules asked for `LOG_LEVEL=debug`. In 3.0.13 that setting does not add the request
body they read; `DEBUG=true` does.

### Added: samples for 23 experimental rules

23 rules that had no sample event now have matching and non-matching ones, written by hand. Where
the product's source or its advisory gives the log line or the request, the sample names it in
`origin_ref`. The list of experimental rules without a sample goes from 50 to 7 in this release.

### Added: an index of attacks on AI applications

`docs/ai-attack-index.md` sorts the rules about chat applications, model servers, agents and MCP
servers by attack. It links the matching exercises and code rules, and says what has no rule and
what the sample of each rule rests on. `scripts/ai_attack_table.py` writes it from
`scripts/ai_attacks.yml` and stops when a rule about AI has no place there.

### Fixed: shortened PowerShell switches, PHP and Tomcat, and one wrong technique

These rules match more than before. Check your own exclusions after you update.

- The T1059.001 and T1027 templates looked for `-e`, `-enc` and `-EncodedCommand` only. PowerShell takes every
  shortened form of the switch, and `-ec`, after a dash or a slash. All of them match now; a long dash or two
  dashes, which PowerShell takes too, are still missed. The T1059.001 template also covers `pwsh.exe`.
- The template for a web server that starts a shell covers `php-cgi.exe` and the Tomcat service
  (`tomcat7.exe` to `tomcat11.exe`). A Tomcat started from a batch file runs as `java.exe` and is still missed.
- The template that counts new Windows accounts carried T1585, which is about accounts an attacker opens
  outside your network. It is T1136 now and was renamed to `template_t1136_windows_account_creation_burst`. Its
  id and detection are the same.
- Rules in 27 files carried the date of an incident as their own date. They now have the day the rule was written.
- A test fails when a rule has a date older than the first rule here, or a `wrg.severity.*` tag.

### Removed: the severity tag

The tag `wrg.severity.*` said how bad the reported incident or flaw was. `level` says what a match proves, so
the two could differ on purpose, and in 103 of these 265 rules they did. We never explained the tag here, and
no script used it, so a reader saw two ratings and no reason. Now only `level` is left.

- If you filter on `wrg.severity.*`, filter on `level` instead. The value may differ from the old tag.
- `draft_rule` no longer writes the tag. It still accepts `severity`, but the value changes nothing, and the
  `id` of a draft no longer depends on it. Use `level`.
- No detection changed.

### Changed: 33 generic rules are templates now

The `observed_` prefix says that a cited source describes what the rule looks for. 33 rules had that
prefix, and 29 of them the tag of a threat actor, while their own description called the logic a
generic pattern. This step changed no detection, level or id of a rule that stays.

- 23 of them had the same detection as a template, so the two are one rule now. The template stays,
  takes over the clearer title and lists the old ids under `related`. If you deployed one of these
  rules, replace it with the template.
- Ten had no such template and were renamed. Their ids stay.
- The tags and reports of threat actors are gone from these rules. If you filter on
  `wrg.observed.actor.*`, they no longer appear.
- The Quick Assist rule and the rule for ignored boot failures keep the prefix, because both of their
  sources name what they look for. Their descriptions say so now.
- A test fails when an `observed_*` rule calls itself generic or cites nothing besides an ATT&CK
  technique page.

Merged into a template:

| Old rule | Template |
|---|---|
| `command_and_control/observed_shared_t1071_script_host_web_connection_burst` | `template_t1071_application_layer_protocol_c2_over_http_https` |
| `credential_access/observed_dragonforce_t1003` | `template_t1003_os_credential_dumping_lsass_access_mimikatz` |
| `credential_access/observed_shared_t1110_failed_logon_burst_per_source` | `template_t1110_brute_force_high_volume_failed_logons` |
| `execution/observed_alphv_t1059_001` | `template_t1059_001_powershell_encoded_command_execution` |
| `execution/observed_iran_nexus_tortoiseshell_t1204_001` | `template_t1204_001_user_execution_malicious_link_click_follow_through` |
| `execution/observed_unknown_supply_chain_2026_05_t1059_006` | `template_t1059_006_python_scripting_interpreter_spawned_by_shell` |
| `impact/observed_coinbase_cartel_t1657` | `template_t1657_financial_theft_extortion_crypto_mixer_payout` |
| `impact/observed_nullsec_nigeria_t1491_defacement` | `template_t1491_defacement_web_root_content_modification` |
| `impact/observed_shared_t1486_ransom_extension_write_burst` | `template_t1486_data_encrypted_for_impact_ransomware_extension_marker` |
| `impact/observed_shared_t1490_shadow_copy_or_catalog_deletion` | `template_t1490_inhibit_system_recovery_vssadmin_shadow_copy_delete` |
| `initial_access/observed_blackwater_t1133` | `template_t1133_external_remote_services_anomalous_logontype_10` |
| `initial_access/observed_inc_ransom_t1566_001` | `template_t1566_001_spearphishing_attachment_office_app_child_process` |
| `initial_access/observed_interlock_t1189` | `template_t1189_drive_by_compromise_legacy_plugin_ua_payload_fetch` |
| `initial_access/observed_iran_nexus_tortoiseshell_t1566_002` | `template_t1566_002_spearphishing_link_proxy_side_suspicious_link` |
| `initial_access/observed_lapsus_t1199` | `template_t1199_trusted_relationship_third_party_contractor_pivot` |
| `initial_access/observed_shared_t1078_network_or_rdp_logon` | `template_t1078_valid_accounts_anomalous_remote_interactive_logon` |
| `initial_access/observed_shared_t1190_web_server_spawns_shell` | `template_t1190_exploit_public_facing_application_webshell_spawn` |
| `initial_access/observed_shared_t1195_unsigned_binary_from_download_folders` | `template_t1195_supply_chain_compromise_untrusted_installer_execution` |
| `lateral_movement/observed_shared_t1021_001_rdp_logon` | `template_t1021_001_remote_services_rdp_eventid_4624_logontype_10` |
| `resource_development/observed_apt45_t1588` | `template_t1588_obtain_capabilities_threat_intel_lookup_dns` |
| `resource_development/observed_iran_nexus_tortoiseshell_t1585` | `template_t1136_windows_account_creation_burst` |
| `stealth/observed_iran_nexus_tortoiseshell_t1684_001` | `template_t1684_001_impersonation_persona_generation_tooling_on_host` |
| `stealth/observed_shared_t1027_encoded_powershell_or_long_base64_blob` | `template_t1027_obfuscated_files_or_information_encoded_payload` |

Renamed:

| Old name | New name |
|---|---|
| `collection/observed_medusa_t1005` | `template_t1005_archive_or_powershell_on_user_documents_burst` |
| `collection/observed_shinyhunters_t1213` | `template_t1213_sharepoint_or_confluence_request_burst` |
| `credential_access/observed_shared_t1552_printer_credential_page_burst` | `template_t1552_printer_credential_page_burst` |
| `defense_impairment/observed_aurora_t1685` | `template_t1685_defender_protection_disabled_event` |
| `exfiltration/observed_shared_t1567_file_sharing_host_burst` | `template_t1567_file_sharing_host_burst` |
| `initial_access/observed_safepay_t1133` | `template_t1133_rdp_logon_burst_from_public_address` |
| `initial_access/observed_shared_t1078_remote_logon_burst_per_account` | `template_t1078_remote_logon_burst_per_account` |
| `resource_development/observed_iran_nexus_tortoiseshell_t1585_001` | `template_t1585_001_social_media_signup_burst` |
| `stealth/observed_aurora_t1070` | `template_t1070_security_event_log_cleared` |
| `stealth/observed_iran_nexus_tortoiseshell_profile_setup_t1684_001` | `template_t1684_001_social_media_profile_edit_burst` |

### Changed: `status: test` needs a recorded event

- 31 rules have that status, down from 38. Each has a sample with a field-by-field copy of an event
  from a public recording: OTRF Security-Datasets, CAM-LDS, the regression data of SigmaHQ, the
  Nextron EVTX baseline or Splunk attack_data. The other rules are `experimental`. For most of them no recording was found
  that shows what they look for. `ORIGIN_UNKNOWN_BASELINE.json` is empty.
- The LSASS rule is one of those. It stays silent on five recorded credential dumps, because it asks
  for more than five opens. Its description says so.

### Added: a text-only plugin for the Claude plugin directory

The directory accepts local MCP servers and scripts only from verified organizations, so it has
refused every version of this repository since the end of October. `directory-plugin/` holds what
it does accept: the three skills, rewritten to work without the server, the five detection
patterns, a review checklist and the product table.

- It has no parser. Its skills tell the user that a rule was read, not validated.
- It has its own version, 3.0.0, because an installed copy loses the three server tools when it
  updates. The plugin at the root of this repository does not change.
- `scripts/directory_plugin.py` writes its copied files, and `--check` compares them.

### Removed: nine rules that could not give a true alert

We read the source of each product to find the log line its rule looks for. No product was run.
The ids and reasons are in `docs/retired-rule-ids.json`. T1563 has no rule now.

- vLLM sparse tensor (CVE-2026-56340): vLLM does not log the tensor's indices.
- vLLM hardcoded `trust_remote_code` (CVE-2026-4944): an ordinary load of the model writes the
  same line.
- Open WebUI knowledge file id (CVE-2026-70487): the product does not log the result of the read check.
- Open WebUI model metadata (CVE-2026-54012): the product does not log the result of the ownership check.
- Open WebUI Socket.IO session (CVE-2026-59216): the log does not say which user a session belongs
  to, and the rule matched ordinary requests.
- Open WebUI terminal role (CVE-2026-70490): no line holds both the terminal connection and the
  account's role.
- LibreChat MCP OAuth (CVE-2026-54030): a Sigma rule cannot compare the logged address with the
  address of the server, so ordinary sign-ins matched.
- AgenticMail bridge wake (CVE-2026-57495): the names it looked for exist only in the code.
- foreman-mcp-server session id (CVE-2026-12112): the id is written at DEBUG level, and the rule
  asked for INFO.

### Changed: the level says what a match proves

- 90 rules have a new `level`. Many had copied the severity of the vulnerability or the incident. A
  rule whose match can also come from ordinary work is now `medium` or `low`; `high` and `critical`
  stay where the matched text itself points to the attack. Most of these decisions come from
  reading the rule, not from measured false-positive rates.
- `draft_rule` takes `level` on its own and defaults to `medium`.

### Fixed: nine rules that searched for text the product does not write

- RAGFlow node name, three Flyto2 rules and FastGPT read the request body from a web server log.
  Their definitions say so. The RAGFlow rule and two Flyto2 rules (internal address, file write)
  also match a body in which nginx wrote each quote as `\x22`.
- The Bedrock AgentCore rule reads the line `Installing packages:` that the SDK writes.
- The Open WebUI image URL, channel message and chat features rules also match the body as the
  product's audit log stores it, with escaped quotes.
- Rules for Open WebUI, Flowise, pgAdmin, MaxKB and Langroid name the setting that controls the log.
  For the three MCP database templates we found no such setting, and they say so.

### Added: rules for AI applications that are being exploited

- Six rules for flaws in Kestra, Langflow, LiteLLM and marimo that are on CISA's list of
  exploited vulnerabilities. Five read a web server or PostgreSQL log and name the CVE:
  CVE-2025-3248, CVE-2026-0770, CVE-2026-9198, CVE-2026-33017, CVE-2026-39987, CVE-2026-42208 and
  CVE-2026-49869. The sixth looks for a Langflow, LiteLLM or n8n server that runs `id`, `whoami`,
  `curl` or `wget`, or reads `/etc/passwd`. It shows what follows a break-in and names no CVE.
- The samples were written by hand from the advisories, the code and the published attack reports.
  No rule was tried against a live attack, and the false-positive rate on real logs is not measured.
- Three of the web rules look for a client that is not a browser, so an attacker who sends a browser
  name gets past them. Each rule says so.

### Added: a page from product name to rule

- `docs/rules-by-product.md` lists the rules about a named product with their CVE numbers.
  `scripts/product_table.py` writes it from the index, and a test fails when it is out of date or
  when a rule with a CVE has no product.
- The README opens with the rules and with a way to run them in Hayabusa; the MCP server follows.

### Added: the rules in a directory called `rules/`

- `rules/` holds a generated copy of the rule files in `resources/examples/`, in the
  same tactic directories and without the samples. It leaves out a template that repeats the
  detection of an `observed_*` rule, because the two would report one event twice. At least one rule
  collector skips any path that has `examples` in it. No file under `resources/examples/` moved or changed.
- `scripts/sync_codex_runtime.py` writes both generated copies and `--check` compares both. It
  stops without writing when a rule was put into `rules/` by hand.

### Fixed: host lists that matched other sites

- Six rules looked for a host name anywhere in the field, so `x.com` also matched `netflix.com`
  and `file.io` also matched `profile.io`. They now match the listed host and its subdomains:
  the T1567 file-sharing burst rule and template, and the T1585.001 and T1684.001 rules and
  templates. A log that writes the port into the host field (`x.com:443`) no longer matches.
- The T1078 logon rule was titled "Outside Service and Admin Accounts" but never left those
  accounts out. The title now says what the rule does. Its detection and id are unchanged.

### Fixed: a vLLM rule that searched for text vLLM does not write

- The vLLM `structured_outputs.regex` rule (CVE-2026-55574) searched for that dotted name, which
  is not in a request body or a vLLM log line. It now reads the regex value from the JSON body
  and from the "Received request" line that vLLM writes with `--enable-log-requests`. It also
  matches open ranges such as `(a+){2,}`. A nested quantifier elsewhere in the request no longer
  counts.
- The LAPSUS$ T1621 and T1199 rules no longer cite CISA AA24-038A. That advisory is about Volt
  Typhoon. The T1621 description now names MITRE ATT&CK G1004 as its source.

### Added: where a sample event comes from

- Entries in a `.sample.json` file can say `origin`: `capture` for a recorded log,
  `documented` for the log example in the rule's source, `synthetic` for one written by hand.
  The first two also need `origin_ref`.
- CI asks every new `status: test` rule for a matching sample with one of the first two. The
  38 rules that already had that status are listed in `ORIGIN_UNKNOWN_BASELINE.json`, because
  nobody recorded where their samples came from. The list may only get shorter. No rule
  changed its status or detection.

### Changed: two Windows rules that missed a command their technique covers

- The shared T1490 rule also matches `reg add` commands that set `DisableSR` or `DisableConfig`
  to 1 under a `SystemRestore` key. The T1490 template already did, so the two now hold the same
  detection. The title names the new behavior; the file name and id stay. In seven clean Windows
  log sets `reg.exe` ran 85 times and the new part matched none of them.
- The T1082 template also matches `wmic.exe` run directly with a computer, operating system,
  disk or antivirus query; before, it only looked at cmd and PowerShell. `wmic.exe` ran once in
  those log sets, and that run matched: Evernote asking for the system drive. The rule lists it
  as a false positive. One run is too few to say how often this happens.

### Added: reviewed rules and actor attributions

Corpus 294 → 389 rules since 2.1.0, the batches below included.

- 28 rules from incident reports and seven Entra audit templates, each with a
  matching and a non-matching sample event. None has been run against production
  telemetry.
- 15 rules for nine extortion groups that had no rule here: AoQin, BAVACAI, Booba
  Project, Brain Cipher, HYFLOCK, m3rx, MetaEncryptor, Silent Ransom Group and
  2027 Dataleaks. The last one shares a Quick Assist rule with Silent Ransom
  Group. The behavior in each rule is written in the cited report.
- 32 actor tags on 12 existing rules, each with a source that ties that actor to
  the technique.
- Three more command-and-control domains in the keyv npm worm DNS rule.
- Three rules for tools from the Osiris intrusion that Symantec described: a Mimikatz
  build named `kaz.exe` (T1003.001), the Poortry driver `multia.sys` (T1685) and
  Rclone connecting to Wasabi (T1567.002). The first two know one name and one hash,
  so they miss the same tool rebuilt under another name.
- A rule for the service name the Eclipse locker uses to spread (T1569.002). Spreading
  is switched off in the published build; the rule and its note say so.
- `template_t1003_001_lsass_memory_single_open_narrow_access`: one open of `lsass.exe`
  with one of three access masks. The T1003 burst template needs more than five opens.
- `template_entra_audit_service_principal_credential_t1098_001` also matches a certificate or
  secret change on an application. A recorded event showed that the rule missed it.
- Four rules from public reports: container listing (T1613) and a privileged container
  (T1611) through the Docker socket, a Raspberry Pi SSH worm (T1021.004) and a new
  SharePoint or OneDrive site administrator (T1098.003). None was measured on clean logs.
- `docs/atlas-mapping.md` lists 16 rules that match a MITRE ATLAS 2026.12 technique, with
  the reason for each.
- A note lists the 14 rules that matched recorded events from splunk/attack_data.
- README says how many different detections the rules hold, and a test measures it. The
  test treats `gt: 5` and `gte: 6` as one threshold.
- A rule for the Run key of LEMPO, a TA456 tool that Proofpoint described (T1547.001).

### Added: OAuth codes sent to an address you did not list

- `template_t1528_mcp_oauth_authorize_unlisted_redirect` matches an authorization request
  whose redirect address is neither this computer nor a listed client, on hosts that serve
  MCP. List your own clients before you use it. On 71 requests chosen to be hard it matches
  31 of 41 hostile ones and, of 30 harmless ones, 8 with the clients listed and 15 without.

### Added: which log each rule needs

- README has a table that counts the rules by log source and says whether a stock
  installation writes that log and what turns it on. `scripts/logsource_table.py` writes
  it from the rule files and stops on a source, event ID or field it does not know. The
  defaults come from vendor documentation, not from a test on a machine.
- Six proxy and web server rules now say in `logsource.definition` that they read a field
  the default log format leaves out (T1189, T1204.001 and T1499, two rules each).

### Added: a record of removed rule ids

`docs/retired-rule-ids.json` lists the four ids from 2.1.0 that no rule named any more,
with the reason and, for two of them, the rule that replaced them. A test compares the
corpus with the last release, so the next removal has to leave a record too.

### Changed: rules named after an actor that matched generic behavior

23 `observed_*` rules used the logic of a `template_*` rule, some with a threshold added,
and did not say that a hit points to no actor. Each cited report was checked for something
only that actor leaves behind.

- Five rules now match what a report names, and are `experimental` again: the Shai-Hulud 2.0
  wipe command (T1059), the CRPx0 `sys32data` folder (T1204.002), three files from the
  changed JDownloader Linux installer (T1036.005), the custom Play build of `psexesvc`
  (T1021.002) and 187 domains Facebook listed for Tortoiseshell (T1583.001). They match far
  less than before; the generic logic is still in the templates.
- 17 rules keep their logic. Their title now names the behavior and their description says
  that a hit does not say who is responsible.
- The T1588 rule and the shared T1027 rule lost their APT45 tag and source. The report
  describes prompts sent to an AI model, not these techniques.
- The shared T1027 rule and the T1059.001 rule lost their ALPHV tag: none of the three
  sources describes encoded commands or PowerShell. The T1027 rule names no actor now; both
  keep their file name and id. The T1059.001 rule cites CISA AA23-352A for Play instead.
- The Tortoiseshell note no longer says that the reports describe AI-generated personas.

### Removed: actor tags that their sources do not support

The sources cited for these tags do not describe the technique for that actor, so
the tags and their references are gone. No rule was removed and no detection logic
changed. For CRPxO, Securotrop, ShadowByt3 and Anubis, one cited page each refused
automated reading; those tags are removed on the sources that could be read.

- T1567, repeated connections to one file-sharing host: Barracuda, Blackwater,
  CRPxO, Emperador, Genesis, KryBit, MS13-089, Panzer, Securotrop and WorldLeaks.
  The sources report stolen data or a leak-site listing, not an upload to a web
  service.
- T1486, burst of file writes with ransomware extensions: Panzer and Securotrop.
  The sources repeat a leak-site listing and do not mention encrypted files.
- T1490, shadow copy or backup catalog deletion: Stormous. The rule cited a
  search page, which describes no technique.
- T1078, network or RDP logon: AuditTeam. The sources list victims and do not say
  how the group gets in.
- T1567, the same rule: Global Secret Group and Kairos. The sources describe theft and
  extortion, not how the data left.
- T1486, the same rule: Global Secret Group. The source says encryption is not verified.
- T1190, web server process spawning a shell: Nova and Rhysida. The sources name stolen
  accounts, phishing and remote services as the way in, not an exploited application.
- T1110, failed logon burst: LAPSUS$. The sources describe bought and stolen credentials,
  not password guessing.
- T1566.001, shell started by an Office program: INC Ransom. The sources mention phishing
  but no attachment.
- T1021.001, RDP logon: Anubis. The sources describe the encryptor and wiper and
  do not mention RDP.
- T1071, script host with repeated web connections: ShadowByt3. The sources
  describe no web-protocol command and control.
- T1491, page file written under a web root: Nullsec Nigeria. The post relays a
  claimed website hack and data leak and does not mention defacement. The rule has
  a general title now.
- T1189, payload download by a browser with an outdated plugin: Interlock. The
  article describes fake verification pages, which this rule does not detect. The
  rule has a general title now.

### Fixed: wrong ATT&CK pages on eight rules

- The Qilin T1555 rule cited S1133, which is Apostle, unrelated malware. It now
  cites a Sophos incident report that describes Qilin harvesting passwords saved
  in Chrome. The BleepingComputer link is gone because that article does not describe
  it, and so is the victim's incident page, which was not read for this.
  The detection follows the report too: `IPScanner.ps1` or `LD` written under SYSVOL.
  Files written under a browser profile are still covered by the T1555 template.
- Seven Tortoiseshell rules cited group G0107, which is Whitefly, another group.
  The link is gone; the Meta and Proofpoint reports stay.

### Fixed: detection notes that said more than their sources

- The Interlock note said its sources describe outdated Java, Flash and Silverlight
  browsers. The article does not. The unread second source is no longer cited there.
- The note on the Qilin T1555 rule credited the technique to Microsoft and to the
  Synnovis reporting without a source for it. It now follows the Sophos report.

### Security

- The image publishing workflow put the release tag straight into a shell command, so
  a crafted tag name could run commands there. Only someone allowed to publish a
  release can choose that tag. It now goes through an environment variable, and a test
  rejects the same pattern in every workflow.

### Changed: three technique templates match more forms of the same action

- `template_t1090_netsh_portproxy_configuration` also matches the short form
  `netsh int portproxy add`.
- `template_t1485_data_destruction_secure_wipe_tooling_mass_deletion` also matches
  `cipher /w:`, which overwrites deleted data in free disk space.
- `template_t1490_inhibit_system_recovery_vssadmin_shadow_copy_delete` also matches
  `reg add` turning System Restore off by policy, in any letter case and with the
  value before or after its name.
- Each has matching and non-matching sample events; two of them had none.

### Changed: five rules for three techniques match one more form each

The template of each technique gets a new condition, and so does one `observed_*`
rule for T1059.001 and T1059.006. In the `observed_*` rules it is a generic pattern, not something the
cited report describes; their descriptions say so.

- T1036.005 also matches `svchost.exe`, `lsass.exe`, `csrss.exe`, `winlogon.exe`,
  `services.exe` and `spoolsv.exe` by file name outside the Windows system folders.
  Before, only the original file name inside the binary was checked.
- T1059.001 also matches `conhost.exe --headless` with PowerShell on its command
  line.
- T1059.006 also matches `python -c` with both `base64` and `exec(` on the command
  line, whatever the parent process is.
- Narrower: the T1036.005 template now ignores `C:\Windows\WinSxS\`, so a fake system
  process started from that folder is no longer reported.
- Measured on clean logs of two machines, a Windows 11 client and a Windows Server
  2022 domain controller (2,187,202 events): the new conditions matched nothing.
  The T1059.006 rules still match three benign Python starts there, as before.
- Measured on the 192 attack recordings in the SigmaHQ repository: each new
  condition matched one recording that the rule missed before. One recording per
  condition shows that it can fire, not how much it catches.
- The three templates had no sample events. They have matching and non-matching
  ones now and leave the exception baseline.

### Changed: what `observed_*` means

- `observed_*` now means "derived from a specific, cited source": an incident or
  campaign report, or a published vulnerability advisory. The earlier definition
  named incidents only, but 126 of the 253 rules with this prefix rest on an
  advisory or another vulnerability disclosure. None of them was renamed.
- The author line of 115 of these rules said "derived from breach corpus". It now
  says "derived from a published vulnerability advisory".
- 13 rules did not say what they are based on. Their descriptions now do. For 12
  of them the source reports no attacks. The Gogs flaw was used in a cryptojacking
  campaign after its disclosure; that rule now says so and names the CVE and the
  fixed version.
- The coverage resource prints "Rules from a cited source" instead of "Incident
  rules".
- The four `observed_ai_fingerprint_*` rules no longer carry a scan summary with
  placeholder paths. Their shared detection note now says which pattern the
  cited report describes for each of them.
- Five code review rules look for a general pattern that their reference does not
  describe, so they are templates now. Rule ids are unchanged. Paths are under
  `resources/examples/code_review/`:

  | Old name | New name |
  |---|---|
  | `observed_ai_fingerprint_ai_prose.yml` | `template_ai_fingerprint_ai_prose.yml` |
  | `observed_ai_fingerprint_ai_provenance.yml` | `template_ai_fingerprint_ai_provenance.yml` |
  | `observed_ai_fingerprint_hallucinated_import.yml` | `template_ai_fingerprint_hallucinated_import.yml` |
  | `observed_ai_fingerprint_prompt_artifacts.yml` | `template_ai_fingerprint_prompt_artifacts.yml` |
  | `observed_ai_fingerprint_unicode_watermark.yml` | `template_ai_fingerprint_unicode_watermark.yml` |

### Fixed: rules that missed logged requests or described more than they check

- nginx logs a quote as `\x22` and a header that was not sent as `-`. Thirteen
  webserver rules did not allow for one or both and gave wrong results on such
  logs. They now accept both spellings.
- Four rules now follow the published advisory. The Network-AI rule looks for a
  missing `Authorization` header instead of a `secret` field that clients never
  send. The MCP Pinot rule also covers the read tools and servers behind a
  proxy. The Microsoft APM rule no longer needs a deploy directory in the `ln`
  command. The Flowise IPv4-mapped rule ignores mapped public addresses and
  recognizes the hexadecimal and uncompressed forms.
- The MCP Toolbox rule needs `admin` in the tool name, not anywhere in the body.
- Four templates no longer match these benign events found in clean Windows logs:
  NSIS installer plug-ins, files written by `msiexec`, and long tokens on the
  command line of programs that do not run scripts.
- Eight rules no longer match these benign events found in clean Windows logs:
  NSIS, Inno Setup and 7-Zip installer files, Chrome's setup program, Defender's scan
  driver, public root certificate bundles, four scheduled service starts and
  long tokens on browser command lines. Each description names what the filter
  misses.
- The two T1199 rules and three T1078 logon rules ignore logons of computer
  accounts. The T1078 rules also ignore the anonymous logon Windows records on
  its own host at start-up. The T1199 rules lost a filter on workstation names
  starting with `INT-`: Kerberos logons rarely carry that name.
- The two T1585 account-burst rules count created accounts only. Creating one
  account also logs an enable and a change event, so six events could mean two
  accounts; setting up a Windows machine was enough to raise the alert.
- 36 rules, most of them for Flowise, Open WebUI and SGLang, described checks
  they do not make, such as comparing the caller with the owner of a record.
  Their descriptions now say what is matched and what the log cannot show.

### Changed: the README says who the corpus is for

- The first screen names the reader, says that no rule is marked stable yet, and shows
  one rule with its Splunk and Elasticsearch queries. A test converts that rule and
  compares.
- A help line says where questions and vulnerability reports go, and the sibling
  project list is complete.

### Changed: severity levels

- Nine pairs of rules had one detection and two levels. In eight of them the `observed_*` rule moved
  to the `medium` of its template: T1027, T1059.001, T1071, T1110, T1486, T1566.001, T1588 and T1657.
  T1071 was `critical`, the others `high`, so alerts limited to those levels no longer include them.
  The T1190 webshell template moved from `medium` to the `high` of its observed rule.
  A test now compares the levels of rules with the same detection.
- The encoded-payload pattern now recommends `medium` and says when `high` fits. It recommended
  `high`, while the four rules it lists are `medium`.
- `level` now says what a match proves, not how severe the flaw is. 40
  rules that also match ordinary or administrative activity moved to `low` or
  `medium`, five Entra ID audit rules among them. 26 were `high` or `critical`,
  so alerts limited to those levels no longer include them.
- The OpenClaw redirect rule (T1567) moved from `high` to `medium`. It does not compare
  hosts, so it also matches a redirect to the same host; its description and note said
  it matched only another host.
- The Kong rule (T1190) names an ordinary User-Agent with `system:` as a false positive.
  Its level is unchanged.

### Fixed: the sample checker no longer guesses at modifiers it does not support

- `sample_match_gate.py` dropped a modifier it did not know when `contains`,
  `startswith` or `endswith` stood next to it, for example `windash` or
  `base64offset`. It now reports an error and exits non-zero, also when another
  selection already decides the result.
- `re|m`, `re|s` and `exists` are evaluated.
- A selection that is not a mapping, or an unknown selection name in a condition, is
  always an error.
- A number and its text form now count as equal, and `gt`, `gte`, `lt` and `lte` read
  a number written as text. Before, the first never matched and the second crashed.
- No rule in the corpus uses an unsupported modifier.

### Changed: sample checker

- `scripts/sample_match_gate.py` treats an absent field as matching only an
  explicit null. A numeric modifier used to raise an error, and a text or regex
  modifier searched the word `None`.

### Added: rules from recent incident reports

- 60 experimental rules, each checked against the vendor report or advisory it
  cites. Many cover attacks on AI gateways and model servers, or fake installer
  and ClickFix campaigns. Every rule ships with a matching and a non-matching
  sample event. None has been run against production telemetry, and rules that
  list domains or addresses lose value as those are retired.

### Removed: links to single leak-site records

- 31 references in nine rules and one in a detection note pointed at a
  leak-site record whose address contains the victim's name. They are gone; the
  note now links to the group page. A test keeps such links out.

### Changed: pySigma 2

- The converter now needs pySigma 2.5 and the matching backends (Splunk 3.3,
  Elasticsearch 2.3, OpenSearch 2.2) and pipelines (3.1). The 1.x line is no
  longer supported.
- Security: pySigma up to 1.5.1 is affected by GHSA-h72c-mm3x-7r8c, and versions
  before 2.1.1 by GHSA-2j5x-hjg8-c64g. In both, a hostile processing pipeline
  file can run commands. The converter here only uses the pipelines that ship
  with the pinned packages and does not load pipeline files, but the old
  requirement installed an affected version.
- Queries differ from the 1.x output for many rules. Among the differences:
  ES|QL string matching is case-insensitive, regular expressions in the
  Lucene, EQL and ES|QL targets match substrings, and Splunk now converts
  `temporal_ordered` correlations with an ordering `where` clause.
- `eql` no longer converts `value_count` or unordered `temporal`
  correlations; the converter reports a capability gap and names the targets
  that can.
- The `windows-audit` pipeline now rejects a `User` value that holds a domain
  and a user name (one rule: scheduled task creation from a scripting host).
  Event 4688 keeps the two in separate fields, and the 1.x query filtered on a
  `User` field that the event does not have, so that exclusion never applied.
- One regular expression (Flowise Unicode homoglyph rule) is written without
  `\x` escapes so that the Lucene-family targets can translate it. It now
  ignores control characters and DEL.

Corpus 294 → 354 rules: 60 rules from recent incident reports were added; the
other rules added since the last release are offset by the ones this review
merged or removed.

A review of every rule on 2026-12-22 found rules that could not match real
telemetry, rules that matched far more than they claimed, and statements their
sources do not make. Detection logic changes for those rules; merged and
replaced rules list their old ids under `related`. Check your converted queries
before upgrading.

### Detection fixes

- The OpenClaw redirect rule read `cs(Location)`, a request header. `Location`
  is a response header, so the rule now reads `sc(Location)`.
- The T1219 remote access template named `ScreenConnect.Client.exe`, a process
  name found in neither LOLRMM nor SigmaHQ. It now matches
  `ScreenConnect.ClientService.exe` and `ScreenConnect.WindowsClient.exe`, and
  also `MeshAgent.exe`.
- The Windows rules were run over the clean Windows 11 and Windows Server 2022
  logs of evtx-baseline v0.8.5. Fixed after that run:
  - The Qilin T1555 rule matched browsers writing to their own profile (3,966
    events). It now leaves out Chrome, Edge and Firefox in their install folders.
  - The three ransomware extension rules counted Tcl character tables (`.enc`)
    as encrypted files; one Python installation passed the burst threshold.
  - The LSASS access rules reached their threshold on `MRT.exe` and
    `WmiPrvSE.exe`. Both are left out by full path.
  - The service template (T1543.003) read a user folder in an argument as the
    location of the service binary.
  - The discovery template (T1083) read `rmdir /s` as `dir /s`.
  - The shared T1195 rule is `medium` instead of `critical`, and the JDownloader
    T1059.006 rule `medium` instead of `high`: ordinary installers and VS Code
    match both.
- The T1078 logon rules excluded RDP sessions by accounts starting with
  `admin_`, which is what a stolen administrator account looks like. The
  exclusion is removed; expect hits from planned maintenance.
- The T1021.001 RDP template carried the same `admin_` exclusion. Removed.
- The T1078 logon rules also excluded accounts starting with `svc_`. A name
  prefix is not proof of a service account, so that exclusion is removed too;
  expect hits from scheduled service logons.
- Rules selected fields their log source never emits. Moved to the log source
  that has them: `process_creation` (T1005 and T1027 `file_event` rules, the
  `email` and `webserver` rules that read `Image`), `process_access` (LSASS
  access), `dns_query` (resolver rules that read `QueryName`), `image_load`
  (unsigned module loads).
- Seven MCP rules looked for the JSON-RPC call in the URL. MCP sends it in the
  body of a POST, so they now read `cs-body` and say so in
  `logsource.definition`. The Code Runner rule also requires both `run-code` and
  `tools/call`; either one was enough before.
- The GitHub audit log has no `workflow_run` action and no `workflow_ref` field,
  so the Megalodon and TanStack rules could not match. Both now use
  `workflows.created_workflow_run`. The TanStack rule cannot tell a fork pull
  request apart there and is `low`.
- Internal addresses: `172.` as a prefix covered public space, and a bare `10.`
  matched inside other numbers. Both are CIDR ranges or anchored expressions.
- Service installation (7045) reads `ImagePath`; Windows logon-failure
  correlations group by `IpAddress`.
- Single-event placeholders became correlations: DNS tunneling matched every
  event with `EventID: 1`, and credential replay matched every successful
  sign-in. The Open WebUI DNS-rebind rule now requires a public answer followed
  by an internal one.
- The Copilot `fetchPage` rule looked for `file://` in file telemetry, which
  records paths, not URIs. It is now `medium`.
- Two masquerading rules matched every start of `explorer.exe` from
  `C:\Windows`.
- The GitHub token template also matches the stateless `ghs_` installation token
  format.
- The admin-share template named `copy.exe`, which does not exist; it now
  matches the `cmd.exe` built-in.
- `*` and `?` are wildcards in Sigma. `"Action":"*"` matched every IAM
  statement and `/*` matched any path; both are escaped now.
- The admin-share rules excluded machine accounts through `AccountName`, a
  field event 5140 does not have. They read `SubjectUserName`.
- The noPac template watched account creation and user-account changes. The
  attack renames a computer account, which is event 4781.
- MFA prompt bombing is T1621 and appears in sign-in logs. The two rules that
  counted permission changes on objects named "MFA" now count failed MFA
  requests per account in Entra ID sign-in logs.
- Windows logon rules declared `category: authentication`, which no Sigma
  pipeline maps. They declare the `security` service.
- The revoked-token and sign-in enumeration rules for Open WebUI asked one log
  line for two events, or for a marker nothing writes. Both are correlations.
- The pgAdmin rule matched any transaction. It now requires a write after the
  transaction-ending keyword in the same statement text.
- The `.mcp.json` rule missed the file at the repository root.
- Three stable-diffusion.cpp rules looked for a model load in file-creation
  events and matched any program with `sd` in its path. One process-creation
  rule replaces them.
- The T1491 web-root rules listed Linux web roots under `product: windows`.
- Lookalike-domain rules required query parameters no proxy writes, and their
  outlet allow-list missed subdomains.
- Proxy, web server and mail rules no longer declare `product: windows`.
- Rules looked in the URL query for values the request carries in its body or
  path, so the attack could not match: WhatsApp bridge, Milvus, NAT64, cache
  traversal, terminal proxy encoding, F5-TTS, Gradio FileExplorer and file
  fetch, vLLM audio, Open WebUI tool source, two profile-edit rules.
- The terminal preview rule looked for a component variable name (`serveUrl`)
  as a URL. It matches the preview route.
- The postMessage rule expected a foreign `Referer`; the injected prompt is sent
  by the application's own page. It correlates a cross-site navigation with the
  prompt that follows.
- The Triton MLflow plugin is a command-line client, so its rule reads process
  creation, not proxy traffic.
- Two Playwright SSRF rules are one `network_connection` rule on the loader's
  browser.
- 31 rules about requests a server receives moved from `proxy` (a client's
  outbound log) to `webserver`, with the webserver field names.
- Process rules named `npm.cmd`, `.bat` or `.msi` as process images; a batch
  file runs inside `cmd.exe` and npm inside `node.exe`.
- The exclusion for the SCCM installer matched any command line with
  `-NoProfile -EncodedCommand`. It now also requires the `CcmExec.exe` parent.
- Linux shell lists include `dash`, the target of `/bin/sh`; Windows web-shell
  lists name `bash.exe` and `sh.exe`.
- `-s` and `-O` matched as substrings of longer options.
- The Windows-MCP rule expected a `windows-mcp.exe` parent; the server runs in
  the Python interpreter.
- The PraisonAI rule looked for `;` in the `git` command line, which the shell
  never passes to `git`. It correlates the fetch with the next tool the same
  shell runs.
- The MaxKB rule looked for `MSG_FASTOPEN` in command lines; tool code runs from
  a file. It flags the sandbox account reaching a blocked address.
- Proxy and web server field names follow the Sigma spelling; rules that need a
  field outside the standard set name it in `logsource.definition`.
- Tactic and CVE tags use the Sigma spelling, two correlations gained a `level`,
  and the canonical-pattern pages use fields that exist in their log sources.

### Statement fixes

- Every application-log rule now says in `logsource.definition` what the log
  has to record, and names the markers upstream code does not write.
- The three T1190 templates no longer call a lab probe a validation of the rule.
- Removed from two templates what no cited source says: a DNS-exfiltration
  variant of Megalodon, and a broker-and-replay chain attributed to TeamPCP.
- The Hudson Rock figure is 331 of 978 GitHub usernames matching
  infostealer-infected computers, not a share of affected organisations.
- Corrected the severity score of the Flowise CSVAgent advisory and noted the two
  scores published for the GitLab MCP server advisory.
- Replaced advisory and issue links that now return 404 with NVD records.
- Logon rules that match every remote logon are `low`; the four-in-15-minutes
  burst is `medium`, not `critical`.

### Removed

- The two newly-registered-domain rules searched domain names for made-up words.
  Domain age needs an enrichment feed this corpus does not define.

### Tooling

- The sample gate reads values as Sigma does (case-insensitive, wildcards), and
  a sample it cannot evaluate fails the rule instead of passing it.

### Changed

- Two T1027 rules with identical logic are one shared rule. The connections to
  the campaign addresses in the Mini Shai-Hulud and axios DNS rules are now
  their own `network_connection` rules.
- Replaced generic false-positive warnings in 64 rules with specific benign
  scenarios and documented authorized administrator RDP maintenance logons
  (`LogonType 10`) in one additional rule.
- The README opens with the three tools, the size of the corpus and the Claude
  Code install commands, and goes from 264 lines to 204. The steps for Codex,
  Cursor and other MCP clients moved to `docs/install.md` unchanged.
- "What it does" is split into "Skills" and "Conversion"; the text is the
  same. The audit commands are no longer repeated in the README, because
  `docs/evidence-review-audits.md` already lists them. "Scope" no longer
  repeats what "Rule status" says about `stable`.
- The MCP container image builds on `python:3.13-slim` instead of
  `python:3.12-slim`, still pinned to a sha256 digest. The pin test in
  `tests/test_image_contents.py` now accepts any `python:3.X-slim` digest
  pin, so a reviewed Dependabot bump of the minor version no longer fails it.

### Fixed

- One rule description
  (`observed_photo_zip_nodejs_run_key_persistence_t1547_001`) and its detection
  note still named a maintainers' tool as the way the advisory was found. Both
  now say only what a reader can check: the rule was authored from the
  published Microsoft advisory.

### Added

- Six Entra audit detection templates (`template_entra_audit_*`) for
  application consent, service principal credentials, privileged role
  assignments, MFA method changes, Conditional Access policy changes and
  federation trust changes. Each has positive and negative event samples.
- `tests/test_sigma_validate_rule_corpus.py` fails when a rule's file name
  starts with neither `observed_` nor `template_`. The existing prefix checks
  only looked at rules that had one of the two.
- `tests/test_readme_links.py` fails when a relative link in the README or in
  a page directly under `docs/` points at a missing file or at a heading that
  is not there.

### Added: supply-chain checks and guard tests

- The container image installs exact, hashed versions from
  `requirements-lock.txt` (`pip install --require-hashes`).
- CI audits those versions with `pip-audit`.
- Tests now fail if the lock drifts from `requirements.txt`, if `.mcp.json`
  gains a machine path or a literal `env` value, or if two actor-labelled rules
  share the same logic.
- The coverage floor is 92% (was 85%).
- CONTRIBUTING says that victim organisations are not named.
- `scripts/sample_match_gate.py` applies the time window to `event_count` and
  `value_count` samples whose events have timestamps. Events spread beyond
  `timespan` used to count as one burst.
- The macOS test legs run weekly and on manual dispatch, no longer on every push
  and pull request. GitHub often had no free macOS runner, and the legs were
  cancelled before running a test.

### Removed: the Sponsor button

- `.github/FUNDING.yml` is gone. Its only link went to a newsletter page that is closed.

## [2.1.0] - 2026-09-30

Repository-content release. Corpus 294 → 294 rules (unchanged); no rule's
detection logic, `id`, `level`, tags or references changed. The repository now
carries only what users and contributors need: planning notes and the
maintainers' import tooling are gone, rule text no longer points at sources
readers cannot open, and rules, notes, tools and tests no longer use the
maintainers' internal vocabulary. The repository is also a Claude Code plugin
marketplace now, and pySigma 1.5.1 is the new minimum, which lets pyparsing
3.3.3 back in.

### Added
- **Claude Code marketplace manifest** (`.claude-plugin/marketplace.json`).
  `claude plugin marketplace add` on a clone (or on `WRG-11/wrg-sigma-rules`)
  followed by `claude plugin install wrg-sigma-rules@wrg-11` installs the
  plugin, with the same install id the Codex marketplace already used.
- `docs/evidence-review-audits.md`: the full description of the evidence-review
  reports, moved out of the README.
- `CONTRIBUTING.md` and the pull-request template now name the two commands a
  rule change needs besides `readme_stamp.py`: `scripts/regenerate_index.py`
  and `scripts/sync_codex_runtime.py`.

### Changed
- **Product scope moved into the README.** A new Scope section states what the
  workbench does and does not do, why `stable` is deliberately unused, and what
  is out of scope. It replaces the pointer to `ROADMAP.md`; the product
  boundary cited in the [2.0.0] notes now lives there.
- **Provenance wording in 42 rules.** Their descriptions said a rule was
  derived from a number of observed incidents in a catalog that is not public,
  so the sentence named a source no reader could check. It now reads "Derived
  from observed incident reporting; see references.", and those references
  were already listed on each rule. The 11 shared rules drop the same catalog
  reference from the sentence that lists their member actors. 20 of the 42
  also replace an internal build-phase author label with
  `WinstonRedGuard -- sigma plugin observed rules`, the author label observed
  rules use elsewhere in the corpus. Only `description` and `author` changed.
- **Public text without the maintainers' internal vocabulary.** Rule comments
  and descriptions, the canonical-pattern resource, detection notes, tool
  docstrings, skills, tests, two scripts and `requirements.txt` used internal
  terms: plan phases, agent names, private file paths, source-tier labels,
  "sister" rules and a pattern-library version label. 134 rules opened a
  `falsepositives` entry with that label ("Pattern library v1 -- review for
  environment-specific tuning before deployment"); the entry now starts at
  "Review ...", which `validate_rule` still recognises as a placeholder, and no
  rule's validation result changed. The canonical-pattern index no longer
  names private source modules or claims a coverage share nobody measured, and
  pattern 05 drops a paragraph that referred to material outside this
  repository. The rewritten rule comments keep the limitations they
  documented: the T1078 and T1021 admin-RDP filters are single-event stop-gaps
  for a cross-host signature, the shared T1078 burst rule's correlation counts
  events per account without requiring distinct hosts, and the
  encoded-PowerShell filters can be evaded with `-NoProfile`. Detection notes
  that quoted rule text changed in this release now quote the current text,
  and one note no longer quotes the Megalodon rule's pre-2.0.0 description.
- **README.** Shorter install sections; the Claude Code install uses the new
  marketplace; the quick example installs `requirements.txt` instead of
  unpinned packages; the evidence-review detail moved to `docs/`.
- `resources/examples/INDEX.json` keeps `_schema_version`, `_generated_at`,
  `total_rules` and the three lookup tables, which are unchanged. Four fields
  that described the maintainers' import tooling (`_generated_by`,
  `_last_extension`, `_pattern_34_v1_1_redaction_applied`,
  `_source_module_refs`) are removed; nothing in this repository read them.
- **pySigma 1.5.1 or later is required, and pyparsing 3.3.3 is allowed.**
  [1.10.1] capped pyparsing below 3.3.3 because it broke conversion. The
  break is in pySigma 1.5.0, and pySigma 1.5.1 adapted to it
  (SigmaHQ/pySigma#549, #550). Measured on this corpus: pySigma 1.5.0 with
  pyparsing 3.3.3 fails or changes 552 of the 2,646 rule/target conversions
  (every rule whose condition combines and/or/not, plus three correlation
  rules), while pySigma 1.5.1 converts all 2,646 identically under pyparsing
  3.3.2 and 3.3.3. The raised pySigma floor keeps an install from pairing
  1.5.0 with 3.3.3. pyparsing stays capped at the versions measured.
- CI: the CodeQL SARIF upload action is pinned to v4.38.2 (by commit).
- `.github/FUNDING.yml` lists only the active channel.

### Removed
- `ROADMAP.md`. Planning is kept outside the repository; its user-facing part
  is the README's Scope section.
- `scripts/migrate_sigma_corpus.py` and
  `tests/test_write_rule_yaml_date_regression_guard.py`. The script was the
  maintainers' import tool for sources that are not part of this repository.
  It ignored every argument except `--regenerate-index`, `--help` included,
  and resolved its output directory for a different repository layout: run
  from a clone of this repository, it wrote rule files under
  `plugins/wrg-sigma-rules/resources/examples/` two directories above the
  clone, outside the checkout. If you ran it, check for that directory.
  Rebuilding the index, the one part contributors need, is now
  `python scripts/regenerate_index.py`, which writes only
  `resources/examples/INDEX.json`; `tests/test_index_consistency.py` uses it.
- `prompts/`, an empty placeholder directory, and `.contentauditignore`, an
  allowlist for the maintainers' own scanner whose only entry referred to the
  removed migration script.

### Fixed
- `validate_rule` no longer reports `references_empty`, `falsepositives_empty`
  and `mitre_tag_missing` for a base-rule + correlation pair written in the
  older shape, which keeps references, false positives and tags on the base
  rule and writes the correlation document as a bare threshold. When the last
  document carries none of those fields, the base document is linted; a pair
  whose correlation document does carry them is still judged on that document.
  None of the 27 multi-document rules in this corpus has the older shape, so
  corpus results do not change; the fix applies to rules users submit.
- A detection note carried two literal NUL bytes where it meant the escape
  `\u0000`, so Git treated the file as binary.

## [2.0.0] - 2026-09-30

Claim-accuracy release. Corpus 330 → 294 rules: 47 single-actor rules that
repeated another rule's detection logic were merged into 11 shared rules
(**BREAKING** for deployments that reference rule ids, see below). No rule's
detection logic changed. Every other change below comes from re-checking a
published claim against its source: MITRE ATT&CK Enterprise 19.2 (STIX), the
cited web pages, the CVE and GitHub advisory databases, and live tool output.

### Changed
- **BREAKING: one rule per detection logic.** 47 `observed_*` rules repeated
  one of 11 detection logics under a different actor tag; 43 were identical
  byte for byte, 4 wrote the threshold as `gt: N` instead of `gte: N+1`, which
  selects the same integer counts. The largest group was 14 files for one
  "same file-sharing host 4+ times in 10 minutes" signature. Each group is now
  one `observed_shared_*` rule that carries every member's actor tag and
  references, and lists the replaced ids under `related` with `type: merged`;
  the 47 files and their sidecars are gone. A deployment that pins one of those
  ids finds it in the shared rule's `related` list. The shared rule takes the
  highest member `level`, so no deployment's alert severity drops; that makes
  three generic rules `critical`, a level that describes the most severe
  member actor's record rather than the detection (see Known limitations).
  Its description says the logic is a generic pattern, not the documented
  tradecraft of the listed actors, as the companion notes already did. Twelve
  detection notes now point at the shared rules, and the inline filter
  rationale that two T1078 member files carried was kept on the shared rules.
- **ATT&CK v19 taxonomy.** v19 split Defense Evasion into Stealth (TA0005)
  and Defense Impairment (TA0112). The 22 rules under `defense_evasion/` moved
  to `stealth/` or `defense_impairment/` by the tactic ATT&CK assigns to their
  tagged technique. Five more rules changed directory because their directory
  was not one of their technique's v19 tactics (for example T1219 is Command
  and Control, T1112 is Defense Impairment and Persistence), and one was
  renamed in place. The corpus now has one
  directory per v19 tactic plus `code_review`; the README and plugin manifest
  no longer call 16 directories "17 MITRE ATT&CK tactics".
- **Revoked techniques replaced by their ATT&CK successors** (`revoked-by`
  relationships in the v19 STIX data): T1562.001 → T1685, T1070.001 →
  T1685.005, T1656 → T1684.001. Rule files whose names carried a revoked ID
  were renamed; rule `id:` values are unchanged.
- **T1656.002 removed.** Two rules tagged a technique ID that exists in no
  ATT&CK release (checked against 18.1 and 19.2). Both describe impersonation
  and now carry T1684.001.
- Five rules tagged the retired `attack.defense_evasion` tactic; five rules
  lacked the tactic tag for a technique they carry. Both are corrected, and
  each rule's `wrg.tactic.*` tag now matches its directory.
- **References that returned 404/410 or no longer resolved** were replaced by
  the article that reports the same event, checked live for status and title,
  or removed when no such article was found. Several dead URLs did not match
  the real article's address at all (for example a BleepingComputer AT&T slug
  and a The Register Claude Code slug that the sites never published); two
  The Register URLs only lacked the article number the site now requires.
  Two ATT&CK URLs used a dot instead of a slash (`T1059.001/`) and 404ed.
- **LAPSUS$ and Vodafone Portugal.** A detection note called the February 2022
  Vodafone Portugal attack a confirmed LAPSUS$ incident. The incident is
  confirmed; the attribution rests on the group's own reported Telegram claim
  (Security Boulevard), and The Portugal News reported the same day that the
  group had not yet claimed it. The note now says so, and the rules cite both
  the incident and the claim.
- **Mini Shai-Hulud.** The rule cited a Twitter profile rather than the
  disclosure; it now cites Microsoft Threat Intelligence's 2026-05-20 blog
  post. Its description called 185.95.159.32 a "hardcoded C2 IP", which none
  of eight campaign write-ups reports; the address is what `t.m-kosche.com`
  resolved to when checked on 2026-09-30, and the description now says that.
  An internal operations aside (including a non-English word) was removed
  from the same description.
- The plugin manifest description no longer opens with "Production-grade".
  The roadmap's product boundary states that the project does not claim a
  generated rule is production-ready, and `stable` is deliberately unused;
  the marketplace-facing description now agrees with both.
- The plugin manifest, `CITATION.cff` and the README corpus summary now name
  both halves of the corpus: ransomware and threat-actor activity, and
  vulnerabilities disclosed in AI/LLM applications and MCP servers. None of
  these descriptions gains a new count.
- `CITATION.cff` no longer states that rules are never generated from
  technique lists; it now distinguishes `observed_*` rules (derived from a
  specific, cited incident) from `template_*` technique shapes, matching the
  README's definition.
- README: the Rule status table no longer equates `test` with `observed_*`
  (both prefixes appear under both statuses); `convert_rule`'s `wazuh` target
  is described as Elasticsearch Lucene output with a warning, since pySigma has
  no Wazuh backend; CI is described as running on pushes to `main` and pull
  requests rather than "every push"; and the client list no longer says Zed
  reads an `mcpServers` block (Zed uses `context_servers`).
- DEMO.md: the input block is the rule file as it stands rather than an
  unmarked abridgement; the correlation-gap `hint` matches current output;
  `draft_rule`, which no demo exercises, is no longer listed as demonstrated;
  "real production rules" is gone; and the reproduction steps clone before
  installing requirements.
- Skills: `sigma-rule-writer` no longer promises a "production-grade" rule,
  and `threat-coverage-gap-analyzer`'s example no longer names T1078.004 as
  absent from a corpus that now contains it, nor quotes an unsourced total.

### Fixed
Found by running RSigma 0.22.0's validator and linter over the corpus; this
repository's own pySigma-based CI accepted every one of them.
- **Three rules silently lost part of their detection.** Each repeated a
  field key inside one selection (for example `cs-uri-stem|contains` twice).
  YAML keeps only the last value, so pySigma evaluated a broader rule than the
  one written: the Open WebUI knowledge-sync rule matched any POST/DELETE to a
  path containing `/sync`, the terminal-WebSocket rule dropped `terminal`, and
  the APM symlink rule dropped `-s`. They now use `|all` or a separate
  selection. Each sidecar sample gained a negative case that the old rule
  matched and the fixed rule does not; the APM rule gained its first sample
  and left the exception baseline (63 → 62 entries).
- A regex used a negative lookahead, which RE2-family engines (including
  RSigma's) and Lucene `regexp` do not support. The lookahead was redundant:
  the character class that follows cannot match `https://` or `data:`; old
  and new patterns agree on every probe string tried.
- Six `date:` values used `YYYY/MM/DD`; the specification requires
  `YYYY-MM-DD`. Sixty-five logsource blocks carried `product: ""`; the key is
  now omitted. Two correlation documents gained the `author` their base
  document already had, one tag was lowercased, and a duplicate reference
  introduced by the dead-link replacement above was removed.

Found by converting every corpus correlation rule on the pinned backends
(pySigma 1.5.1; elasticsearch 2.1.1, opensearch 2.0.3 and splunk 2.1.0
backends) and reading the queries rather than the success flag:
- **DEMO.md said `splunk` converts all 330 rules.** It converts 327: pySigma's
  Splunk backend cannot express the 3 `temporal_ordered` correlations. The
  count is now stamped (`splunk_esql_convert_count`) and a test ties it to a
  real conversion; before, only the Lucene count had one.
- **`convert_rule` recommended `opensearch-ppl` for `temporal_ordered`.** Its
  query enforces no order and tells sub-rules apart by `dc(EventID)`. In all 3
  corpus `temporal_ordered` rules both sub-rules read `process_creation`, so in
  a single log source the count stays at 1 and the query can never alert. The
  hint now names `eql`, whose `sequence ... maxspan` keeps both the order and
  the window.

### Added
- **`esql` and `eql` conversion targets** (Elastic ES|QL and Event Query
  Language, from the `pysigma-backend-elasticsearch` package the Lucene
  targets already use). Unlike Lucene they convert correlation rules: `esql`
  24 of the 27 corpus correlations (not `temporal_ordered`), `eql` all 27.
- **`correlation_semantics` on every correlation conversion**: the measured
  ways the query departs from the rule, each also appended to `warnings`.
  Codes: `window_dropped` (`opensearch-ppl` drops the window of all 23 corpus
  `event_count`/`value_count` rules, so "more than 10 in 10 minutes" becomes
  "more than 10 in the whole search range"), `fixed_window` (Splunk `bin`,
  ES|QL `date_trunc` and PPL `span` are fixed buckets, not sliding windows),
  `order_not_enforced`, `subrule_identity_by_eventid`,
  `cannot_fire_same_logsource`, `value_count_joins_on_field` (`eql` renders a
  distinct-value count as a join on one repeated value, the opposite pattern)
  and `threshold_off_by_one` (`eql` renders `gt N` as `runs=N`). An empty list
  means none of these was found, not that the query is equivalent. Each check
  is pinned in both directions by `tests/test_correlation_semantics.py`.
- `scripts/correlation_conversion_audit.py` covers `esql` and `eql` and
  reports `semantics_checked_by_target` and `semantic_deviations_by_target`,
  so "no deviation" and "not checked" are different numbers.
- `tests/test_shared_actor_logic.py`: no two `observed_*` rules may share
  detection and correlation logic, counting `gt: N` and `gte: N+1` as the
  same; every shared rule names each actor it tags and relates to the ids it
  replaced. It fails against the previous corpus.
- `tests/test_detection_note_rule_paths.py`: every rule path a detection note
  names must exist. Nothing checked this before; merging the rules above left
  12 notes pointing at 47 deleted files until they were updated.
- `tests/test_no_duplicate_yaml_keys.py`: every rule and sample is loaded with
  a strict YAML loader that rejects a repeated mapping key, so the silent loss
  fixed above fails CI instead of passing it. It fails against the corpus as
  it stood before that fix.
- `.rsigma-lint.yml`, declaring the corpus's `wrg`, `owasp` and `ofac` tag
  namespaces. With it the corpus validates under RSigma 0.22.0 with no parse
  or compile errors and lints with no findings.
- `tests/test_attack_v19_taxonomy.py`: directories must equal the v19 tactics
  plus `code_review`, no rule may carry a retired ATT&CK tag, and every
  `wrg.tactic.*` tag must match its directory. Against the previous corpus the
  first two tests fail.

### Known limitations
- Five SGLang GitHub advisories cited by five rules return 404 publicly; the
  companion note already documents this and names the corroborating sources.
- A HackerOne report cited by two rules is not publicly disclosed; the rules
  also cite press coverage of it.
- Three cited pages (Barricade Cyber, Red Packet Security, Suspectfile) sit
  behind a bot challenge that automated checks could not pass, and one
  (toyota-fs.de) did not answer; they were left in place, unverified.
- Three shared rules are `critical` (T1078 logon burst, T1195 unsigned
  binary, T1071 script-host web connections) because one merged member was.
  The level describes that actor's record, not a detection whose
  probability "borders certainty"; re-levelling is a separate decision.
- Some shared rules tag actors whose documented tradecraft does not match
  the generic pattern: printer credential pages (T1552) for an npm worm and a
  GitHub Actions compromise, unsigned `.exe` installers in `Temp` (T1195) for
  npm packages. The descriptions and notes say so. Whether such rules should
  be `template_*` or drop those actor tags is open.

## [1.11.0] - 2026-09-28

Technique-coverage release. Corpus 299 → 330 rules; rules with a sidecar
sample 236 → 267, rules without one unchanged at 63.

### Added
- **Three family-specific observed rules**, all `experimental`, each with a
  sidecar sample, a companion detection note and a source-review record for
  attribution, platform and telemetry manifestation:
  - Crypto24 creating a service through `sc.exe` whose binary path uses the
    typosquatted host `scvhost.exe`, or whose svchost group is `WinMainSvc`
    or `MSRuntime` (T1543.003), as documented by Trend Micro.
  - Crypto24's `.crypto24` encrypted-file extension (T1486), same source.
  - Doommageddon's `.doomag` encrypted-file extension (T1486), observed by
    PCrisk on a test machine; CYFIRMA states the Windows platform.
  Each rule matches a documented artefact, not an actor name.
- First records in the source-review ledger (`docs/source-reviews/`): the
  inventory now reports 3 observed rules with a structured review, 2 of them
  complete. Doommageddon's platform match stays `not_assessed` in its record
  because the reviewed source (PCrisk) does not name the operating system.
- **28 technique templates**, all `experimental`, each with a sidecar sample
  holding matching and non-matching cases. Twenty-six target Windows
  telemetry (process creation, Security, System and `create_remote_thread`),
  one AWS CloudTrail, one web-server access logs:
  - Collection: password-protected or compressed archive creation (T1560).
  - Command and control: `netsh` port-proxy configuration (T1090),
    PowerShell retrieval from public paste/code hosts (T1102).
  - Credential access: WebDAV forced authentication via `davclnt.dll`
    (T1187), RC4 service-ticket requests (T1558.003), certificate private-key
    export (T1649).
  - Defense evasion / stealth / defense impairment: .NET reflective assembly
    load (T1620), Defender real-time protection disabled (T1562.001), event
    log clearing (T1070.001), deletion of shell-history, browser-history and
    event-log files (T1070.004), `Run` key added through `reg.exe` (T1112),
    `rundll32` loading a DLL from a user-writable path (T1218.011), a
    user-writable process creating a remote thread in LSASS (T1055).
  - Discovery: remote-system (T1018), network-service scans with `nmap`
    (T1046), process listing (T1057), domain-trust enumeration (T1482).
  - Execution: remote `wmic process call create` (T1047), a script
    interpreter spawned by the SCCM client (T1072), service start from the
    command line (T1569.002).
  - Impact: security-service stop (T1489).
  - Initial access: AWS root console login without MFA (T1078.004).
  - Lateral movement: remote-access tool execution (T1219), copy to an
    administrative share (T1570).
  - Persistence and privilege escalation: local account created (T1136),
    service installed from a user-writable path (T1543.003), user added to
    the local Administrators group (T1098).
  - Reconnaissance: web-scanner user agents in access logs (T1595.002).
- Two tactic directories, `stealth` and `defense_impairment`, following the
  ATT&CK split of the former Defense Evasion tactic.

### Fixed
- `test_cli_uses_explicit_corpus_and_notes_directories` now isolates the
  source-review directory as well. It read the repository's own ledger and
  only passed while that ledger was empty.

### Notes
- The 28 templates are not incident-derived: none names an actor, and each
  needs environment-specific tuning before deployment.
- Template path values use the single-backslash form used across the rest of
  the corpus. Splunk and Lucene conversions were compared before and after the
  normalisation and are identical for every rule.

## [1.10.1] - 2026-09-23

Sample-coverage and source-accuracy release. Corpus 296 → 299 rules; rules
with a sidecar sample 197 → 236, rules without one 99 → 63.

### Added
- **Sidecar samples for 36 existing rules** (26 templates, 10 observed): C2,
  credential access, lateral movement, persistence, exfiltration, discovery,
  DNS tunneling, resource development, UAC bypass, collection and AI
  fingerprint, each with matching and non-matching cases.
- **Three hosted-LLM abuse rules**, all `experimental` with sidecar samples
  and a companion detection note:
  - Gemini API resolved by a Windows scripting host (the PROMPTFLUX /
    HONESTCUE network surface, `dns_query`).
  - PROMPTFLUX self-regeneration artefacts: its model-response log and a
    Windows Script Host write into a Startup folder (`file_event`).
  - Dataset-card pretext jailbreak frame in an LLM gateway prompt log.
  Attribution follows the GTIG sources: neither malware family is attributed
  to a named actor there, so neither rule names one.
- `--require-correlation-samples`: every correlation must carry an event
  sequence sample. The gate now proves `value_count`, `temporal` and
  `temporal_ordered` semantics in addition to `event_count`.
- `--require-new-experimental-samples`: a new `experimental` rule without a
  sidecar fails CI. The 63 pre-policy rules are listed in
  `EXPERIMENTAL_SAMPLE_EXCEPTION_BASELINE.json`, and entries are removed as
  that debt is covered. `status: test` rules still need a sample with no
  baseline.

### Changed
- Three existing supply-chain sidecars rewritten as timestamped event
  sequences, and one placeholder false-positive note replaced with a
  concrete deployment condition.

### Fixed
- Pin `pyparsing` below 3.3.3, which breaks pySigma correlation conversion
  ("'str' object is not callable"), in both the root and packaged-runtime
  requirements (#86).
- The leak-guard test no longer describes the identifier grammar it guards
  against (#85).

## [1.10.0] - 2026-09-17

Provenance and supply-chain hardening release. Corpus 296 → 296 rules
(unchanged); this release makes source-review provenance auditable and tightens
OPSEC, container, and release integrity around the corpus.

### Added
- **Auditable source-review provenance** — audit reports surface public
  traceability and actor review queues, disclose skipped rule files, require
  cited source-review records, link reviews to ledger records, and version the
  advisory report contracts. Correlation, duplicate, note-gap, and observed-
  inventory corpus roots are made explicit; observed-rule evidence boundaries
  are documented.
- **Correlation conversion capability reporting** — advisory reports measure
  and bound the correlation corpus's conversion capability.
- `scripts/runtime_identity.py` — read-only Codex packaged-runtime parity
  check (no cache refresh, no marketplace-publication claim).
- Coverage identifies measured corpus bytes.

### Changed
- OPSEC and input hygiene hardened across source-review, drafting, and
  provenance paths.
- Least-privilege release pipeline — manual image verification isolated from
  the automated publish workflow; README metric-stamp write boundary
  restricted; corpus advisory reports run in CI.

### Fixed
- 34 fixes across audit, opsec, resources, convert, provenance, coverage,
  container, and runtime paths.

## [1.9.0] - 2026-09-10

Corpus 294 → 296 rules: two source-backed canonical templates from the
maintainers' coverage queue, each with matching and non-matching
sidecar evidence. This release also broadens client support and rewrites the
README.

### Added

- **T1498 Network Denial of Service** DDoS-mitigation-event template.
- **T1056.001 Input Capture: Keylogging** process-indicator template.
- **33 legacy `status:test` sidecars completed.** CI now requires a
  `.sample.json` for every status:test rule; event-count correlations supply
  a same-group event sequence that proves both sides of their threshold.
- Linter warnings for an empty `contains` value, nested unbounded regex
  quantifiers, and logsource blocks that cannot route to telemetry.
- **Zero-debt linter gate.** Empty broad matches, unsafe regex shapes,
  underspecified logsource, unreplaced scaffolding and deprecated pipe
  conditions and placeholder false-positive text are now blocking in corpus
  CI. The 41 historic placeholder entries now name concrete benign scenarios;
  a one-selection condition is correctly recognised as valid, and corpus CI
  now verifies every rule with the validator's full strict mode.
- **Cursor and any-MCP-client support.** The stdio server now documents setup
  for Cursor and other MCP-capable clients (Cline, Continue, Zed, Windsurf)
  next to the Claude Code and Codex plugins.

### Changed

- README rewritten for a tighter, professional structure. All corpus counts
  stay behind `readme_stamp` markers.

## [1.8.0] - 2026-09-05

Corpus 278 → 294 rules, seven rule-logic fixes, and a new sample-match gate
wired into CI.

### Added

- **Codex plugin distribution.** `plugins/wrg-sigma-rules/` now exposes the
  stdio MCP server plus Sigma writer, reviewer, and coverage-analysis skills
  through the repo-local `wrg-11` Codex marketplace. Its bundled runtime is
  source-checked against the canonical server and corpus so cache installs do
  not rely on checkout-relative paths or silently drift.
- **Corpus 278 → 294 rules (16 new).** Two independent sources, measured
  separately rather than merged blindly:
  - **11 from the maintainers' candidate queue.** The queue held 36
    candidates and 25 of them were already in the corpus — the queue's own
    index claimed `shipped: 0` and was stale, confirmed by a near-identical diff on
    `barracuda_t1567`. Only the 11 genuinely new ones were taken and the 25
    overlapping files were left untouched. Actors: Blackwater, Crpxo,
    ShinyHunters, TeamPCP/UNC6780, Unknown-supply-chain-2025-03.
  - **5 from previously unpublished rules**, selected on the same criterion this
    changelog used for `[1.7.0]`: a rule ships when it brings a **new actor or
    a new technique**, not merely a new actor×technique pair. Of 69 unpublished
    rules, exactly 5 met it, carrying five techniques the corpus did not have —
    T1021.002, T1036.005, T1199, T1556, T1588. The other 64 map onto actors and
    techniques already covered and stay in the queue, which is the same call
    `[1.7.0]` made about its own 80 repeats.
- **`scripts/sample_match_gate.py`** — checks that a rule's `.sample.json`
  sidecar actually matches the rule's detection logic, with `gt`/`lt` modifier
  and `N of <prefix>*` support. Wired into `.github/workflows/tests.yml`, so it
  runs on every PR instead of waiting to be invoked by hand.
- **`scripts/detection_note_gap.py`** — reports which rules no detection note
  mentions.
- **162 `.sample.json` sidecars and 66 detection notes.** Every one of the 223
  actor-, CVE- and campaign-bound `observed_*` rules is now named in at least
  one note.

### Fixed

- **Fail-closed converter input boundary.** `convert_rule` now applies the
  same 256 KiB input limit and YAML anchor/alias rejection as `validate_rule`
  before pySigma parses untrusted content. Conversion can no longer bypass
  the validator's alias-expansion ("billion laughs") and oversized-input
  protections.
- **Plugin manifest validation is now a CI gate.** A pinned Claude Code CLI
  validates `.claude-plugin/plugin.json` before test and release checks
  proceed.
- **Seven real rule-logic defects**, each proven by mutation test: the fix was
  reverted, the test went red, the fix was restored.
- **29 rules with CVSS or status inconsistencies**, corrected against live
  `gh api` queries rather than against memory.

### Note on the counts

Every number here was re-measured from disk, not incremented: `INDEX.json` via
`migrate_sigma_corpus.py --regenerate-index`, README/DEMO/plugin.json via
`readme_stamp.py`, and DEMO's quoted `## Summary` read back off
`coverage_resource.coverage_matrix_body()`.

## [1.7.0] - 2026-08-23

Corpus 253 → 278 rules (ten new actors) plus an MCP surface fix.

### Added

- Corpus 253 → 278 rules: ten new threat actors,
  and one new technique the corpus did not carry (T1567.002, exfiltration to
  cloud storage). Actors: barracuda, emperador, genesis, global_secret_group,
  iran_nexus_tortoiseshell, kairos, ms13_089, panzer, securotrop,
  shai_hulud_npm_worm.
  - This is a deliberately narrow slice. The generation queue held 105
    candidate rules; the other 80 mapped onto actors and techniques already
    covered, so shipping them would have grown the corpus without widening its
    coverage. Measured on both axes: of 105, exactly 25 brought a new actor or
    a new technique. The 80 repeats stay in the queue.
  - Placement is by corpus precedent, not by a fixed convention — the corpus
    has no consistent rule for where a multi-tactic technique lives, so each
    rule follows where its technique already sits. 24 of 25 placed by precedent,
    1 (kairos T1567.002) by the MITRE tactic mapping since T1567.002 was new.
  - All 25 pass pySigma validation. OPSEC-scanned before shipping: no
    victim-level personal data, no real addresses, English only.


### Fixed

- MCP server (`server.py`) now announces its version in the `initialize`
  handshake, derived from `.claude-plugin/plugin.json` (single source of
  truth — no second hardcoded literal). Previously the server advertised
  only its bare name; a client had no way to tell which corpus revision
  (rule count, correlation schema) it was talking to. Covers both supported
  SDK majors: `mcp>=2.0`'s `MCPServer(version=...)` constructor param, and
  `mcp` 1.x's `FastMCP`, which has no such param and needs the version set
  on its nested low-level `Server` instead. A missing/corrupt
  `plugin.json` now fails loudly at import time instead of silently
  shipping an unversioned server. `scripts/mcp_stdio_smoke.py` asserts the
  live handshake carries a non-empty `serverInfo.version`.

## [1.6.0] - 2026-08-19

Corpus 222 -> 253 rules (+31 observed actor-bound rules).

### Added

- **31 observed actor rules**, every one bound to an actor with at least one
  recorded incident. Tactic spread:
  initial_access 15, credential_access 3, impact 3, collection 2, execution 2,
  exfiltration 2, lateral_movement 2, command_and_control 1, defense_evasion 1.
  No new tactic directory -- all 14 categories already existed.
- All 31 carry `status: test`, lifting the corpus test tier from 8 to 39
  (3.6% -> 15.4% of 253). `status: stable` remains 0; nothing here is
  deploy-without-review.

### Changed

- **Eight rules moved from deprecated pipe-aggregation syntax to real Sigma
  correlation documents.** They previously carried
  `condition: selection | count() by <field> > N in Nm`, which pySigma rejects
  outright (`SigmaConditionError: the pipe syntax ... has been deprecated and
  replaced by Sigma correlations`) -- not a lint warning, a hard parse failure.
  Each is now a two-document file: the base rule matches single events, and a
  `---`-separated correlation document carries the threshold. The counting
  intent is preserved exactly (same group-by field, same window, same
  threshold); a strict `> N` becomes `condition: {gte: N+1}`, since "more than
  N" means "N+1 or more" and writing `gte: N` would silently widen every one of
  them by one event. Correlation rules: 10 -> 18.
- The correlation type on those rules is `event_count`, not `value_count`.
  `value_count` counts distinct values of a named field and pySigma requires a
  `field:` reference for it; none of these entries had one, and all of them
  group by a field while counting events. The label had been wrong from the
  start and nothing read it closely enough to notice.
- Actor tags now use the `wrg.observed.actor.<id>` form the rest of the corpus
  already used (778 existing occurrences), replacing the `wrg.actor.<id>` form
  the generator emitted. Bare `wrg.observed` added alongside.
- `falsepositives` on skeleton rules now opens with Sigma's own `Unknown`
  convention instead of a developer to-do ("bind to a real pattern before
  deployment"). That field is read by whoever
  deploys the rule; it should answer "what legitimate activity trips this",
  not describe work we still owe ourselves.

### Fixed

- `scripts/migrate_sigma_corpus.py` reads multi-document rule files. Three
  `yaml.safe_load` call sites raised `ComposerError` on the correlation pairs;
  two of them had no handler and would crash the script outright, and the third
  -- the date-regression guard -- swallowed the error as `return None`, which
  silently disabled backdate protection for exactly the 18 rules that needed
  it. Measured before the fix: 235 of 253 corpus files parsed, 18 did not.
- The import redaction now also removes internal tracking identifiers. The
  public corpus had zero prior instances; 7 reached 3 of the staged rules,
  two of them inside `falsepositives`. The reasoning in each comment
  survives -- only the tracking number goes.

### Notes

- The DEMO coverage block is quoted from the live resource and was re-read off
  it rather than incremented: rules 222 -> 253, incident rules 156 -> 187,
  distinct techniques 87 -> 88. Pattern rules (66) and tactic groupings (14)
  were already correct.

## [1.5.0] - 2026-08-12

Corpus 100 → 222 rules.

### Added

- **Fifteen Flowise rules — this corpus's first agentflow/low-code-LLM-
  builder theme**, out of ~23 high/critical Flowise CVEs disclosed in a
  single window; 15 selected for technique diversity rather than
  exhausting every CVE (several additional CSVAgent/sandbox-escape
  variants were left uncovered as redundant with the mechanisms below):

  - `credential_access/observed_flowise_oauth2_refresh_whitelisted_token_leak_t1528.yml` —
    CVE-2026-70478. The OAuth2 refresh endpoint is whitelisted from all
    authentication and returns the live `access_token` in its response
    body.
  - `privilege_escalation/observed_flowise_stripe_subscription_idor_t1548.yml` —
    CVE-2026-70476. Billing endpoints trust a client-supplied
    `subscriptionId` with no ownership check against the caller's
    organization.
  - `credential_access/observed_flowise_oauth2_credential_workspace_scoping_missing_t1552.yml` —
    CVE-2026-70474. Three OAuth2 credential handlers look up by `id`
    alone with no `workspaceId` filter; two are additionally
    whitelisted from auth.
  - `collection/observed_flowise_upsert_history_server_wide_disclosure_t1005.yml` —
    CVE-2026-70473. `GET /api/v1/upsert-history` returns the entire
    server-wide history unscoped (>100MB in the vendor's own PoC).
  - `execution/observed_flowise_csvagent_datauri_pyodide_bridge_rce_t1059.yml` —
    CVE-2026-69264 (CVSS 9.9). A `csvFile` data-URI segment is
    interpolated verbatim into a Python template; escaping the string
    literal reaches Pyodide's `js` bridge and Node's `child_process`.
  - `defense_evasion/observed_flowise_python_validator_unicode_homoglyph_bypass_t1027.yml` —
    CVE-2026-70470. The Python code validator's `\b`-anchored regex
    blacklist is ASCII-only; PEP 3131 NFKC-normalizes Unicode
    homoglyphs back to the blocked identifiers at parse time.
  - `defense_evasion/observed_flowise_mcp_npm_config_yes_env_bypass_t1562_001.yml` —
    CVE-2026-69263, a patch bypass of CVE-2025-8943. `npm_config_yes`
    reproduces the blocked `--yes` flag; the env-var denylist checks
    only four hardcoded names.
  - `impact/observed_flowise_chatflow_delete_resource_type_confusion_t1485.yml` —
    CVE-2026-69262. Either `chatflows:delete` or `agentflows:delete`
    deletes either flow type — permission domains aren't bound to
    resource type.
  - `execution/observed_flowise_sqlite_recordmanager_database_path_override_rce_t1059.yml` —
    CVE-2026-69259. `additionalConfig` spreads after the intended
    `database` path, silently overwriting it; combined with SQLite
    binary-encoding injection, becomes an RCE via a Chromium config
    file.
  - `impact/observed_flowise_overrideconfig_ungated_flow_context_injection_t1565_001.yml` —
    CVE-2026-69258. Two spreads into `flowConfig`/`flowData` were
    missed by an earlier `overrideConfig` fix — unauthenticated session
    hijack and chat-history injection.
  - `initial_access/observed_flowise_ipv4_mapped_ipv6_ssrf_bypass_t1190.yml` —
    CVE-2026-69257. `ipaddr.js` `.kind()` reports `'ipv6'` for
    IPv4-mapped addresses vs. `'ipv4'` for deny-list CIDR entries — the
    mismatch skips every IPv4 SSRF deny rule.
  - `privilege_escalation/observed_flowise_nodevm_options_spread_sandbox_escape_t1611.yml` —
    CVE-2026-69254. Caller-supplied `nodeVMOptions` spreads after the
    sandbox defaults, re-enabling `child_process` inside a nested VM —
    verified root RCE.
  - `impact/observed_flowise_files_endpoint_missing_permission_check_t1485.yml` —
    CVE-2026-69252. `/api/v1/files` is gated by a feature flag only;
    any API key, regardless of granted permissions, lists and deletes
    other workspaces' files.
  - `execution/observed_flowise_typeorm_datasource_entities_rce_t1059.yml` —
    CVE-2026-69251. Five nodes grant unrestricted TypeORM `DataSource`
    options via `additionalConfig`; `entities` loads and executes
    arbitrary JavaScript.
  - `credential_access/observed_flowise_vars_injection_bypasses_permission_t1552.yml` —
    CVE-2026-70471. `$vars` is unconditionally injected into the
    custom-function sandbox with no `variables:view` check, exposing
    every workspace secret including `process.env`-backed runtime
    variables.

  All 15 validate_rule-clean, convert cleanly to Splunk + Elasticsearch
  on the first pass. INDEX.json regenerated (207→222), readme_stamp.py
  re-run, CHANGELOG corpus claim updated 207→222, DEMO.md Summary
  re-read from the live resource. Full suite: 669 passed. `claude
  plugin validate .` passed. This batch closes the 222-rule target set
  for this work session.

- **Four NLTK rules — the corpus's first non-runtime AI/NLP-tooling
  theme**, sourced from `gh api advisories?ecosystem=pip` filtered to
  high/critical severity:

  - `initial_access/observed_nltk_pathsec_dns_rebind_ssrf_bypass_t1190.yml` —
    CVE-2026-12075 (CVSS 8.6). `pathsec.urlopen()` validates a
    hostname's resolved IP, then hands the raw hostname to `urllib`,
    which resolves it AGAIN independently at connect time — a TTL-0
    DNS-rebinding record defeats the filter even under strict
    `ENFORCE = True`.
  - `impact/observed_nltk_reviews_corpus_reader_redos_t1499.yml` —
    CVE-2026-12061 (CVSS 7.5). The `FEATURES` regex's unbounded label
    sub-pattern causes O(n²) backtracking on a long bracket-less
    line — a single ~100,000-word line hangs the reader for minutes.
  - `collection/observed_nltk_nkjp_corpus_reader_path_traversal_t1005.yml` —
    CVE-2026-12072 (CVSS 7.5). `NKJPCorpusReader` builds file paths by
    plain string concatenation and opens them with the builtin
    `open()`, bypassing the `pathsec` sandbox's `PathPointer`-only
    enforcement entirely.
  - `collection/observed_nltk_framenet_corpus_reader_path_traversal_t1005.yml` —
    CVE-2026-12074 (CVSS 7.5). Same builtin-`open()`-bypasses-sandbox
    class as the NKJP rule above, but in `FramenetCorpusReader.frame()`
    — a distinct reader class and code path with its own CVE.

  All 4 validate_rule-clean, convert cleanly to Splunk + Elasticsearch.
  INDEX.json regenerated (203→207), readme_stamp.py re-run, CHANGELOG
  corpus claim updated 203→207, DEMO.md Summary re-read from the live
  resource. Full suite: 639 passed. `claude plugin validate .` passed.

- **Ten more rules: two new runtimes (Flyto2 Core AI-agent workflow
  engine, AWS Bedrock AgentCore SDK), one MCP server (AWS API MCP
  Server), and four more Open WebUI access-control/auth gaps**, sourced
  by cross-checking `gh api advisories` against pip-ecosystem
  high/critical CVEs not yet covered by this corpus:

  - `initial_access/observed_flyto2_http_redirect_ssrf_revalidation_gap_t1190.yml` —
    CVE-2026-67424 (CVSS 8.6). Flyto2's guarded HTTP modules validate
    only the initial URL; aiohttp's default `allow_redirects=True`
    follows a 302 into internal/metadata space with no per-hop
    revalidation.
  - `initial_access/observed_flyto2_sibling_modules_missing_ssrf_guard_t1190.yml` —
    CVE-2026-67428 (CVSS 8.6). A dozen HTTP-emitting modules carry an
    inert `ssrf_protected` metadata tag but never call the guard their
    siblings apply — direct-IP SSRF to cloud metadata, no encoding
    trick needed.
  - `credential_access/observed_flyto2_env_interpolation_denylist_bypass_t1552.yml` —
    CVE-2026-67427 (CVSS 8.6). `${env.VAR}` template interpolation
    resolves any host environment variable with no allowlist, bypassing
    the `env.get` module denylist the vendor built specifically to
    block secret exfiltration.
  - `command_and_control/observed_flyto2_image_download_arbitrary_file_write_t1105.yml` —
    CVE-2026-67429 (CVSS 8.6). `image.download`'s path check validates
    the target against a caller-supplied `output_dir` — the attacker
    controls both the value and the base it's checked against — so
    arbitrary attacker-hosted bytes land outside `FLYTO_SANDBOX_DIR`.
  - `execution/observed_bedrock_agentcore_install_packages_extras_metachar_injection_t1059.yml` —
    CVE-2026-16796. The pre-1.18.1 extras-group regex accepted any
    character inside `[...]`, and specifiers were joined without shell
    quoting — `requests[$(id)]` reached a shell intact inside the Code
    Interpreter sandbox.
  - `defense_evasion/observed_aws_api_mcp_server_policy_load_failure_silent_bypass_t1562_001.yml` —
    CVE-2026-16584. A startup security-policy load failure logs and
    continues rather than failing closed — the per-request deny/gate
    check is silently skipped for the process's entire lifetime.
  - `defense_evasion/observed_open_webui_terminal_proxy_9x_encoding_traversal_bypass_t1027.yml` —
    CVE-2026-59221, an incomplete fix for an earlier terminal-proxy
    traversal. The sanitizer's fixed 8-round decode cap lets a 9x
    percent-encoded `../` survive as literal text through the traversal
    check, then get re-decoded by the upstream terminal server.
  - `privilege_escalation/observed_open_webui_terminal_identity_spoofing_unsigned_forward_t1548.yml` —
    CVE-2026-59224. The terminal WebSocket path concatenates an
    unvalidated, unencoded `session_id` into the upstream URL — an
    encoded `?`/`&` injects an attacker-chosen `user_id` ahead of the
    one Open WebUI appended.
  - `impact/observed_open_webui_channel_message_cross_channel_overwrite_t1565_001.yml` —
    CVE-2026-59714. A `channel:`-prefixed `chat_id` skips ownership
    verification entirely; a caller-supplied `message_id` (or
    multimodel `message_ids` map) writes directly to the `Messages`
    table with no channel-membership check.
  - `credential_access/observed_open_webui_realtime_revoked_jwt_accepted_t1550.yml` —
    CVE-2026-59219. Socket.IO and terminal-WebSocket auth call
    `decode_token()` only — never consulting the Redis revocation keys
    HTTP auth checks — so a JWT revoked by sign-out or back-channel
    logout still authenticates new realtime connections.

  Flyto2 and AWS advisories were fetched via `gh api advisories?cve_id=`
  for full technical detail (root cause, source line, PoC); the
  Bedrock AgentCore and AWS API MCP Server rules were additionally
  cross-checked against the actual current source (fix commit diff for
  the former, the live `policy.py` log message text for the latter) to
  confirm the manifestation claim independent of the advisory's own
  wording. 13 candidate Open WebUI CVEs from the CVE-monitor batch
  were checked first; only 4 were not already covered.

  All 10 validate_rule-clean, convert cleanly to Splunk + Elasticsearch.
  INDEX.json regenerated (193→203), readme_stamp.py re-run, CHANGELOG
  corpus claim updated 193→203, DEMO.md Summary re-read from the live
  resource. Full suite: 631 passed. `claude plugin validate .` passed.

- **Two more Open WebUI rules, found via the AI-runtime CVE monitor's
  archive after cross-checking 13 candidate CVEs against the existing
  corpus (11 were already covered by earlier entries in this file)**:

  - `privilege_escalation/observed_open_webui_chat_features_image_gen_permission_bypass_t1548.yml` —
    CVE-2026-70484 (CVSS 4.3). The two direct image routes and the
    native function-calling path all re-check the caller's
    `image_generation` permission; the legacy chat-completions path
    dispatches on the client-supplied `features` flag alone, letting a
    permission-revoked user still trigger generation and spend the
    operator's provider quota.
  - `impact/observed_open_webui_knowledge_search_catastrophic_backtrack_dos_t1499.yml` —
    CVE-2026-70493 (CVSS 6.5). The built-in `grep_knowledge_files` tool
    compiles a caller-chosen pattern with the backtracking `re` engine
    and no time limit; a pattern like `(x|x)*y` grows exponentially with
    subject length (measured: 30 chars → 74s) and, running synchronously
    on the shared event loop, starves every other request the worker is
    serving.

  All 2 validate_rule-clean, convert cleanly to Splunk + Elasticsearch.
  INDEX.json regenerated (191→193), readme_stamp.py re-run, CHANGELOG
  corpus claim updated 191→193, DEMO.md Summary re-read from the live
  resource. Full suite: 611 passed.

- **Four more rules: one stable-diffusion.cpp sibling bug, three Open WebUI
  access-control gaps**:

  - `collection/observed_stable_diffusion_cpp_ckpt_missing_bounds_check_oob_read_t1005.yml` —
    CVE-2026-47748 (CVSS 5.5). A distinct root cause from this corpus's
    sign-confusion `.ckpt` write bugs: throughout the pickle parser,
    opcode handlers advance the buffer position (`buffer += N`) without
    checking `buffer + N <= buffer_end` first — a simply-truncated
    `.ckpt` file causes reads past the metadata buffer. LibFuzzer found
    crashes in under one second against malformed inputs.
  - `impact/observed_open_webui_skill_mention_regex_redos_t1499.yml` —
    CVE-2026-59220 (CVSS 6.5). `SKILL_MENTION_RE` / `strip_re` use
    overlapping quantifiers; a chat message containing `<$` with no
    closing `>` triggers quadratic backtracking on the shared `asyncio`
    event loop, blocking every other in-flight request, not just the
    sender's.
  - `privilege_escalation/observed_open_webui_arena_task_endpoint_submodel_bypass_t1548.yml` —
    CVE-2026-59225 (CVSS 5.4). The normal chat route resolves an arena
    wrapper's underlying model before re-checking that model's access
    permission; task endpoints instead call
    `generate_chat_completion()` directly, resolving arena fallback
    AFTER the wrapper's own check and recursing with
    `bypass_filter=True` — skipping the submodel's access check
    entirely.
  - `privilege_escalation/observed_open_webui_image_edit_permission_check_missing_t1548.yml` —
    CVE-2026-59227 (CVSS 4.3). `POST /api/v1/images/edit` required only
    a VERIFIED account — it never checked the deployment's global
    image-edit switch or the caller's per-user image-generation
    permission, letting any verified non-admin invoke server-side
    image editing on the administrator's provider credentials.

  All 4 validate_rule-clean, convert cleanly to Splunk + Elasticsearch.
  INDEX.json regenerated (187→191), readme_stamp.py re-run, CHANGELOG
  corpus claim updated 187→191, DEMO.md Summary re-read from the live
  resource. Full suite: 607 passed. `claude plugin validate .` passed.

- **Five more rules: four Open WebUI, one stable-diffusion.cpp sibling
  bug**:

  - `impact/observed_open_webui_calendar_event_destination_bypass_t1565_001.yml` —
    CVE-2026-54006. Event-update validates write access to the SOURCE
    calendar but never checks the destination `calendar_id` — moves an
    event into any calendar whose id is known.
  - `collection/observed_open_webui_image_url_file_id_ocr_exfil_t1005.yml` —
    CVE-2026-54009 (CVSS 6.5). A non-URL `image_url.url` value resolves
    as a raw file id with no ownership check; the file is read,
    base64-encoded, and injected into the LLM request — attacker OCRs
    a victim's private file back through the model's own response.
  - `collection/observed_open_webui_upload_knowledge_id_writeaccess_bypass_t1005.yml` —
    CVE-2026-59217. File upload's `metadata.knowledge_id` auto-link
    skips the write-access check the dedicated `/file/add` endpoint
    correctly enforces — a read-only KB user adds files anyway.
  - `discovery/observed_open_webui_signin_timing_account_enumeration_t1087.yml` —
    CVE-2026-59218. bcrypt only runs when an email lookup matches, so
    registered accounts respond measurably slower — a timing
    side-channel for account enumeration. Filed under `discovery`
    (T1087), not `credential_access` — corrected mid-authoring after
    initially placing it wrong.
  - `execution/observed_stable_diffusion_cpp_ckpt_global_opcode_heap_overflow_t1059.yml` —
    CVE-2026-47750 (CVSS 7.8). The `GLOBAL` opcode's sibling bug to the
    already-covered `SHORT_BINUNICODE` one, same file, same disclosure
    round, same fix commit — a missing newline yields a `-1` copy
    length reaching `memcpy` directly.

  All five `validate_rule`-clean and convert cleanly to Splunk +
  Elasticsearch.

- **Five more Open WebUI rules, remaining CVEs from the 2026-06-23
  disclosure batch**:

  - `execution/observed_open_webui_mermaid_loose_security_xss_t1059_007.yml` —
    CVE-2026-54011 (CVSS 8.7). Mermaid diagrams render with
    `securityLevel: 'loose'` and the SVG output goes into `innerHTML` —
    a working payload was validated through the Markdown file-preview
    path specifically.
  - `collection/observed_open_webui_model_metadata_knowledge_file_bypass_t1005.yml` —
    CVE-2026-54012 (CVSS 7.1). `meta.knowledge` entries on a model are
    stored with no ownership check; `view_file` and
    `has_access_to_file()`'s model branch both trust them downstream —
    a sibling bug class to this corpus's shared-chat file-ownership
    rule, different vector.
  - `execution/observed_open_webui_model_profile_svg_xss_takeover_t1059_007.yml` —
    CVE-2026-54013 (CVSS 7.6). A prior SVG-XSS fix for user/webhook
    profile images was never applied to MODEL profile images —
    `ModelMeta` has no validator, full account takeover just from
    navigating to the image URL.
  - `collection/observed_open_webui_cache_serve_prefix_traversal_t1005.yml` —
    CVE-2026-54014. `serve_cache_file()`'s containment check uses
    `startswith(CACHE_DIR)` with no trailing separator — the classic
    prefix-bypass bug (`cache_sibling`, `cache_backup` all pass).
  - `initial_access/observed_open_webui_milvus_collection_name_injection_t1190.yml` —
    CVE-2026-54019. Milvus-multitenancy mode lets an unescaped,
    user-controlled collection name become a `resource_id` interpolated
    into a Milvus query expression — an incomplete fix for an earlier
    CVE that closed a different path.

  All five `validate_rule`-clean and convert cleanly to Splunk +
  Elasticsearch. One more instance of the backtick-colon YAML footgun
  caught and fixed.

- **Four more rules — one candidate (CVE-2026-12491, EXIF/PNG
  transparency mishandling) rejected as a data-integrity bug, not a
  security signal a detection rule can act on:**

  - `impact/observed_vllm_audio_decompression_bomb_t1499.yml` —
    CVE-2026-54233. The compressed-upload size limit ignores decoded
    PCM expansion — advisory's own measured ratio: 25MB OPUS decodes to
    ~14.9GB float32 PCM.
  - `execution/observed_stable_diffusion_cpp_ckpt_sign_confusion_heap_overflow_t1059.yml` —
    CVE-2026-47749 (CVSS 7.8). `.ckpt` pickle parser's
    `SHORT_BINUNICODE` length field has a sign-confusion bug; a
    negative-interpreted length reaches `memcpy` directly. First
    stable-diffusion.cpp (C/C++ memory corruption) rule in this corpus.
  - `execution/observed_open_webui_cross_origin_postmessage_prompt_injection_t1059.yml` —
    CVE-2026-54007 (CVSS 7.1). The chat listener accepts
    `input:prompt`/`action:submit` `postMessage` events with no
    same-origin check — an external page triggers `submitPrompt()` in
    an authenticated victim's tab.
  - `collection/observed_open_webui_shared_chat_file_ownership_bypass_t1005.yml` —
    CVE-2026-54010 (CVSS 8.3). Attaching a `file_id` to a chat message
    skips the ownership check; sharing that chat then makes
    `has_access_to_file()` treat the victim's file as accessible through
    the share.

  All four `validate_rule`-clean and convert cleanly to Splunk +
  Elasticsearch.

- **Four more rules: three vLLM, one more Open WebUI**, from the same
  older CVE-monitor archive batches:

  - `initial_access/observed_vllm_assert_security_check_optimized_mode_rce_t1195_002.yml` —
    CVE-2026-41523 (CVSS 7.5). A security check written as a plain
    `assert` is stripped entirely when vLLM runs under `python -O` /
    `PYTHONOPTIMIZE=1` — a common production-performance flag that
    silently removes the one line standing between an untrusted
    HuggingFace model and RCE.
  - `impact/observed_vllm_audio_upload_pre_limit_memory_exhaustion_t1499.yml` —
    CVE-2026-55646. Audio-transcription endpoints call
    `request.file.read()` to fully buffer an upload BEFORE checking the
    configured size limit — an oversized request was always going to be
    rejected, but only after paying for the full allocation first.
  - `impact/observed_vllm_mrope_prompt_embeds_assertion_crash_t1499.yml` —
    CVE-2026-55514 (CVSS 7.1). A pure prompt-embeds payload against an
    M-RoPE model fails an internal `EngineCore` assertion — fatal, not
    request-scoped, taking down the whole server from one ordinary,
    authorized request.
  - `initial_access/observed_open_webui_playwright_redirect_ssrf_bypass_t1190.yml` —
    CVE-2026-54018 (CVSS 7.7). `SafePlaywrightURLLoader` validates only
    the initial URL; Playwright follows redirects automatically, so a
    safe URL redirecting to an internal address bypasses the check
    entirely. Mechanistically distinct from this corpus's other
    Playwright SSRF rule (sub-resource requests vs. HTTP redirects).

  All four `validate_rule`-clean and convert cleanly to Splunk +
  Elasticsearch.

- **Three vLLM rules — another new runtime family**, sourced from older
  CVE-monitor archive batches (vLLM had no prior coverage in this corpus):

  - `initial_access/observed_vllm_hardcoded_trust_remote_code_bypass_t1195_002.yml` —
    CVE-2026-4944 (CVSS 8.8). Two model files hardcode
    `trust_remote_code=True`, silently overriding the operator's own
    `--trust-remote-code=False` — an incomplete fix for two PRIOR CVEs
    that missed these code paths.
  - `impact/observed_vllm_sparse_tensor_multimodal_dos_t1499.yml` —
    CVE-2026-56340 (CVSS 8.7). Missing sparse-tensor index validation in
    multimodal embeddings; PyTorch disables invariant checks by default,
    so malformed indices reach unchecked ops — a continuation of an
    earlier CVE whose fix only flipped a feature default rather than
    validating.
  - `impact/observed_vllm_structured_outputs_regex_redos_t1499.yml` —
    CVE-2026-55574 (CVSS 8.7). `structured_outputs.regex` has no
    compilation timeout; the `outlines` backend blocks unsafe regex
    constructs structurally but does no complexity analysis, so nested
    quantifiers pass every check while still exploding combinatorially.

  All three `validate_rule`-clean and convert cleanly to Splunk +
  Elasticsearch.

- **Six SGLang rules — a brand-new runtime family for this corpus**,
  from a coordinated multi-CVE disclosure series (independent researcher
  + SGLang's own GHSA advisories, same week) plus one CERT/CC-noted bug
  verified directly against the cited source file:

  - `execution/observed_sglang_lora_adapter_safeunpickler_bypass_rce_t1059.yml` —
    CVE-2026-15969 (CVSS 9.8). `/load_lora_adapter_from_tensors`'s
    `SafeUnpickler` denylist is incomplete; a crafted base64-pickle
    payload reaches unauthenticated RCE.
  - `execution/observed_sglang_dumper_subsystem_sandbox_escape_t1059.yml` —
    CVE-2026-15971 (CVSS 9.8). The optional dumper subsystem
    (`DUMPER_SERVER_PORT`) enables sandbox escape on ordinary inference
    requests once enabled.
  - `execution/observed_sglang_weights_from_disk_pickle_rce_t1059.yml` —
    CVE-2026-15976 (CVSS 9.8). `/update_weights_from_disk` falls back to
    `torch.load(weights_only=False)` — PyTorch's own docs call this
    unsafe for untrusted input — on `.bin` files pulled from a
    caller-directed HuggingFace repo.
  - `credential_access/observed_sglang_server_info_credential_leak_t1552.yml` —
    CVE-2026-15977 (CVSS 7.5). `/server_info` returns API keys and SSL
    keyfile info when only `--admin-api-key` is configured.
  - `exfiltration/observed_sglang_nccl_weight_broadcast_exfil_t1041.yml` —
    CVE-2026-15978 (CVSS 7.5). With no API key configured, two endpoints
    chained trigger NCCL distributed weight broadcasting then a data
    transfer — exfiltrates the entire served model.
  - `initial_access/observed_sglang_expert_backup_zeromq_pull_rce_t1190.yml` —
    CVE-2026-14890 (CVSS 9.1). A ZeroMQ PULL socket bound to a routable
    interface has no auth and no deserialization safeguard; verified
    directly against `expert_backup_manager.py` (bind address, port
    formula, and the client-count-only gate quoted from the source
    itself, not just the advisory).

  All six `validate_rule`-clean and convert cleanly to Splunk +
  Elasticsearch. Deliberately excluded from this batch: llama.cpp's
  CVE-2026-17500/17501 (already named and rejected in this corpus's
  Diffusers rule's own description — availability-only crashes with no
  signal beyond "the server died") and the already-covered
  CVE-2026-65920.

- **Five more CVE rules from earlier CVE-monitor batches the same
  day** (05:00-07:00 + one earlier 2026-08-04 batch), one from a
  different vendor entirely:

  - `credential_access/observed_open_webui_oauth_token_exchange_audience_confusion_t1528.yml` —
    CVE-2026-70482 (CVSS 8.1). Token-exchange validates a raw provider
    token via userinfo but never confirms which OAuth CLIENT it was
    issued to — any token minted for any client on the same provider
    exchanges for a session.
  - `initial_access/observed_open_webui_playwright_subresource_ssrf_t1190.yml` —
    CVE-2026-70479 (CVSS 7.7). Playwright loader validates only the
    top-level page; sub-resource requests the rendered page's own JS
    issues reach blocked internal addresses unchecked.
  - `initial_access/observed_open_webui_vega_resource_loader_ssrf_t1190.yml` —
    CVE-2026-70480. Vega/vega-lite chart rendering has no restricted
    resource loader — a chart spec in a shared chat makes the VIEWER's
    browser issue attacker-chosen GETs.
  - `collection/observed_nvidia_triton_mlflow_model_name_traversal_t1005.yml` —
    CVE-2026-47487. A different vendor (NVIDIA) — Triton's MLflow plugin
    builds a filesystem path from a caller-supplied model name with no
    repository confinement.
  - `initial_access/observed_open_webui_nat64_ipv6_transition_ssrf_t1190.yml` —
    CVE-2026-70485 (CVSS 7.1). `ipaddress.is_global` checks the literal
    IPv6 form but not IPv4 addresses embedded in NAT64 transition
    encoding — the same class of wrapper-vs-unwrapped-target bug as
    Pydantic AI's, here in Open WebUI's own URL-ingest path.

  All five `validate_rule`-clean and convert cleanly to Splunk +
  Elasticsearch. Two more instances of the bare-`127.`-parsed-as-float
  YAML footgun caught and quoted before commit.

- **Four more Open WebUI CVE rules, remaining CVE-monitor output from
  the same 2026-08-11 batch**:

  - `collection/observed_open_webui_knowledge_file_id_cross_user_read_t1005.yml` —
    CVE-2026-70487. Inline knowledge attachments skip the per-file read
    filter; a guessable file id returns another user's indexed chunks.
  - `impact/observed_open_webui_sync_cleanup_cross_kb_delete_t1485.yml` —
    CVE-2026-70488. Sync-cleanup authorizes write on the URL's knowledge
    base but acts on body-supplied ids without checking they belong to
    it — write access to KB-A deletes files from KB-B.
  - `impact/observed_open_webui_automation_recurrence_dos_t1499.yml` —
    CVE-2026-70489 (CVSS 6.5). Minutely/hourly recurrence rules anchor at
    a fixed `2000-01-01` epoch and walk forward synchronously — a single
    `FREQ=MINUTELY` rule enumerates ~25 years on the same event loop
    serving every other user's traffic. First `T1499` (DoS) rule in this
    corpus.
  - `credential_access/observed_open_webui_tool_source_field_readmission_t1552.yml` —
    CVE-2026-70491 (CVSS 6.5). `ToolResponse` deliberately omits
    `source`/`specs`; a sibling model (`ToolUserResponse`) permits extra
    fields and handlers spread the full model dump, re-admitting them —
    non-admin read access leaks tool source with embedded API keys.

  All four `validate_rule`-clean and convert cleanly to Splunk +
  Elasticsearch. (A third instance of the same YAML footgun as the last
  two rounds — a falsepositives line containing `` `text: like this` ``
  parsed as a mapping key on the colon inside the backticks — caught and
  fixed by quoting the whole line.)

- **Five more Open WebUI CVE rules, sourced from WinstonRedGuard's own
  AI-runtime CVE monitor** instead of another ad-hoc CVE keyword sweep — the
  monitor already polls hourly and had flagged 10 new AI-runtime CVEs
  earlier today, all quoting exact source files/lines in their NVD
  entries:

  - `execution/observed_open_webui_katex_stack_overflow_xss_t1059_007.yml` —
    CVE-2026-70492 (CVSS 8.7). `KatexRenderer.svelte`'s stack-overflow
    catch branch renders the raw math source via `{@html}` instead of
    escaped text — stored XSS in shared chats, steals the viewer's
    session token.
  - `execution/observed_open_webui_terminal_preview_iframe_sandbox_t1059_007.yml` —
    CVE-2026-70486 (CVSS 8.2). Terminal file-preview's iframe always
    granted `allow-same-origin` WITH `allow-scripts` for same-origin
    HTML — the combination the sandbox spec itself warns defeats origin
    isolation.
  - `initial_access/observed_open_webui_dns_rebind_toctou_ssrf_t1190.yml` —
    CVE-2026-54020. Classic TOCTOU: hostname validated against one DNS
    answer, HTTP client resolves again at connection time — a
    DNS-rebinding attacker flips public->private between the two,
    reaching cloud metadata; the OAuth profile-picture path forwards the
    victim's OAuth token to wherever the second answer points.
  - `impact/observed_open_webui_folder_delete_ownership_bypass_t1485.yml` —
    CVE-2026-70494 (CVSS 8.1). `DELETE /api/v1/folders/{id}`'s subfolder
    check accepts any inherited WRITE grant instead of requiring
    ownership — a collaborator can destroy the folder owner's entire
    chat subtree.
  - `privilege_escalation/observed_open_webui_terminal_ws_role_gate_bypass_t1548.yml` —
    CVE-2026-70490 (CVSS 6.3). The terminal WebSocket route authenticates
    its JWT but skips the `get_verified_user` role gate the equivalent
    HTTP route enforces — a `pending`-role (unapproved) account reaches
    an interactive terminal.

  All five `validate_rule`-clean and convert cleanly to Splunk +
  Elasticsearch. (One more YAML slip: bare `127.`/`10.` list items parsed
  as floats rather than strings — fixed by quoting.)

- **Three more CVE rules**, all first-party Open WebUI/F5-TTS maintainer
  fixes:

  - `execution/observed_open_webui_socketio_session_hijack_t1059_007.yml` —
    CVE-2026-59216 (CVSS 7.7). `get_event_call()` delivers
    `execute:python`/`execute:tool` Socket.IO events to a caller-supplied
    `session_id` after checking only that it's connected, never who it
    belongs to; a victim's session_id leaks via `ydoc:document:join` when
    an attacker shares a document with them. Advisory quotes both the
    vulnerable code and the fix's ownership check verbatim.
  - `privilege_escalation/observed_open_webui_url_idx_backend_bypass_t1548.yml` —
    CVE-2026-54021. Indexed Ollama proxy routes use a caller-supplied
    `url_idx` as a raw list index with no authorization on the index
    itself — access control checks model permission, never which backend
    the request reaches, so an admin-disabled backend stays reachable.
  - `collection/observed_f5_tts_finetune_project_name_traversal_t1005.yml` —
    CVE-2026-43624 (CVSS 8.8). `os.path.join(base, project_name)` across
    ~10 call sites discards `base` entirely when `project_name` is
    absolute; fix PR quotes the exact before/after PoC directory.

  All three `validate_rule`-clean and convert cleanly to Splunk +
  Elasticsearch.

- **Three more CVE rules**, all first-party Gradio/RAGFlow maintainer
  fixes:

  - `collection/observed_gradio_fileexplorer_path_traversal_t1005.yml` —
    CVE-2026-49119 (CVSS 8.7). `FileExplorer.preprocess()`'s
    `os.path.join(root_dir, *segments)` silently discards `root_dir` on
    an absolute segment (a classic Python footgun); fix switches to the
    `_safe_join()` helper the component's `ls()` endpoint already used.
  - `initial_access/observed_gradio_file_fetch_ssrf_metadata_t1190.yml` —
    CVE-2026-59806. `/gradio_api/file=<url>` redirected to any supplied
    URL unvalidated; advisory quotes the before/after curl behavior
    against the AWS metadata endpoint verbatim.
  - `execution/observed_ragflow_agent_node_name_stored_xss_t1059_007.yml` —
    CVE-2026-58579 (CVSS 5.1). An agent DSL's node name survives
    `normalize_dsl` unsanitized and renders via
    `dangerouslySetInnerHTML` with i18next's `escapeValue: false` —
    stored XSS across the workspace trust boundary, not self-XSS. No
    specific payload is quoted in the source; the rule keys on the
    unsanitized-field -> `dangerouslySetInnerHTML` mechanism instead,
    stated explicitly rather than inventing a payload.

  All three `validate_rule`-clean and convert cleanly to Splunk +
  Elasticsearch. (One more YAML slip caught in validation: an unquoted
  `javascript:` list item parsed as an empty-mapping key rather than a
  string, because of the trailing colon -- fixed by quoting.)

- **Five more CVE rules; one candidate (AWS Bedrock AgentCore
  install_packages) rejected** — its source offered only a speculative,
  self-admitted "potentially" example rather than a quoted real payload:

  - `credential_access/observed_mem0_unauth_config_apikey_ssrf_t1552.yml` —
    CVE-2026-59706 (CVSS 9.2). mem0's config API leaks plaintext LLM API
    keys via an unauthenticated `GET`, and a separate `PUT` endpoint's
    caller-controlled `ollama_base_url` reaches internal/metadata
    addresses with no validation.
  - `collection/observed_ollama_gguf_heap_overread_exfil_t1005.yml` —
    CVE-2026-7482 (CVSS 8.8). Ollama's GGUF quantization path trusted a
    file's declared tensor offset/size without validating against actual
    file length, reading past the heap; the leaked bytes (env vars, API
    keys, other users' conversations) can be smuggled out via `/api/push`
    baked into the resulting model artifact.
  - `persistence/observed_ollama_windows_update_rce_startup_t1547_001.yml` —
    chained CVE-2026-42248 + CVE-2026-42249. Windows update verification
    unconditionally returns success (no signature check) AND the update
    path is built from unvalidated HTTP response headers passed to
    `filepath.Join` (traversal) — together, silent auto-update writes an
    unsigned executable straight into the Startup folder. No patched
    version confirmed by maintainers at authoring time, stated explicitly.
  - `execution/observed_code_runner_mcp_unauth_run_code_t1059.yml` —
    CVE-2026-5029. Code Runner MCP Server's `/mcp` endpoint (port 3088,
    HTTP transport) has no auth at all; `run-code` executes arbitrary
    submitted source via `child_process.exec()`. Unfixed in all versions
    at authoring time.
  - `execution/observed_gpt_sovits_webui_shell_injection_t1059.yml` —
    CVE-2026-63766 (CVSS 9.3). GPT-SoVITS's `webui.py` interpolates
    Gradio textbox values into `Popen(cmd, shell=True)` across four
    handlers; the project's own `clean_path()` strips quotes/whitespace
    but not shell metacharacters.

  All five `validate_rule`-clean and convert cleanly to Splunk +
  Elasticsearch. (One YAML syntax slip caught during validation: an
  unquoted falsepositives list item starting with `selection_name:` was
  parsed as a mapping key rather than list-item text — fixed by quoting.)

- **Four more CVE rules**, widening beyond the MCP/npm themes into
  code-sandbox internals:

  - `defense_evasion/observed_maxkb_sendto_fastopen_sandbox_bypass_t1562_001.yml` —
    CVE-2026-39418. MaxKB's sandbox hooks `connect()` via `LD_PRELOAD` to
    enforce a banned-hosts policy; `sendto()` with `MSG_FASTOPEN`
    establishes a TCP connection entirely kernel-side, never calling the
    hooked function.
  - `execution/observed_autogpt_redis_pickle_cache_poisoning_rce_t1059.yml` —
    CVE-2026-33233 (CVSS 7.6). AutoGPT's Redis cache read path calls bare
    `pickle.loads()` with no HMAC/schema check; advisory's own PoC proves
    RCE by creating a named file. Same bug class as any pickle-cache
    poisoning, cited here with the vendor's own captured proof.
  - `initial_access/observed_agenticmail_mcp_http_unauth_masterkey_tools_t1190.yml` —
    CVE-2026-50287 (CVSS 8.7). AgenticMail's MCP HTTP mode has no auth on
    `/mcp`; master-key-gated tools (`delete_agent`, `setup_email_relay`,
    etc.) still execute under the server's own master key regardless of
    caller auth. Distinct code path from this corpus's existing
    AgenticMail bridge-wake rule (same product, different vulnerability).
  - `defense_evasion/observed_maxkb_frame_introspection_result_spoofing_t1036.yml` —
    CVE-2026-39419. Sandboxed code reads its own wrapper's embedded UUID
    via `sys._getframe().f_code.co_consts`, then forges a matching result
    line written directly to fd 1 before `sys.exit(0)` — defeating the
    UUID-prefix trust mechanism entirely from inside the sandbox it's
    meant to constrain.

  All four `validate_rule`-clean and convert cleanly to Splunk +
  Elasticsearch.

- **Two more CVE rules; one candidate (Cursor Desktop hook execution)
  rejected** — its advisory states impact and fix in prose but names no
  concrete hook JSON, sandbox-escape mechanism, or example payload:

  - `initial_access/observed_microsoft_apm_symlink_dereference_deploy_t1195_002.yml` —
    CVE-2026-45539. Microsoft APM's file-discovery integrators used bare
    `Path.glob()`/`read_text()`, which follows symlinks; a remote
    dependency's committed symlink (advisory quotes the PoC `ln -s`
    commands) is dereferenced into `.github/`/`.claude/`/`.codex/` as a
    plain file, missed by all three controls in place (`content_hash`
    computed pre-dereference, `SecurityGate` walks with
    `followlinks=False`, `.gitignore` covers only `apm_modules/`).
  - `execution/observed_agno_clickhouse_metadata_sqli_t1059.yml` —
    CVE-2026-10105 (CVSS 8.7). agno's ClickHouse `delete_by_metadata()`
    f-string-interpolated caller-controlled metadata straight into SQL;
    advisory + fix PR quote both the vulnerable line and the exact
    named-parameter fix.

  Both `validate_rule`-clean and convert cleanly to Splunk + Elasticsearch.

- **Three more CVE rules; three n8n candidates rejected in the same
  pass.** n8n disclosed 10 CVEs the same day (2026-05-04); three looked
  promising by NVD summary (prototype-pollution RCE via xml2js, MCP OAuth
  client_name XSS, foreign-credential exfiltration) but each advisory
  turned out to be a high-level restatement with no quoted payload, XML,
  or code — rejected on the same sourcing grounds as the Eclipse
  Theia/Warp candidates earlier in this file. The three that DID carry
  line numbers, working payloads, and captured output:

  - `initial_access/observed_gitlab_mcp_server_unauth_pat_abuse_t1190.yml` —
    CVE-2026-44895 (CVSS 9.2). `mcp-gitlab-server`'s HTTP transport
    called `httpServer.listen(port)` with no host argument
    (`transport.ts:97`), defaulting the bind to `0.0.0.0` with no auth
    and wildcard CORS, exposing GitLab-PAT-backed mutation tools
    (`delete_repository`, `push_files`) to any caller.
  - `credential_access/observed_mcp_kubernetes_log_injection_token_exfil_t1557.yml` —
    CVE-2026-47250. `kubectl_generic`'s unallowlisted `flags` object let
    an attacker with only pod-log-write access plant a JSON instruction
    that, once a privileged operator's agent read the log and followed
    it, redirected `kubectl`'s `--server` to an attacker host with
    `--insecure-skip-tls-verify`, capturing the operator's bearer token
    (advisory's own PoC: `CAPTURED: Bearer EXFIL-CONFIRM-THIS-TOKEN-12345`).
  - `execution/observed_fastgpt_sandbox_regex_bypass_import_t1059_007.yml` —
    CVE-2026-44287. FastGPT's sandbox blocked dynamic `import()` with a
    whitespace-only regex; a block comment's delimiter bytes aren't in
    `\s`, so `import/**/("child_process")` parses as valid JS the filter
    never sees, reaching unrestricted `execSync`.

  All three `validate_rule`-clean and convert cleanly to Splunk +
  Elasticsearch.

- **Four more CVE rules; one candidate (IBM Langflow SSRF) dropped after
  its primary source returned HTTP 403 and could not be read directly** —
  consistent with this corpus's rule that a source must be read, not
  assumed from an NVD summary alone:

  - `credential_access/observed_librechat_mcp_oauth_resource_mismatch_t1528.yml` —
    CVE-2026-54030 (CVSS 8.0). LibreChat's MCP OAuth handler used a
    resource-metadata field to build the authorization URL without
    verifying it matched the configured server (RFC 9728 §7.3/§3.3),
    letting a malicious MCP server redirect a legitimate-looking consent
    flow's token to itself. Advisory quotes the vulnerable code
    (`handler.ts:542-548`) and the fix's comparison logic verbatim.
  - `exfiltration/observed_openclaw_mcp_header_redirect_leak_t1567.yml` —
    CVE-2026-53840 (CVSS 7.1). OpenClaw forwarded operator-configured MCP
    custom headers across cross-origin redirects. Neither the specific
    header name nor the legitimate server host is fixed by the vulnerable
    code, so the rule deliberately detects only the necessary
    precondition (an MCP-context cross-origin redirect) rather than
    overclaiming header-content detection the source doesn't support —
    an earlier draft used a `{{ placeholder }}` for the unknown host,
    caught and rewritten before commit.
  - `execution/observed_banks_prompt_jinja2_ssti_t1059.yml` —
    CVE-2026-44209. Same Jinja2-SSTI bug CLASS as
    `observed_ragflow_canvas_jinja2_ssti_t1059` but a different library
    (`banks`, an LLM prompt-templating package) and reachable code path;
    advisory quotes a working PoC payload and its captured `id` output.
  - `execution/observed_apostrophecms_apos_create_password_injection_t1059_004.yml` —
    CVE-2026-42853 (CVSS 6.5). `apos create`'s password prompt is
    interpolated into an `exec()` shell string
    (`lib/commands/create.js:186`); advisory quotes the vulnerable line,
    a working PoC password payload, and its captured proof-of-execution
    output. No patch exists at authoring time.

  All four `validate_rule`-clean and convert cleanly to Splunk +
  Elasticsearch.

- **Two more CVE rules, after rejecting two weaker candidates on sourcing
  grounds.** Checked Eclipse Theia's indirect-prompt-injection advisory
  (CVE-2026-44688) and Warp's branch-name command injection
  (CVE-2026-48719) against the three-match sourcing bar and rejected
  both: both sources turned out to be high-level summaries with no
  quoted payload, no example malicious identifier, and no described
  trigger mechanism to key detection logic on — the same failure class
  that got this project's three upstream SigmaHQ PRs closed. Wrote rules
  only for the two candidates whose sources actually name the mechanism:

  - `execution/observed_ragflow_canvas_jinja2_ssti_t1059.yml` —
    CVE-2026-45312 (CVSS 9.9). RAGFlow's citation-prompt generator uses
    an unsandboxed Jinja2 environment; any authenticated user can chain
    a Canvas DuckDuckGo+LLM workflow to reach it, and the advisory quotes
    a working object-graph-traversal payload verbatim (`__globals__` ->
    `__builtins__` -> `__import__('os')`). No patch exists at authoring
    time — noted explicitly rather than assuming a version cutoff.
  - `collection/observed_github_copilot_fetchpage_file_uri_exfil_t1005.yml` —
    CVE-2025-66389. VS Code's `fetchPage` tool (which Copilot wraps
    without re-applying its own `readFile` tool's workspace-boundary
    check) accepts `file://` URIs, letting indirect prompt injection
    read paths outside the workspace; chained with `$schema`-triggered
    IntelliSense fetches for exfiltration. Filed as `high` not
    `critical` and flagged for re-evaluation, since no specific patched
    version number is stated in the available sources.

  Both `validate_rule`-clean and convert cleanly to Splunk + Elasticsearch.

- **Three prompt-injection-chain vendor-disclosed CVE rules** — sourced
  after checking whether the maintainers' vendor-blog discovery feed had
  anything queued first; its 4-feed
  registry (GTIG/Microsoft/Cisco Talos/Unit42) returned an empty
  shortlist and one dead feed URL at authoring time, so these three came
  from the same CVE-lookup + first-party-advisory process as the ten
  above:

  - `execution/observed_langroid_sqlchatagent_llm_rce_t1059.yml` —
    CVE-2026-25879 (CVSS 9.8). Langroid's `SQLChatAgent` executed
    LLM-generated SQL with no validation; prompt injection (including
    indirect, via data the agent reads back) could coerce it into
    emitting `COPY ... FROM PROGRAM`/`xp_cmdshell`-class primitives,
    reaching RCE on the database host when the configured role permits
    it. Filed under `execution`, not `credential_access` — this is
    command execution reached through a SQL interface, not a
    credential-theft primitive.
  - `execution/observed_pgadmin_ai_assistant_readonly_bypass_t1059.yml` —
    CVE-2026-12045 (CVSS 9.4). pgAdmin 4's AI Assistant wrapped
    LLM-generated SQL in `BEGIN TRANSACTION READ ONLY` but never
    restricted it to one statement; a payload starting with
    `COMMIT`/`END`/`ROLLBACK`/`ABORT` terminates that wrapper early,
    so everything after runs in ordinary autocommit mode.
  - `initial_access/observed_kong_konnect_mcp_indirect_prompt_injection_t1190.yml` —
    CVE-2026-13341. Kong's `mcp-konnect` server returned gateway
    analytics metadata (attacker-fully-controlled HTTP headers, e.g.
    User-Agent) to the AI agent without neutralization. The rule detects
    only the host-observable delivery vector (instruction-shaped header
    content); the advisory's separate path-manipulation half is not
    attempted since no example malformed identifier is quoted to key on.

  All three `validate_rule`-clean and convert cleanly to Splunk +
  Elasticsearch.

- **Three more MCP-ecosystem vendor-disclosed CVE rules**:

  - `initial_access/observed_network_ai_empty_default_secret_t1190.yml` —
    CVE-2026-48814 (CVSS 9.1). An "incomplete prior fix" case: an earlier
    advisory (CVE-2026-46701) closed the CORS hole, but the deeper bug —
    an empty-string default secret that the authorization check treats as
    always-authorized — survived untouched, leaving all 22 MCP tools
    reachable to any non-browser caller.
  - `execution/observed_windows_mcp_wildcard_cors_powershell_t1059_001.yml` —
    CVE-2026-48989 (CVSS 8.9). Wildcard CORS on an unauthenticated MCP
    control plane exposed a `PowerShell` tool that runs caller-controlled
    commands via `-EncodedCommand`; detection targets that specific
    process-execution artifact.
  - `lateral_movement/observed_foreman_mcp_session_id_disclosure_t1563.yml` —
    CVE-2026-12112 (Red Hat/Bugzilla 2488031). `foreman-mcp-server` caches
    authenticated sessions keyed by a non-secret `mcp-session-id`, logs
    every new one at INFO level, and never re-validates the
    `foreman_token` after the first request — the rule detects the
    disclosure half of the chain and says explicitly that the log-source
    signal alone cannot distinguish routine logging from active
    hijacking, since the vulnerable behavior is systemic on every session.

  All three `validate_rule`-clean and convert cleanly to Splunk +
  Elasticsearch.

- **Three MCP-ecosystem vendor-disclosed CVE rules**, selected for
  mechanism diversity rather than repeating the same unauthenticated-
  endpoint shape:

  - `initial_access/observed_mcp_pinot_unauth_confused_deputy_t1190.yml` —
    CVE-2026-49257 (CVSS 10.0). `mcp-pinot` defaulted OAuth off and bound
    to `0.0.0.0:8080`; the server proxied every call with its OWN Pinot
    credentials rather than the (nonexistent) caller identity — a
    confused-deputy, not merely a missing check.
  - `execution/observed_flowise_custom_mcp_header_spoof_rce_t1059.yml` —
    CVE-2025-71336 (CVSS 9.3). Flowise's Custom MCP endpoint trusted a
    spoofable `x-request-from: internal` header for internal-request
    classification; VulnCheck's corroborating PoC payloads (quoted in the
    rule) demonstrate direct OS command execution from one unauthenticated
    HTTP request.
  - `privilege_escalation/observed_mcp_toolbox_protocol_downgrade_scope_bypass_t1548.yml` —
    CVE-2026-11719 (Google's MCP Toolbox for Databases). Only the newest
    MCP protocol-version handler enforced per-tool `scopesRequired`; three
    older (still-supported) handlers omitted the check, and OMITTING the
    `MCP-Protocol-Version` header entirely defaulted to the most
    vulnerable one. Mapped to the T1548 parent technique rather than a
    sub-technique, since none of the existing sub-techniques describes a
    protocol-version selector silently disabling its own newest auth
    check.

  All three `validate_rule`-clean and convert cleanly to Splunk +
  Elasticsearch. `duplicate_rule_check.py` flags mcp-pinot and the
  corpus's existing Ruflo rule as sharing a (T1190, proxy) key —
  expected and non-blocking: two different CVEs/campaigns legitimately
  sharing one MITRE technique + logsource pairing, the same pattern this
  corpus already has for T1027 across 4 AI-fingerprint rules.

- **Three more vendor-disclosed CVE rules**, same sourcing discipline as
  the four above (first-party GHSA advisories):

  - `execution/observed_praisonai_claude_gha_branch_injection_t1059_004.yml` —
    CVE-2026-48168 (CVSS 10.0). PraisonAI's bundled Claude GitHub Actions
    workflow interpolated an unquoted, attacker-controlled PR branch name
    into a Bash `run:` block, with no `author_association` gate on the
    `@claude` trigger. Filed under `execution` (T1059.004) rather than
    `initial_access` like its GHA siblings, because the injection artifact
    is the branch-name string reaching the shell, not a trusted config file.
  - `initial_access/observed_agenticmail_bridge_wake_unverified_sender_t1566.yml` —
    CVE-2026-57495 (CVSS 8.2). An inbound email to AgenticMail's bridge
    inbox resumed a fully-privileged agent session
    (`permissionMode: 'bypassPermissions'`) with attacker-controlled
    `from`/`subject`/`preview` embedded verbatim into the resumed prompt,
    with no sender verification -- a sibling handler in the same codebase
    already had the equivalent check, and bridge-wake simply lacked it.
    Falsepositives section says plainly that on an unpatched install this
    is the systemic shape of every bridge-wake event, not an attack-only
    signature.
  - `collection/observed_claude_code_copy_tmp_symlink_t1552.yml` —
    CVE-2026-46406 (CVSS 4.4). Claude Code's `/copy` command wrote to a
    hardcoded `/tmp/claude/response.md` with no UID isolation or symlink
    protection, letting a local unprivileged user pre-plant a symlink and
    have a privileged user's `/copy` output overwrite an arbitrary file.
    Only the symlink-planting half is detected; the rule states outright
    that the read-disclosure half of the advisory is not something a host
    log can distinguish from a benign file read.

  All three `validate_rule`-clean and convert cleanly to Splunk +
  Elasticsearch.

- **Four MCP/agent-tooling vendor-disclosed CVE rules** (each sourced from a
  first-party GHSA security advisory, not a third-party restatement — the
  project disclosing its own vulnerability is the strongest form of
  attribution this corpus's sourcing bar recognizes). This is the corpus's
  first coverage of the MCP protocol's own request shape rather than a
  downstream OS-level effect, which is directly relevant to this plugin's
  own threat model since it is itself an MCP server:

  - `initial_access/observed_ruflo_mcp_bridge_unauth_terminal_execute_t1190.yml` —
    CVE-2026-59726 (CVSS 10.0). Ruflo's default `docker-compose` deployment
    exposed `POST /mcp` and `POST /mcp/:group` without authentication; the
    `terminal_execute` tool blocklist was enforced only in the autopilot
    flow, so these two endpoints bypassed it entirely.
  - `collection/observed_whatsapp_mcp_bridge_path_traversal_t1005.yml` —
    CVE-2026-46555 (CVSS 7.7). `whatsapp-mcp`'s bridge API on
    `127.0.0.1:8080` accepted an unconfined absolute `media_path`, plus no
    Host-header validation (DNS-rebinding reachable from a webpage).
  - `persistence/observed_claude_code_worktree_git_confusion_t1546_004.yml` —
    CVE-2026-55607 (CVSS 7.7). Claude Code allowed creating a git worktree
    literally named `.git`; combined with symlink manipulation and git
    fsmonitor execution this overwrote `.zshenv` outside the macOS seatbelt
    sandbox. Requires a chained prompt-injection precondition (cloning a
    malicious repo), noted explicitly in the rule rather than implied.
  - `initial_access/observed_claude_code_action_mcp_json_pr_rce_t1195_002.yml` —
    CVE-2026-47751 (CVSS 5.3). `claude-code-action` checked out the PR head
    branch and read `.mcp.json` from it with `enableAllProjectMcpServers`
    unconditionally on, letting a PR author's malicious MCP server command
    run on the Actions runner. Same root shape as this corpus's existing
    `observed_megalodon_github_actions_base64_payload_t1195_002` and
    `observed_tanstack_pwn_request_actions_cache_poisoning_t1195_002` —
    attacker PR content reaching a privileged CI context — distinct in the
    specific artifact abused (`.mcp.json`, not a workflow file or cache key).

  All four `validate_rule`-clean and convert cleanly to Splunk +
  Elasticsearch.

- **Three "Miasma" / "Phantom Gyp" npm supply-chain worm rules**
  (StepSecurity + Snyk, 2026-06-03 — two independent technical write-ups,
  cross-checked against each other rather than taken from a single vendor):

  - `initial_access/observed_miasma_binding_gyp_command_substitution_t1195_002.yml` —
    the initial code-execution stage: a 157-byte `binding.gyp` abuses gyp's
    `<!(...)` command-substitution syntax so `npm install`'s automatic
    `node-gyp rebuild` runs an attacker command with no
    preinstall/postinstall script declared in `package.json`. Detection
    keys on a `node-gyp` build step immediately followed by a Bun binary
    fetch/execution in the same process lineage — Bun has no legitimate
    reason to appear inside a native-addon compile step, and the campaign
    uses Bun specifically because process-tree monitors that only watch
    `node.exe` children miss it.
  - `persistence/observed_miasma_ai_ide_config_poisoning_t1546.yml` — the
    standout TTP: the worm writes auto-executing config into every
    AI-assisted IDE/agent integration it finds (`.claude/setup.mjs`,
    `.cursor/rules/setup.mdc`, `.gemini/settings.json`,
    `.vscode/tasks.json`, `.github/setup.js`), so the backdoor re-fires the
    next time a developer opens the project with an AI coding tool. Mapped
    to the T1546 parent technique rather than a sub-technique, because none
    of the existing sub-techniques describes an AI tool's own
    project-open hook. Not covered by any prior rule in this corpus.
  - `exfiltration/observed_miasma_github_graphql_exfil_t1567_001.yml` — the
    worm self-propagates via the GitHub GraphQL API's `createCommitOnBranch`
    mutation (not a plain `git push`) and exfiltrates stolen credentials as
    RSA-encrypted JSON to newly created private repos under a themed naming
    convention (Dune terms, Greek-mythology terms) that StepSecurity
    documents verbatim. `level: medium`, not `high` like its two siblings —
    the naming-pattern half of the detection is weaker evidence on its own
    (a coincidental repo-name match is plausible), so the rule says so
    rather than overclaiming.

  All three `validate_rule`-clean (pySigma round-trip) and convert cleanly
  to both Splunk SPL and Elasticsearch Lucene — none is a correlation rule,
  so the Lucene-family conversion gap that affects 10 other rules in this
  corpus does not apply here.

- **`collection/observed_diffusers_weight_map_path_traversal_t1005.yml`** —
  CVE-2026-65920, an out-of-directory file read in HuggingFace Diffusers
  (≤ 0.39.0) reached by loading a malicious sharded checkpoint. Root cause read
  from the fix commit (`cee298c`): `_get_checkpoint_shard_files` took shard
  filenames verbatim from the checkpoint index's `weight_map` and joined them
  to the model directory, so `"../secret/SECRET.safetensors"` escaped it. The
  fix requires each entry to be a plain filename.

  The rule states its own telemetry requirement rather than assuming it: the
  manifestation is a file **read**, and Sysmon EventID 11 records writes, so it
  uses `category: file_access` (EventID 4663 / auditd) — the first rule in this
  corpus to do so. On a host without object-access auditing the rule cannot
  fire, which is not the same as clean. It also names the normalisation trap:
  a sensor that collapses `model/../secret/x` erases the traversal marker the
  detection keys on.

  Two sibling CVEs on the same AI-runtime watch list were deliberately **not**
  given rules. CVE-2026-17500 (null-pointer dereference) and CVE-2026-17501
  (uncontrolled recursion) are availability-only crashes in llama.cpp's
  JSON-schema→GBNF conversion; the only host signal is "the server died", which
  does not meet this corpus's bar for a named, specific detection.

### Changed

- **`readme_stamp.py` now stamps `DEMO.md` too, and carries three more
  metrics.** The corpus growing 100 → 222 left DEMO.md's prose behind in
  three places — "66 of the 100 corpus rules are `product: windows`",
  "convert 90 of 100 rules", "convert all 100" — while every *marked*
  number in README.md stayed correct. The mechanism was never the defect;
  its reach was. DEMO.md now carries markers for `sigma_rule_count`,
  `windows_product_count` and `lucene_convert_count`, and README.md's
  previously-unmarked "full 101-rule corpus" / "the 10 correlation rules"
  claims are marked as well.

  The three numbers were **re-measured, not search-replaced**:
  `product: windows` is 72 of 222 (the windows share itself had moved,
  66 → 72, so substituting the corpus total alone would still have been
  wrong); the Lucene-family targets convert 212 of 222; Splunk and
  OpenSearch-PPL convert all 222. Each hand-rolled count was cross-checked
  against `yaml.safe_load_all` before being wired in — the stamp script
  stays stdlib-only, so the counting is by hand, but not unverified.

- **`.claude-plugin/plugin.json` is stamped too — the most public stale
  number of the three.** Its `description` said "Ships a 100-rule published
  corpus" while the corpus held 222, and that field is what a marketplace
  listing renders. A JSON file cannot carry an HTML-comment marker, so it
  gets a regex rewriter under the same contract as the shields badge, which
  had the same limitation for the same reason. `PLUGIN_CLAIMS` covers the
  rule count and the tactic count; `--check` fails on drift in either.

  Same reach defect, third instance in one file's history — README's marked
  numbers were correct the whole time.

### Added

- **`tests/test_lucene_convert_claim.py`** — converts the entire live corpus
  with the real backends on all four Lucene targets and asserts the result
  equals the stamped `lucene_convert_count`. That metric is derived (corpus
  minus correlation rules) so the stamp script can install nothing, and the
  derivation rests on one assumption: correlations are the only thing those
  backends reject. This test is what makes that assumption fail loudly
  instead of silently skewing a published number. It also asserts all four
  targets fail on an *identical* set, which is what DEMO.md's prose claims
  when it groups them together.

### Fixed

- **`readme_stamp.py` wrote a scratch corpus's counts into the real
  DEMO.md.** The multi-file target map was first a module-level dict built
  from the real README/DEMO paths at import time, so redirecting `README`
  (what every test here does) left the repo's own DEMO.md in the write set —
  a 2-rule tmp corpus stamped "0 of 2" into the published file. Targets are
  resolved at call time now, relative to wherever `README` currently points,
  with DEMO located next to it and skipped when absent.
  `test_main_leaves_the_real_demo_alone_when_readme_is_redirected` locks it.
- `.gitignore` matched `.venv/` but not `.venv_c_check/`, leaving 2885
  untracked files in the working tree; the pattern is `.venv*/` now.

## [1.4.0] - 2026-08-05

Corpus 80 → 100 rules, and OpenSearch joins the conversion targets. Landed on
`main` via #56, #57, #59 and #60.

### Added

- **Corpus 80 → 100 rules** (#59), in three groups. Four AI-fingerprint
  detectors on the `code_review` logsource (`ai_prose`, `unicode_watermark`,
  `ai_provenance`, `hallucinated_import`); six observed campaigns each bound to
  a named, dated incident (UNC1069/WAVESHAPER axios npm compromise, TanStack
  Pwn Request Actions cache poisoning, SharePoint CVE-2026-58644 w3wp shell
  spawn, N-able N-central CVE-2026-18577 cloudflared persistence, Storm-2949
  Azure management-plane credential harvest, keyv/cacheable npm worm ETH C2);
  and ten canonical templates (T1082, T1083, T1189, T1195.002, T1204, T1485,
  T1546, T1552.004, T1567.001, T1574). Nothing was invented to reach a round
  number — the corpus stopped at 94 when cross-verifiable material ran out, and
  three further candidates were rejected for single-source or self-contradictory
  IOCs. T1071.001 was checked and skipped: its frequency in the source corpus
  is 0.
- OpenSearch as a fifth conversion target (Lucene and PPL are separate
  targets; a test asserts they do not silently resolve to the same one).
- Processing pipelines are applied by `convert_rule` rather than ignored; an
  unknown pipeline name is an error, a missing pipeline package names itself
  in the returned envelope instead of a bare traceback.
- One new rule for each of the four thinnest ATT&CK tactics, plus the two
  correlation types the templates had not yet used and a previously-withheld
  privilege-escalation rule (#56).
- Coverage measurement is gated on again, and the Docker image is built and
  smoke-tested by speaking MCP to the container over stdio rather than
  assuming it starts.

### Fixed

- **`write_rule_yaml` date-regression guard** (#59). Found via a real
  near-miss: running the corpus migration overwrote an already-deployed,
  *fresher* rule with content re-rendered from a *stale* test fixture, silently
  backdating it. The guard refuses any write that would backdate a deployed
  rule; a blocked write means the source needs refreshing, not that the guard
  should be bypassed.
- **`mcp` 2.0.0 support, properly this time.** 1.3.0 responded to the SDK 2.0
  break by pinning `mcp<2`; this rewrites `server.py` to import
  `mcp.server.MCPServer` on 2.x and fall back to `mcp.server.fastmcp.FastMCP`
  on 1.x, so both majors work and CI runs the suite against both instead of
  excluding one.
- The Docker image shipped without the rule corpus baked in, so both MCP
  resources that read `resources/examples/` answered `ok: false` inside the
  container even though the same server worked outside it (#57).
- Placeholder `falsepositives:` entries (`REPLACE_ME` and similar) are gone
  from the corpus, and `validate_rule` now flags any that reappear.

## [1.3.0] - 2026-07-29

Corpus 73 → 80 rules, and 12 → 13 tactic categories. The larger part of this
release is not the new rules: it is that several things this repo claimed
were either untrue or unmeasured, and are now one or the other.

### Fixed

- **The plugin did not import.** `mcp` 2.0.0, released 2026-07-28, removed
  `mcp.server.fastmcp`, which `server.py` imports. `requirements.txt` had no
  upper bound, so a fresh clone installed an SDK the entry-point could not
  load. Every recorded CI run was green because the last push predated the
  release by four days and nothing re-ran.
- **`convert_rule` applied no processing pipeline.** A Sigma rule is written
  against abstract logsource taxonomy; mapping it to a product's real event
  selection is a pipeline's job. Without one, a `process_creation` rule
  converted to a Splunk query that kept the field names and dropped the event
  selection — matching `Image` on any event carrying that field, with no
  `EventID=1`. 46 of the 73 rules were `product: windows`, so this was the
  common case. `config={"pipeline": "sysmon"}` now applies one, and an
  unknown or uninstalled pipeline is an error rather than a silent fallback.
- **`elasticsearch` was a working target that the tool denied having.** The
  loader accepted it; the advertised target list omitted it, so the
  unknown-target hint hid a target `DEMO.md` itself uses. The backend
  registry is now a data table, so the two cannot disagree again.
- **`wrg-sigma://coverage/mitre-attack-matrix` did not exist.** It was listed
  under Resources in the README and referenced by the gap-analyzer skill's
  description, but nothing registered it — a client following the README hit
  an unresolvable URI.

### Added

- `wrg-sigma://coverage/mitre-attack-matrix`, implemented: technique-by-tactic
  rollup, per-technique rule counts, observed/template split, and any rule
  contributing no coverage. Computed from the corpus at read time so it
  cannot go stale. It does not vendor the ATT&CK matrix and says so — it is
  the "what we have" half, not a gap analysis.
- OpenSearch conversion targets (`opensearch` Lucene, `opensearch-ppl` PPL).
- Support for `mcp` 1.x and 2.x through an import shim, with CI running the
  suite against both majors.
- Docker image build in CI plus `scripts/mcp_stdio_smoke.py`, which speaks
  real JSON-RPC to the server over stdio and requires it to announce the
  tools and resources the plugin promises. The Dockerfile had never been
  built by anything.
- Coverage measurement in CI against an 80% floor. It had been documented as
  impossible here (pysigma's YAML loader corrupts under coverage.py's C
  tracer, 94/287 false failures in 2026-07); re-measured on Python 3.12's
  `sys.monitoring` backend it is 319/319 clean at 87%.
- `CONTRIBUTING.md`, setting out the sourcing bar for rules claiming
  real-world observation — attribution, platform and manifestation each
  matched against the cited source — derived from three upstream SigmaHQ
  submissions that closed without merging.
- Two correlation templates covering the types the corpus never used: password
  spraying via `value_count` (T1110.003) and a ransomware execution chain via
  `temporal` (T1490 + T1486). All 8 prior correlation rules were
  `event_count`. `temporal_ordered` is deliberately absent — the Splunk
  backend does not support it.
- `privilege_escalation` tactic coverage (T1098.003, AWS IAM wildcard-admin
  policy creation via CloudTrail), the corpus's first rule in that tactic and
  its first `aws`/`cloudtrail` logsource. The rule existed unpublished and is
  published here.
- Weekly scheduled test run, so a break originating outside the repo can hide
  for at most a week rather than indefinitely.

### Changed

- Every dependency carries an upper bound at the next major. An unbounded
  `>=` is satisfied by every future release, so Dependabot proposes nothing
  and a breaking major arrives silently — which is exactly how the mcp 2.0.0
  break happened.
- README marketplace claims re-counted: 0 of 2283 community plugins mention
  sigma (the niche claim holds), but 315 are security-themed, against the
  "1 generic security plugin" the README had asserted since May. The
  submission route is now named correctly — a form, not a pull request.

## [1.2.1] - 2026-07-23

Wording only — no detection rule, tool logic or schema changed. Eleven places in
published content named an **internal** corpus that is not part of this
repository. (The removed term is deliberately not reprinted here: this repo
scans its own published content for exactly that name, and quoting it in the
changelog would reintroduce what the release removes.)

### Changed

- Three of them claimed provenance from a private asset a reader cannot inspect
  or verify — the plugin marketplace description, the `canonical-patterns`
  index, and the description of the `wrg-sigma://patterns/canonical-5` MCP
  resource. They now describe what is actually published: a 73-rule corpus
  across 12 MITRE ATT&CK tactics.
- The other eight used that internal name where they meant *this* corpus — the
  73 published rules — in a validation message, a skill instruction, two
  docstrings, a code comment, a test docstring and the pattern index. They now
  say "this corpus" / "the published corpus", which is both accurate and
  unambiguous to a reader outside the project.
- `migrate_sigma_corpus.py`'s truncation warning pointed readers at a full
  source that is not published. It now states plainly that the untruncated rule
  is not published.

## [1.2.0] - 2026-07-23

Corpus grew from 68 to 73 rules (net +5) alongside a public MCP-server
integration, an honesty relabel of synthetic rules, a correlation-rule
migration for the 8 rules still on the deprecated pipe-aggregation syntax,
and a YAML alias-bomb hardening pass on `validate_rule`.

### Added

- Photo ZIP campaign Node.js Run-key persistence rule (count 68 to 69):
  real-incident-grounded detection for registry Run-key persistence.
- Four rules via corpus sync (69 to 73): Jellyfin CVE-2026-35033 FFmpeg
  argument-injection LFI (real observed) plus three MCP database-server
  SQL-abuse templates (local-file-read, SSRF-to-metadata, read-only
  write-bypass).
- MCP server wired into the plugin (.mcp.json) with naming, version and
  rule-count consistency plus a pytest CI gate.
- `deprecated_pipe_condition` linter in `validate_rule`: flags
  `condition: X | count() by Y > N in Zm` (schema-valid but rejected by every
  pySigma backend at convert time). (#44)
- Sigma correlation-rule support in `convert_rule` / `validate_rule` via
  `SigmaCollection` — base-rule + correlation-rule two-document pairs now parse
  and convert; single-document rules unchanged. (#44)
- `--regenerate-index` in `scripts/migrate_sigma_corpus.py`: rebuilds
  `INDEX.json` by scanning the rule files on disk,
  with `tests/test_index_consistency.py` asserting a regenerate-vs-committed
  snapshot diff so index drift cannot re-accumulate silently. (#42)
- `test_module_count` as a second self-stamped README metric alongside
  `sigma_rule_count`, closing the doc-drift class that the existing stamp
  marker did not cover.
- `.gitignore` — this repository previously had none, leaving `__pycache__/`,
  `.coverage` and `.pytest_cache/` untracked-but-not-ignored.

### Changed

- Relabeled three synthetic rules from observed_ to template_: these are
  internal-adversarial-derived scenarios, not real-world-observed incidents,
  so the template_ prefix and wrg.template tag remove the prior over-claim.
- README: added the persistence tactic (12th ATT&CK category) and corrected
  the title to "Claude Code Plugin" (a third-party plugin, not an Anthropic
  product).
- Migrated the 8 remaining rules using the deprecated pipe-aggregation
  condition to correlation-rule syntax (a base document plus an `event_count`
  correlation document; original `id`/`title`/`references`/`tags` preserved so
  id-based consumers do not break). Splunk convert verified per rule; Elastic
  correctly reports it does not support correlation rules. (#44)
- `convert_rule`: a non-empty `config` argument was accepted and echoed back in
  `config_used` but never applied to backend construction. It now raises a
  warning instead of silently pretending the config took effect.
- `draft_rule` now emits YAML through `yaml.safe_dump` instead of a
  hand-rolled emitter. The hand-rolled version only quoted problem characters
  in top-level scalars, so a `references` entry containing `:` silently
  re-parsed as a one-key mapping rather than a string. (#42)

### Fixed

- `draft_rule`: 80-char title truncation cut mid-word with no ellipsis when the
  description had no period (silent data loss). (#44)
- `validate_rule`: a non-string `id` field skipped the schema check entirely;
  now flagged with a distinct error. (#44)
- `INDEX.json` drift: regenerated from disk (`total_rules` 68 to 73). The
  `persistence` tactic — the 12th ATT&CK category — was completely unindexed,
  3 stale `observed_` to `template_` renames were still listed under their old
  names, and 5 new rules were missing. The three stale rule-count siblings
  (`plugin.json`, `resources/canonical-patterns/INDEX.md`, `DEMO.md`) were
  corrected in the same pass. (#42)
- `canonical_patterns_resource`: `register_canonical_pattern_resources()` was
  fully implemented and covered by 12 tests, but `server.py` never called it —
  so the resource URI that `canonical-patterns/INDEX.md` documented as a
  working feature was unreachable from any real MCP client. Now wired into
  `server.py`, with a test that imports the real server module and asserts the
  resource and template are registered. (#42)
- `validate_rule`: a multi-document YAML file no longer forces `valid=False`
  when the first document is otherwise clean (fixed on the separate
  `_pysigma_validate` path as well, which re-parses the raw multi-doc text
  independently). (#42)
- `validate_rule`: the UUID regex now accepts v6/v7/v8 (RFC 9562) and the nil
  UUID, which removed the need for the `lockbit_btc` schema-quality allowlist
  entry. (#42)
- Rule references corrected across six `observed_*` rules — real sources and
  accurate MITRE ATT&CK attribution replacing the prior placeholders. (#33)
- Doc drift: README claimed "8 Python test modules" against an actual 10. That
  metric is now self-stamped and has since auto-tracked to 11 on its own.
- `DEMO.md` no longer carries a hard-coded suite pass count. The hand-corrected
  286 to 287 fix rotted again within this same release cycle (actual: 302), so
  the line now points at the CI workflow instead. The count cannot be
  self-stamped the way the rule and module counts are — deriving it requires
  invoking pytest, and `readme_stamp.py` is deliberately stdlib-only.

### Security

- `validate_rule` YAML denial-of-service: the byte-size cap alone does not stop
  an alias bomb (billion-laughs). PyYAML resolves aliases to shared object
  references, so parsing itself stays fast at any nesting depth and the
  exponential blowup instead hits downstream code that walks the parsed graph
  without reference-awareness. Anchor/alias syntax is now rejected outright via
  a PyYAML composer event hook (not a regex) — Sigma rules have no legitimate
  use for `&anchor`/`*alias`. `RecursionError` is handled for deep but
  alias-free nesting, and the byte-size cap is retained as a separate guard
  against plain oversized input. (#42)
- Internal tracking identifiers and workflow metadata were removed
  from public content, and a regression test now blocks them from reaching the
  public surface. (#37, #38, #43)

### Known limitations

- `coverage run -m pytest` produces **false** failures on this repository — 94
  of 287 when the effect was characterised on Python 3.12, matching CI. Root
  cause is upstream: pysigma's
  `SigmaYAMLLoader(yaml.CSafeLoader)` — a C-extension YAML loader subclass in
  the dependency, not in this repo's code — breaks specifically under
  coverage.py's tracer (reproduces with `core=ctrace` forced, does not
  reproduce under a bare no-op `sys.settrace`; `branch=True` additionally
  hangs). CI therefore stays on plain `pytest` deliberately; wiring in
  `coverage run` as-is would make CI red for reasons unrelated to code quality.

### Maintenance

- ci(deps): `actions/checkout` 6.0.3 -> 7.0.1 (#28, #46); `actions/setup-python`
  6.2.0 -> 7.0.0 (#27, #49); `github/codeql-action` 4.36.2 -> 4.37.3
  (#39, #40, #41, #47, #48, #50); `pysigma` `>=1.3.3` -> `>=1.4.0` (#34);
  `mcp` `>=1.2.0` -> `>=1.28.1` (#29, #36); plus a
  `pysigma-backend-elasticsearch` requirement bump (#35).


## [1.1.1] - 2026-06-10

Corpus rule-file count unchanged at **68** — no detection rules added or
removed. Tag/metadata refreshes on existing rules, repository-hygiene
removals of internal-only docs, plus CI security and dependency maintenance.

### Changed

- **`wrg.observed` tag added to 4 `observed_*` rules** — token type-confusion,
  audit-log-gap, scanner-crash defense-evasion, and a GitHub Actions base64
  payload rule now carry the consistent `wrg.observed` tag. Tag/metadata only;
  the detection logic is unchanged. (`f245f46`, #12)
- **Rule-description + INDEX context refresh** — refreshed the human-readable
  descriptions on seven existing `observed_*` rules and the README/index
  context for accuracy. No `detection:` / `logsource:` changes. (`dbb70a6`, #22)

### Removed

- Removed internal-only draft and self-audit documents (`.claude-plugin/`
  audit notes and `PR-DRAFT.md`) from the public corpus and corrected the
  documented marketplace status. Detection content untouched. (`5c96c1e`, #21)

### Added

- `SECURITY.md` — private vulnerability disclosure via GitHub Security
  Advisories. (`7e5c26c`, #19)
- `dependabot.yml` — dependency monitoring (GitHub Actions + pip). (`cc8835c`)

### Maintenance

- ci(security): pinned `codeql-action` / `checkout` workflow refs to commit
  SHAs. (`1489f7c`, #20)
- ci(deps): `pysigma` `>=0.10` -> `>=1.3.3` (#17); `pyyaml` `>=6.0` -> `>=6.0.3`
  (#15); `actions/checkout` 4.3.1 -> 6.0.3 (#13); `github/codeql-action` 3 -> 4
  (#14); plus pysigma Splunk / Elasticsearch backend requirement bumps
  (#18, #16).

## [1.1.0] - 2026-06-02

Twelve commits past `v1.0.0`. The published corpus grew from 61 to 68 rule
files (6 detection rules plus the Gogs rebase-RCE rule), and the index field was
resynced to match. Disk rule-file count, `INDEX.json` `total_rules`, and the
README `sigma_rule_count` self-stamp are all in sync at **68**.

### Added

- **6 detection rules** synced to the public corpus, raising the
  rule-file count 61 → 67. (`3b2b6c2`, #4)
- **Gogs rebase-RCE rule** — `observed` detection for the authenticated
  argument-injection RCE (CWE-88, CVSSv4 9.4) in which a malicious `--exec`
  base-branch name is injected into the `git rebase` that Gogs runs; mapped to
  T1059 with a zero-false-positive `ParentImage|endswith: '/gogs'` scope. Brings
  the rule-file count to 68. (`184918f`, #8)
- **Gogs companion detection note** documenting the shell-intermediary coverage
  limitation (`gogs → sh → git` breaks the gogs-parent scope), for accuracy
  alongside the merged rule. (`05ca757`, #9)

### Fixed

- **`INDEX.json` `total_rules` resync 62 → 68** — the index field had gone
  stale while the on-disk corpus advanced; six previously unindexed rules were
  added across all three index dimensions (categories / detection type /
  target platform). This is an index-*field* resync, not new detection logic.
  (`7962f1e`, #10)
- **Missing environment filters** — 3 published rules received environment
  filters they were missing. (`b17f8af`, #1)
- **Template environment filters** — 4 `template_*` rules received SCCM +
  RDP environment filters. (`16e9b1f`, #3)
- **`draft_rule` control-character collapse** — collapse control characters in
  YAML emit and correct the linter return type. (`54612d6`, #7)

### Maintenance

- README self-stamp — auto-sync `sigma_rule_count` via a free GitHub Actions
  workflow (`readme-stamp.yml`). (`a61c0fc`, #6)
- SHA-pin all GitHub Actions to commit SHAs (supply-chain hardening).
  (`1f07570`, #5)
- CodeQL static-analysis workflow (security-extended, Python). (`b6f78ef`)
- `FUNDING.yml` — Detection Frontier subscribe plus future sponsor channels.
  (`db6a02e`)
- README — Detection Frontier subscribe CTA and star nudge. (`67519ff`)

[1.1.0]: https://github.com/WRG-11/wrg-sigma-rules/compare/v1.0.0...v1.1.0
[1.1.1]: https://github.com/WRG-11/wrg-sigma-rules/compare/v1.1.0...v1.1.1
[1.2.0]: https://github.com/WRG-11/wrg-sigma-rules/compare/v1.1.1...v1.2.0
[1.2.1]: https://github.com/WRG-11/wrg-sigma-rules/compare/v1.2.0...v1.2.1
[1.3.0]: https://github.com/WRG-11/wrg-sigma-rules/compare/v1.2.1...v1.3.0
[1.4.0]: https://github.com/WRG-11/wrg-sigma-rules/compare/v1.3.0...v1.4.0
[1.5.0]: https://github.com/WRG-11/wrg-sigma-rules/compare/v1.4.0...v1.5.0
[1.6.0]: https://github.com/WRG-11/wrg-sigma-rules/compare/v1.5.0...v1.6.0
[Unreleased]: https://github.com/WRG-11/wrg-sigma-rules/compare/v2.1.0...HEAD
[2.1.0]: https://github.com/WRG-11/wrg-sigma-rules/compare/v2.0.0...v2.1.0
[2.0.0]: https://github.com/WRG-11/wrg-sigma-rules/compare/v1.11.0...v2.0.0
[1.11.0]: https://github.com/WRG-11/wrg-sigma-rules/compare/v1.10.1...v1.11.0
[1.7.0]: https://github.com/WRG-11/wrg-sigma-rules/compare/v1.6.0...v1.7.0
