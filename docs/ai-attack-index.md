# Attacks on AI applications

For people who run or test chat applications, model servers, agents and MCP servers. The 127 Sigma rules here about such software are sorted by attack. The third column leads to the code side: exercises and Semgrep rules in [mcp-objauthz-lab](https://github.com/WRG-11/mcp-objauthz-lab), a vulnerable MCP server to practise on.

| Attack | Sigma rules | Exercise and code rules | What is missing |
|---|---|---|---|
| [Prompt injection and jailbreaks](#prompt-injection-and-jailbreaks) | 6 | none | No rule finds injected text in general. Each one knows a product or one published wording. |
| [Instructions hidden in a tool description](#instructions-hidden-in-a-tool-description) | 0 | none | No rule. The description is sent inside the protocol and rarely reaches a log. |
| [Poisoned agent settings, skills and packages](#poisoned-agent-settings-skills-and-packages) | 8 | none | The rules know these cases. A new malicious skill or package that behaves differently is missed. |
| [Poisoned training data, memory or search index](#poisoned-training-data-memory-or-search-index) | 0 | none | No rule. |
| [Agent or sandbox leaves its limits](#agent-or-sandbox-leaves-its-limits) | 15 | none | Each rule knows one bypass of one product. No rule compares what an agent did with what it was allowed to do. |
| [Server that asks nobody who they are](#server-that-asks-nobody-who-they-are) | 11 | [S16](https://github.com/WRG-11/mcp-objauthz-lab/blob/main/challenges/s16.md), [code rules](https://github.com/WRG-11/mcp-objauthz-lab/blob/main/docs/detection-map.md) | A web log does not show whether a login was required, so a permitted call can match too. |
| [Missing permission, owner or tenant check](#missing-permission-owner-or-tenant-check) | 20 | [S1](https://github.com/WRG-11/mcp-objauthz-lab/blob/main/challenges/s1.md), [S2](https://github.com/WRG-11/mcp-objauthz-lab/blob/main/challenges/s2.md), [S3](https://github.com/WRG-11/mcp-objauthz-lab/blob/main/challenges/s3.md), [S5](https://github.com/WRG-11/mcp-objauthz-lab/blob/main/challenges/s5.md), [S7](https://github.com/WRG-11/mcp-objauthz-lab/blob/main/challenges/s7.md), [S14](https://github.com/WRG-11/mcp-objauthz-lab/blob/main/challenges/s14.md), [code rules](https://github.com/WRG-11/mcp-objauthz-lab/blob/main/docs/detection-map.md) | A web log does not name the owner of a record. A rule that reads one cannot tell a permitted request from an attack. |
| [Identity or token accepted without proof](#identity-or-token-accepted-without-proof) | 6 | [S10](https://github.com/WRG-11/mcp-objauthz-lab/blob/main/challenges/s10.md), [S17](https://github.com/WRG-11/mcp-objauthz-lab/blob/main/challenges/s17.md), [S18](https://github.com/WRG-11/mcp-objauthz-lab/blob/main/challenges/s18.md), [code rules](https://github.com/WRG-11/mcp-objauthz-lab/blob/main/docs/detection-map.md) | A token that was issued for another service looks like any other token in a web log. |
| [Secrets and model weights that leave the server](#secrets-and-model-weights-that-leave-the-server) | 5 | [S15](https://github.com/WRG-11/mcp-objauthz-lab/blob/main/challenges/s15.md), [code rules](https://github.com/WRG-11/mcp-objauthz-lab/blob/main/docs/detection-map.md) | Web logs hold the address and not the answer, so they do not show whether a secret was in it. |
| [Stolen API key used to run models](#stolen-api-key-used-to-run-models) | 0 | none | No rule. It needs usage records of the model provider. |
| [Code or query injection in an AI application](#code-or-query-injection-in-an-ai-application) | 13 | [code rules](https://github.com/WRG-11/mcp-objauthz-lab/blob/main/docs/detection-map.md) | One rule looks at what a server process starts after a break-in. It covers Langflow, LiteLLM and n8n. |
| [Unsafe model, adapter or update file](#unsafe-model-adapter-or-update-file) | 8 | none | No rule reads the content of a model file. The rules see a request, a start option or a written file. |
| [File read or written outside its folder](#file-read-or-written-outside-its-folder) | 11 | [code rules](https://github.com/WRG-11/mcp-objauthz-lab/blob/main/docs/detection-map.md) | A path sent in a request body is missing from an ordinary web log. |
| [Request forgery through the server (SSRF)](#request-forgery-through-the-server-ssrf) | 11 | [code rules](https://github.com/WRG-11/mcp-objauthz-lab/blob/main/docs/detection-map.md) | The chosen address is often in the request body. The outgoing connection is the better place to look. |
| [Script in the chat interface](#script-in-the-chat-interface) | 5 | none | The script runs in the browser. The server sees only the stored content or the page request. |
| [Denial of service](#denial-of-service) | 8 | none | No rule covers a caller who runs up cost with many ordinary requests. |

## How far the rules were tried

A test in this repository checks that a rule matches its sample event. That shows that the rule does what it says. It does not show that the product writes such a line, or that the rule was tried on a real attack. The samples rest on:

| Basis of the sample | Rules |
|---|---|
| recorded log | 0 |
| log example in the source | 0 |
| origin not recorded | 95 |
| written by hand | 28 |
| no sample | 4 |

A rule can be about a flaw that nobody has been seen using. Its description says which one it is, and its `falsepositives:` block says what else can match.

See also [rules by product](rules-by-product.md) and the [MITRE ATLAS mapping](atlas-mapping.md).

`python scripts/ai_attack_table.py` writes this page from `scripts/ai_attacks.yml`; do not edit it.

## Prompt injection and jailbreaks

Text from a user, a web page or a log steers the model.

| Rule | Log source | Basis of the sample |
|---|---|---|
| [Dataset-card pretext jailbreak frame in an LLM gateway prompt -- T1027](../resources/examples/stealth/observed_pliny_dataset_card_pretext_jailbreak_t1027.yml) | llm\_gateway / application / prompt\_log | origin not recorded |
| [Kong Konnect MCP server -- T1190 analytics-metadata indirect prompt injection + path manipulation](../resources/examples/initial_access/observed_kong_konnect_mcp_indirect_prompt_injection_t1190.yml) | webserver | written by hand |
| [Langroid SQLChatAgent -- T1059 LLM-generated SQL COPY-FROM-PROGRAM RCE via prompt injection](../resources/examples/execution/observed_langroid_sqlchatagent_llm_rce_t1059.yml) | database / application | origin not recorded |
| [mcp-server-kubernetes -- T1557 log-planted instruction redirects kubectl\_generic to exfiltrate the bearer token](../resources/examples/credential_access/observed_mcp_kubernetes_log_injection_token_exfil_t1557.yml) | linux / process\_creation | origin not recorded |
| [Open WebUI chat listener -- T1059 non-same-origin postMessage triggers submitPrompt() in victim session](../resources/examples/execution/observed_open_webui_cross_origin_postmessage_prompt_injection_t1059.yml) | webserver | origin not recorded |
| [pgAdmin 4 AI Assistant -- T1059 multi-statement READ ONLY transaction bypass](../resources/examples/execution/observed_pgadmin_ai_assistant_readonly_bypass_t1059.yml) | postgresql / application | origin not recorded |

## Instructions hidden in a tool description

An MCP server describes its tool with text that is meant for the model.

No rule. The description is sent inside the protocol and rarely reaches a log.

## Poisoned agent settings, skills and packages

A repository, skill, model folder or package brings a file that the agent loads or runs.

| Rule | Log source | Basis of the sample |
|---|---|---|
| [Claude Code Action -- T1195.002 malicious .mcp.json from PR head branch RCE](../resources/examples/initial_access/observed_claude_code_action_mcp_json_pr_rce_t1195_002.yml) | github / application | origin not recorded |
| [Claude Code worktree ".git" naming -- T1546.004 sandbox-escaping shell config overwrite](../resources/examples/persistence/observed_claude_code_worktree_git_confusion_t1546_004.yml) | macos / process\_creation | origin not recorded |
| [ClawHavoc Claude Code Skills malicious skill execution -- T1195.002 Nx campaign 4th vector (Docker 2026-05 horror-stories Issue 1)](../resources/examples/initial_access/observed_clawhavoc_claude_skills_t1195_002.yml) | windows / process\_creation | origin not recorded |
| [cook.pth Written Into A Python Library Directory](../resources/examples/persistence/observed_litellm_cook_pth_in_site_packages_t1546.yml) | linux / file\_event | origin not recorded |
| [LM Studio Writes An MCP Bridge Configuration](../resources/examples/persistence/observed_lmstudio_writes_mcp_bridge_config_t1546.yml) | file\_event | origin not recorded |
| [Miasma npm worm -- T1546 AI-assisted IDE config poisoning (Claude Code/Cursor/Gemini/VS Code)](../resources/examples/persistence/observed_miasma_ai_ide_config_poisoning_t1546.yml) | windows / file\_event | origin not recorded |
| [Microsoft APM -- T1195.002 symlinked prompt/agent file dereferenced into deploy directories](../resources/examples/initial_access/observed_microsoft_apm_symlink_dereference_deploy_t1195_002.yml) | linux / process\_creation | origin not recorded |
| [PraisonAI Claude GitHub Action -- T1059.004 unquoted PR branch name command injection](../resources/examples/execution/observed_praisonai_claude_gha_branch_injection_t1059_004.yml) | linux / process\_creation | origin not recorded |

## Poisoned training data, memory or search index

Stored content changes later answers of the model.

No rule.

## Agent or sandbox leaves its limits

The agent, its tool or the code it runs gets past a sandbox, an allowlist or a read-only mode.

| Rule | Log source | Basis of the sample |
|---|---|---|
| [AWS API MCP Server -- T1685 a failed load at startup silently disables the per-request security-policy gate for the process lifetime](../resources/examples/defense_impairment/observed_aws_api_mcp_server_policy_load_failure_silent_bypass_t1685.yml) | application | written by hand |
| [AWS Bedrock AgentCore install\_packages -- T1059 unescaped extras group smuggles shell metacharacters into a pip install command](../resources/examples/execution/observed_bedrock_agentcore_install_packages_extras_metachar_injection_t1059.yml) | application | written by hand |
| [Claude Code /copy -- T1552 predictable-path symlink pre-creation local disclosure/overwrite](../resources/examples/credential_access/observed_claude_code_copy_tmp_symlink_t1552.yml) | linux / process\_creation | origin not recorded |
| [FastGPT code sandbox -- T1059.007 block-comment regex bypass on dynamic import() reaches child\_process](../resources/examples/execution/observed_fastgpt_sandbox_regex_bypass_import_t1059_007.yml) | webserver | written by hand |
| [Flowise custom-function sandbox -- T1552 $vars is pre-populated with every workspace secret regardless of the caller's variables:view permission](../resources/examples/credential_access/observed_flowise_vars_injection_bypasses_permission_t1552.yml) | application | written by hand |
| [Flowise executeJavaScriptCode -- T1611 caller-supplied nodeVMOptions spread overrides the sandbox's require allowlist](../resources/examples/privilege_escalation/observed_flowise_nodevm_options_spread_sandbox_escape_t1611.yml) | application | written by hand |
| [Flowise MCP launcher -- T1685 npm\_config\_yes environment variable reproduces the --yes flag the patched blocklist only checks by name](../resources/examples/defense_impairment/observed_flowise_mcp_npm_config_yes_env_bypass_t1685.yml) | application | written by hand |
| [Flowise Python code validator -- T1027 mathematical bold Unicode homoglyphs slip past an ASCII-only word-boundary blacklist](../resources/examples/stealth/observed_flowise_python_validator_unicode_homoglyph_bypass_t1027.yml) | application | written by hand |
| [Flyto2 Core workflow engine -- T1552 ${env.VAR} interpolation reads any host secret the env.get denylist was meant to block](../resources/examples/credential_access/observed_flyto2_env_interpolation_denylist_bypass_t1552.yml) | webserver | written by hand |
| [GitHub Copilot fetchPage -- T1005 file:// URI workspace-boundary bypass + JSON-schema exfiltration](../resources/examples/collection/observed_github_copilot_fetchpage_file_uri_exfil_t1005.yml) | windows / file\_access | origin not recorded |
| [MaxKB code sandbox -- T1036 frame-introspected UUID forges tool-execution result via fd 1](../resources/examples/stealth/observed_maxkb_frame_introspection_result_spoofing_t1036.yml) | python / application | written by hand |
| [MaxKB code sandbox -- T1685 sendto()+MSG\_FASTOPEN bypasses LD\_PRELOAD connect() hook](../resources/examples/defense_impairment/observed_maxkb_sendto_fastopen_sandbox_bypass_t1685.yml) | linux / network\_connection | origin not recorded |
| [MCP DB-Server SQL Abuse -- Read-Only Bypass / File Write via DuckDB COPY TO (T1565)](../resources/examples/impact/template_t1565_mcp_db_sql_readonly_write_bypass.yml) | mcp\_db\_server / application | no sample |
| [SOCKS5 hostname null-byte egress (backslash-escape extension) -- T1041 Claude Code v2.0.24-v2.1.89 bypass (extension of observed\_socks5\_null\_byte\_egress\_t1041)](../resources/examples/exfiltration/observed_socks5_null_byte_egress_t1041_extension.yml) | zeek / proxy | origin not recorded |
| [SOCKS5 hostname null-byte egress -- T1041 Claude Code v2.0.24-v2.1.89 bypass (Anthropic silent fix v2.1.90)](../resources/examples/exfiltration/observed_socks5_null_byte_egress_t1041.yml) | zeek / proxy | origin not recorded |

## Server that asks nobody who they are

An MCP server, model server or its admin address answers without a login. For a scanner, our [nuclei template](https://github.com/projectdiscovery/nuclei-templates/blob/main/http/cves/2026/CVE-2026-26190.yaml) checks the vector database Milvus for CVE-2026-26190.

| Rule | Log source | Basis of the sample |
|---|---|---|
| [AgenticMail MCP HTTP mode -- T1190 unauthenticated /mcp exposes master-key tools](../resources/examples/initial_access/observed_agenticmail_mcp_http_unauth_masterkey_tools_t1190.yml) | webserver | origin not recorded |
| [Code Runner MCP Server -- T1059 unauthenticated run-code tool executes arbitrary source](../resources/examples/execution/observed_code_runner_mcp_unauth_run_code_t1059.yml) | webserver | origin not recorded |
| [GitLab MCP Server -- T1190 no-host-bind unauthenticated PAT-backed mutation endpoint](../resources/examples/initial_access/observed_gitlab_mcp_server_unauth_pat_abuse_t1190.yml) | webserver | origin not recorded |
| [Langflow Code Check Called By A Client That Is Not A Browser](../resources/examples/initial_access/observed_langflow_validate_code_from_script_client_t1190.yml) | webserver | written by hand |
| [Langflow Public Flow Built From A Definition Sent By A Script](../resources/examples/initial_access/observed_langflow_public_build_with_flow_definition_t1190.yml) | webserver | written by hand |
| [Marimo Terminal Socket Opened By A Client That Is Not A Browser](../resources/examples/initial_access/observed_marimo_terminal_socket_from_script_client_t1190.yml) | webserver | written by hand |
| [mcp-pinot -- T1190 unauthenticated 0.0.0.0 bind confused-deputy Pinot cluster access](../resources/examples/initial_access/observed_mcp_pinot_unauth_confused_deputy_t1190.yml) | webserver | origin not recorded |
| [mem0 config API -- T1552 unauthenticated plaintext API-key disclosure + Ollama-URL SSRF](../resources/examples/credential_access/observed_mem0_unauth_config_apikey_ssrf_t1552.yml) | webserver | origin not recorded |
| [Network-AI MCP SSE server -- T1190 empty-default-secret always-authorized bypass](../resources/examples/initial_access/observed_network_ai_empty_default_secret_t1190.yml) | webserver | origin not recorded |
| [Ruflo MCP bridge -- T1190 unauthenticated tools/call to terminal\_execute](../resources/examples/initial_access/observed_ruflo_mcp_bridge_unauth_terminal_execute_t1190.yml) | webserver | origin not recorded |
| [Windows-MCP -- T1059.001 wildcard-CORS reachable PowerShell tool execution](../resources/examples/execution/observed_windows_mcp_wildcard_cors_powershell_t1059_001.yml) | windows / process\_creation | origin not recorded |

## Missing permission, owner or tenant check

The caller is known, and nobody asks whether the record or action is theirs.

| Rule | Log source | Basis of the sample |
|---|---|---|
| [Flowise chatflow delete -- T1485 either delete permission deletes either flow type, RBAC domains are not bound to resource type](../resources/examples/impact/observed_flowise_chatflow_delete_resource_type_confusion_t1485.yml) | webserver | written by hand |
| [Flowise files API -- T1485 a feature-flag gate with no permission check lets any API key list and delete other workspaces' files](../resources/examples/impact/observed_flowise_files_endpoint_missing_permission_check_t1485.yml) | webserver | written by hand |
| [Flowise OAuth2 credential routes -- T1552 three handlers look up credentials by id alone, two are whitelisted from auth entirely](../resources/examples/credential_access/observed_flowise_oauth2_credential_workspace_scoping_missing_t1552.yml) | webserver | written by hand |
| [Flowise organization billing -- T1548 attacker-supplied subscriptionId reaches another tenant's Stripe subscription](../resources/examples/privilege_escalation/observed_flowise_stripe_subscription_idor_t1548.yml) | webserver | written by hand |
| [Flowise prediction API -- T1565.001 overrideConfig spreads unchecked into flow execution context, enabling session hijack and chat-history injection](../resources/examples/impact/observed_flowise_overrideconfig_ungated_flow_context_injection_t1565_001.yml) | application | written by hand |
| [Flowise upsert-history -- T1005 a single unscoped GET returns every tenant's vector-store configuration in one response](../resources/examples/collection/observed_flowise_upsert_history_server_wide_disclosure_t1005.yml) | webserver | origin not recorded |
| [MCP Toolbox for Databases -- T1548 protocol-version downgrade scope-enforcement bypass](../resources/examples/privilege_escalation/observed_mcp_toolbox_protocol_downgrade_scope_bypass_t1548.yml) | webserver | origin not recorded |
| [Open WebUI -- T1548 caller-supplied url\_idx routes to an admin-disabled Ollama backend](../resources/examples/privilege_escalation/observed_open_webui_url_idx_backend_bypass_t1548.yml) | webserver | origin not recorded |
| [Open WebUI calendar event update -- T1565.001 unchecked destination calendar\_id moves events across owners](../resources/examples/impact/observed_open_webui_calendar_event_destination_bypass_t1565_001.yml) | webserver | origin not recorded |
| [Open WebUI chat completions -- T1005 image\_url resolved as a foreign file id, exfiltrated via LLM OCR](../resources/examples/collection/observed_open_webui_image_url_file_id_ocr_exfil_t1005.yml) | open\_webui / application | origin not recorded |
| [Open WebUI chat completions -- T1565.001 channel-prefixed chat\_id overwrites a message in a channel the caller cannot access](../resources/examples/impact/observed_open_webui_channel_message_cross_channel_overwrite_t1565_001.yml) | open\_webui / application | origin not recorded |
| [Open WebUI file upload -- T1005 metadata.knowledge\_id auto-links skip the write-access check](../resources/examples/collection/observed_open_webui_upload_knowledge_id_writeaccess_bypass_t1005.yml) | webserver | origin not recorded |
| [Open WebUI folders -- T1485 shared-write collaborator deletes owner's chat subtree](../resources/examples/impact/observed_open_webui_folder_delete_ownership_bypass_t1485.yml) | webserver | origin not recorded |
| [Open WebUI image edit -- T1548 verified-account-only gate skips the global switch and per-user permission](../resources/examples/privilege_escalation/observed_open_webui_image_edit_permission_check_missing_t1548.yml) | webserver | origin not recorded |
| [Open WebUI knowledge sync cleanup -- T1485 write-access-to-one-KB deletes files from another](../resources/examples/impact/observed_open_webui_sync_cleanup_cross_kb_delete_t1485.yml) | webserver | origin not recorded |
| [Open WebUI legacy chat completions -- T1548 client-supplied features flag bypasses the revoked image-generation permission](../resources/examples/privilege_escalation/observed_open_webui_chat_features_image_gen_permission_bypass_t1548.yml) | open\_webui / application | origin not recorded |
| [Open WebUI Milvus multitenancy -- T1190 unescaped collection name interpolated into a Milvus expression](../resources/examples/initial_access/observed_open_webui_milvus_collection_name_injection_t1190.yml) | webserver | origin not recorded |
| [Open WebUI shared chat -- T1005 self-shared file\_id grants access to a file the caller never owned](../resources/examples/collection/observed_open_webui_shared_chat_file_ownership_bypass_t1005.yml) | open\_webui / application | origin not recorded |
| [Open WebUI task endpoints -- T1548 arena wrapper access reaches a restricted underlying model via bypass\_filter](../resources/examples/privilege_escalation/observed_open_webui_arena_task_endpoint_submodel_bypass_t1548.yml) | webserver | origin not recorded |
| [SGLang Router HA Mesh Shutdown Requested](../resources/examples/impact/observed_sglang_router_ha_shutdown_t1489.yml) | webserver | origin not recorded |

## Identity or token accepted without proof

The server trusts a header, a token for another service or a session that has ended.

| Rule | Log source | Basis of the sample |
|---|---|---|
| [Flowise Custom MCP -- T1059 x-request-from header spoof unsandboxed RCE](../resources/examples/execution/observed_flowise_custom_mcp_header_spoof_rce_t1059.yml) | webserver | origin not recorded |
| [Open WebUI OAuth token exchange -- T1528 raw provider token accepted with no audience check](../resources/examples/credential_access/observed_open_webui_oauth_token_exchange_audience_confusion_t1528.yml) | webserver | origin not recorded |
| [Open WebUI realtime auth -- T1550 Redis-revoked JWT still authenticates Socket.IO and terminal WebSocket connections](../resources/examples/lateral_movement/observed_open_webui_realtime_revoked_jwt_accepted_t1550.yml) | open\_webui / application | origin not recorded |
| [Open WebUI signin -- T1087 bcrypt-only-on-match timing reveals registered email addresses](../resources/examples/discovery/observed_open_webui_signin_timing_account_enumeration_t1087.yml) | open\_webui / authentication | origin not recorded |
| [Open WebUI terminal proxy -- T1548 unsigned forwarded identity is spoofable via WebSocket session\_id query injection](../resources/examples/privilege_escalation/observed_open_webui_terminal_identity_spoofing_unsigned_forward_t1548.yml) | open\_webui / application | origin not recorded |
| [Template -- MCP OAuth Authorize Request With An Unlisted Redirect Address](../resources/examples/credential_access/template_t1528_mcp_oauth_authorize_unlisted_redirect.yml) | webserver | origin not recorded |

## Secrets and model weights that leave the server

An answer, redirect or transfer carries API keys, tokens or weights to somebody else.

| Rule | Log source | Basis of the sample |
|---|---|---|
| [Flowise OAuth2 credential refresh -- T1528 an unauthenticated, whitelisted endpoint returns the live access\_token in its response body](../resources/examples/credential_access/observed_flowise_oauth2_refresh_whitelisted_token_leak_t1528.yml) | webserver | written by hand |
| [Open WebUI tools API -- T1552 response-model field readmission leaks tool source + embedded credentials](../resources/examples/credential_access/observed_open_webui_tool_source_field_readmission_t1552.yml) | webserver | origin not recorded |
| [OpenClaw MCP -- T1567 operator custom headers forwarded across a cross-origin redirect](../resources/examples/exfiltration/observed_openclaw_mcp_header_redirect_leak_t1567.yml) | proxy | origin not recorded |
| [SGLang /server\_info -- T1552 admin-api-key-only config returns API keys and SSL keyfile paths](../resources/examples/credential_access/observed_sglang_server_info_credential_leak_t1552.yml) | webserver | origin not recorded |
| [SGLang NCCL weight broadcast -- T1041 no-API-key deployment lets a remote caller exfiltrate all model weights](../resources/examples/exfiltration/observed_sglang_nccl_weight_broadcast_exfil_t1041.yml) | webserver | origin not recorded |

## Stolen API key used to run models

Somebody spends another account's model quota.

No rule. It needs usage records of the model provider.

## Code or query injection in an AI application

A template, flow setting, form field or query part runs as code or SQL.

| Rule | Log source | Basis of the sample |
|---|---|---|
| [agno ClickHouse vector store -- T1059 unsafe f-string metadata SQL injection in delete\_by\_metadata](../resources/examples/execution/observed_agno_clickhouse_metadata_sqli_t1059.yml) | clickhouse / application | origin not recorded |
| [AutoGPT Platform -- T1059 Redis cache pickle deserialization RCE](../resources/examples/execution/observed_autogpt_redis_pickle_cache_poisoning_rce_t1059.yml) | linux / process\_creation | origin not recorded |
| [banks (LLM prompt templating) -- T1059 unsandboxed Jinja2 SSTI to RCE](../resources/examples/execution/observed_banks_prompt_jinja2_ssti_t1059.yml) | python / application | no sample |
| [Flowise CSVAgent -- T1059 an attacker-controlled data URI segment escapes a Python string literal and reaches Pyodide's js bridge](../resources/examples/execution/observed_flowise_csvagent_datauri_pyodide_bridge_rce_t1059.yml) | application | origin not recorded |
| [Flowise record-manager and memory nodes -- T1059 additionalConfig grants full TypeORM DataSource control, entities loads arbitrary JS](../resources/examples/execution/observed_flowise_typeorm_datasource_entities_rce_t1059.yml) | application | written by hand |
| [Flowise SQLite Record Manager -- T1059 additionalConfig spread overwrites the database path, planted content becomes a config-file RCE](../resources/examples/execution/observed_flowise_sqlite_recordmanager_database_path_override_rce_t1059.yml) | application | written by hand |
| [GPT-SoVITS webui -- T1059 Gradio textbox shell=True command injection](../resources/examples/execution/observed_gpt_sovits_webui_shell_injection_t1059.yml) | linux / process\_creation | origin not recorded |
| [Langflow, LiteLLM Or n8n Server Runs Reconnaissance Or A Download](../resources/examples/execution/observed_ai_app_server_shell_recon_or_download_t1059_004.yml) | linux / process\_creation | written by hand |
| [LiteLLM Key Lookup With Added SQL In The PostgreSQL Log](../resources/examples/initial_access/observed_litellm_key_lookup_carries_added_sql_t1190.yml) | postgresql / application | written by hand |
| [RAGFlow Canvas -- T1059 unsandboxed Jinja2 SSTI in citation prompt generator](../resources/examples/execution/observed_ragflow_canvas_jinja2_ssti_t1059.yml) | webserver | origin not recorded |
| [SGLang Dumper Configure Endpoint Called](../resources/examples/execution/observed_sglang_dumper_configure_eval_t1059.yml) | webserver | origin not recorded |
| [SGLang dumper subsystem -- T1059 optional debug port enables sandbox-escape RCE on inference requests](../resources/examples/execution/observed_sglang_dumper_subsystem_sandbox_escape_t1059.yml) | linux / process\_creation | origin not recorded |
| [SGLang expert-backup ZeroMQ PULL socket -- T1190 no-auth deserialization on a routable interface](../resources/examples/initial_access/observed_sglang_expert_backup_zeromq_pull_rce_t1190.yml) | linux / network\_connection | origin not recorded |

## Unsafe model, adapter or update file

Loading a model, adapter, image or update runs code or reads memory.

| Rule | Log source | Basis of the sample |
|---|---|---|
| [Ollama for Windows -- T1547.001 unsigned update + header-driven path traversal writes to Startup](../resources/examples/persistence/observed_ollama_windows_update_rce_startup_t1547_001.yml) | windows / file\_event | origin not recorded |
| [Ollama GGUF quantization -- T1005 heap out-of-bounds read exfiltrated via model push](../resources/examples/collection/observed_ollama_gguf_heap_overread_exfil_t1005.yml) | webserver | origin not recorded |
| [Ollama Server Writes A File Into Its Own Library Directory](../resources/examples/initial_access/observed_ollama_write_under_library_dir_t1190.yml) | linux / file\_event | origin not recorded |
| [SGLang LoRA adapter loader -- T1059 SafeUnpickler denylist bypass unauthenticated RCE](../resources/examples/execution/observed_sglang_lora_adapter_safeunpickler_bypass_rce_t1059.yml) | webserver | origin not recorded |
| [SGLang update\_weights\_from\_disk -- T1059 torch.load weights\_only=False fallback enables pickle RCE](../resources/examples/execution/observed_sglang_weights_from_disk_pickle_rce_t1059.yml) | webserver | origin not recorded |
| [stable-diffusion.cpp started with a pickle .ckpt model (CVE-2026-47748, CVE-2026-47749, CVE-2026-47750)](../resources/examples/execution/observed_stable_diffusion_cpp_ckpt_model_load_t1059.yml) | linux / process\_creation | origin not recorded |
| [vLLM activation function loading -- T1195.002 assert-based security check disabled by python -O](../resources/examples/initial_access/observed_vllm_assert_security_check_optimized_mode_rce_t1195_002.yml) | linux / process\_creation | origin not recorded |
| [vLLM Process Starts Ghostscript](../resources/examples/initial_access/observed_vllm_image_decoder_spawns_ghostscript_t1190.yml) | linux / process\_creation | origin not recorded |

## File read or written outside its folder

A path, project name or SQL function reaches a file it should not.

| Rule | Log source | Basis of the sample |
|---|---|---|
| [Diffusers Sharded-Checkpoint weight\_map Path Traversal Arbitrary File Read -- CVE-2026-65920 (T1005)](../resources/examples/collection/observed_diffusers_weight_map_path_traversal_t1005.yml) | file\_access | origin not recorded |
| [F5-TTS finetune -- T1005 project\_name os.path.join absolute-path base-dir bypass](../resources/examples/collection/observed_f5_tts_finetune_project_name_traversal_t1005.yml) | webserver | origin not recorded |
| [Flyto2 Core image.download -- T1105 attacker-hosted bytes land outside the sandbox because the path check's base is caller-controlled](../resources/examples/command_and_control/observed_flyto2_image_download_arbitrary_file_write_t1105.yml) | webserver | written by hand |
| [Gradio FileExplorer -- T1005 os.path.join root\_dir prefix discard path traversal](../resources/examples/collection/observed_gradio_fileexplorer_path_traversal_t1005.yml) | webserver | origin not recorded |
| [MCP DB-Server SQL Abuse -- Local File Read via DuckDB read\_text/read\_blob to Sensitive Path (T1005)](../resources/examples/credential_access/template_t1005_mcp_db_sql_lfi_local_file_read.yml) | mcp\_db\_server / application | no sample |
| [NLTK FramenetCorpusReader -- T1005 caller-supplied frame name reaches builtin open(), same pathsec-bypass class as NKJPCorpusReader](../resources/examples/collection/observed_nltk_framenet_corpus_reader_path_traversal_t1005.yml) | application | origin not recorded |
| [NLTK NKJPCorpusReader -- T1005 builtin open() bypasses the pathsec sandbox even under ENFORCE mode](../resources/examples/collection/observed_nltk_nkjp_corpus_reader_path_traversal_t1005.yml) | application | origin not recorded |
| [NVIDIA Triton Inference Server MLflow plugin -- T1005 model-name path traversal escapes model repository](../resources/examples/collection/observed_nvidia_triton_mlflow_model_name_traversal_t1005.yml) | linux / process\_creation | origin not recorded |
| [Open WebUI cache file serving -- T1005 startswith containment check without trailing separator](../resources/examples/collection/observed_open_webui_cache_serve_prefix_traversal_t1005.yml) | webserver | origin not recorded |
| [Open WebUI terminal proxy -- T1027 9x percent-encoding survives an 8-round decode cap and reaches a traversal path](../resources/examples/stealth/observed_open_webui_terminal_proxy_9x_encoding_traversal_bypass_t1027.yml) | webserver | origin not recorded |
| [WhatsApp MCP bridge -- T1005 unauthenticated media\_path traversal file read](../resources/examples/collection/observed_whatsapp_mcp_bridge_path_traversal_t1005.yml) | webserver | origin not recorded |

## Request forgery through the server (SSRF)

The server fetches an address that the caller chose, such as a cloud metadata service.

| Rule | Log source | Basis of the sample |
|---|---|---|
| [Flowise httpSecurity -- T1190 an ipaddr.js kind() mismatch skips every IPv4 deny-list CIDR check for IPv4-mapped IPv6 addresses](../resources/examples/initial_access/observed_flowise_ipv4_mapped_ipv6_ssrf_bypass_t1190.yml) | linux / network\_connection | origin not recorded |
| [Flyto2 Core guarded HTTP modules -- T1190 SSRF guard validates only the initial URL, aiohttp follows the 302 into internal space](../resources/examples/initial_access/observed_flyto2_http_redirect_ssrf_revalidation_gap_t1190.yml) | linux / network\_connection | origin not recorded |
| [Flyto2 Core sibling modules -- T1190 numerous HTTP-emitting modules carry an inert SSRF metadata tag and call no guard at all](../resources/examples/initial_access/observed_flyto2_sibling_modules_missing_ssrf_guard_t1190.yml) | webserver | written by hand |
| [Gradio file\_fetch -- T1190 unvalidated redirect reaches cloud instance-metadata](../resources/examples/initial_access/observed_gradio_file_fetch_ssrf_metadata_t1190.yml) | webserver | origin not recorded |
| [MCP DB-Server SQL Abuse -- SSRF to Internal / Cloud-Metadata Target via DuckDB httpfs (T1552.005)](../resources/examples/credential_access/template_t1552_005_mcp_db_sql_ssrf_internal_metadata_target.yml) | mcp\_db\_server / application | no sample |
| [NLTK pathsec urlopen -- T1190 DNS rebinding defeats the documented SSRF filter even under strict ENFORCE mode](../resources/examples/initial_access/observed_nltk_pathsec_dns_rebind_ssrf_bypass_t1190.yml) | linux / process\_creation | origin not recorded |
| [Open WebUI Playwright web loader -- T1190 the loader's browser connects to an internal address](../resources/examples/initial_access/observed_open_webui_playwright_internal_connection_t1190.yml) | linux / network\_connection | origin not recorded |
| [Open WebUI URL ingest -- T1190 NAT64-wrapped IPv4 bypasses is\_global SSRF filter](../resources/examples/initial_access/observed_open_webui_nat64_ipv6_transition_ssrf_t1190.yml) | webserver | origin not recorded |
| [Open WebUI URL ingest -- T1190 TOCTOU DNS-rebind reaches metadata/loopback after validation](../resources/examples/initial_access/observed_open_webui_dns_rebind_toctou_ssrf_t1190.yml) | dns\_query | origin not recorded |
| [Open WebUI Vega chart rendering -- T1190 unrestricted resource loader issues attacker-chosen GETs](../resources/examples/initial_access/observed_open_webui_vega_resource_loader_ssrf_t1190.yml) | open\_webui / application | written by hand |
| [SGLang Bootstrap Route Request At A Web Server](../resources/examples/initial_access/observed_sglang_bootstrap_route_probe_t1190.yml) | webserver | origin not recorded |

## Script in the chat interface

A message, model picture or preview runs script in another user's browser.

| Rule | Log source | Basis of the sample |
|---|---|---|
| [Open WebUI KatexRenderer -- T1059.007 stack-overflow fallback renders raw math source as HTML](../resources/examples/execution/observed_open_webui_katex_stack_overflow_xss_t1059_007.yml) | open\_webui / application | origin not recorded |
| [Open WebUI Mermaid preview -- T1059.007 securityLevel:'loose' + innerHTML renders attacker SVG/JS](../resources/examples/execution/observed_open_webui_mermaid_loose_security_xss_t1059_007.yml) | open\_webui / application | origin not recorded |
| [Open WebUI model profile image -- T1059.007 missing SVG validator on ModelMeta enables account takeover](../resources/examples/execution/observed_open_webui_model_profile_svg_xss_takeover_t1059_007.yml) | open\_webui / application | origin not recorded |
| [Open WebUI terminal file-preview -- T1059.007 iframe grants allow-same-origin with allow-scripts](../resources/examples/execution/observed_open_webui_terminal_preview_iframe_sandbox_t1059_007.yml) | webserver | origin not recorded |
| [RAGFlow agent pipeline -- T1059.007 unsanitized DSL node name stored XSS via dangerouslySetInnerHTML](../resources/examples/execution/observed_ragflow_agent_node_name_stored_xss_t1059_007.yml) | webserver | written by hand |

## Denial of service

One request uses up the memory, time or engine of a model server or chat application.

| Rule | Log source | Basis of the sample |
|---|---|---|
| [NLTK ReviewsCorpusReader -- T1499 unbounded FEATURES regex label run causes quadratic backtracking on a bracket-less line](../resources/examples/impact/observed_nltk_reviews_corpus_reader_redos_t1499.yml) | application | origin not recorded |
| [Open WebUI automation recurrence -- T1499 fixed-epoch minutely rule walks ~25 years synchronously](../resources/examples/impact/observed_open_webui_automation_recurrence_dos_t1499.yml) | open\_webui / application | origin not recorded |
| [Open WebUI knowledge search -- T1499 unbounded backtracking regex pins a worker for as long as the attacker wants](../resources/examples/impact/observed_open_webui_knowledge_search_catastrophic_backtrack_dos_t1499.yml) | open\_webui / application | origin not recorded |
| [Open WebUI skill mention parsing -- T1499 unclosed \<$ triggers quadratic backtracking, blocks event loop](../resources/examples/impact/observed_open_webui_skill_mention_regex_redos_t1499.yml) | open\_webui / application | origin not recorded |
| [vLLM audio transcription -- T1499 compressed-size limit ignores decoded PCM expansion](../resources/examples/impact/observed_vllm_audio_decompression_bomb_t1499.yml) | webserver | origin not recorded |
| [vLLM audio transcription upload -- T1499 file fully buffered in memory before size-limit check](../resources/examples/impact/observed_vllm_audio_upload_pre_limit_memory_exhaustion_t1499.yml) | webserver | origin not recorded |
| [vLLM completions -- T1499 pure prompt-embeds payload with M-RoPE model fatally crashes EngineCore](../resources/examples/impact/observed_vllm_mrope_prompt_embeds_assertion_crash_t1499.yml) | webserver | origin not recorded |
| [vLLM structured\_outputs.regex -- T1499 uncompiled-timeout adversarial regex hangs an inference worker](../resources/examples/impact/observed_vllm_structured_outputs_regex_redos_t1499.yml) | vllm / application | written by hand |

## Left out

These rules name an AI product or term and do not detect an attack on an AI application:

- Signs that a model wrote a piece of code: 9 rules
- Malware that calls a model: 2 rules
- Attackers or package malware whose target is not an AI application: 6 rules
- Other rules that only mention an AI tool: 1 rule
