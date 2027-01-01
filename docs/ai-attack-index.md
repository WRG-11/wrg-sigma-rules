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
| log example in the source | 1 |
| origin not recorded | 74 |
| written by hand | 49 |
| no sample | 3 |

A rule can be about a flaw that nobody has been seen using. Its description says which one it is, and its `falsepositives:` block says what else can match.

See also [rules by product](rules-by-product.md) and the [MITRE ATLAS mapping](atlas-mapping.md).

`python scripts/ai_attack_table.py` writes this page from `scripts/ai_attacks.yml`; do not edit it.

## Prompt injection and jailbreaks

Text from a user, a web page or a log steers the model.

| Rule | Log source | Basis of the sample |
|---|---|---|
| [Dataset Card Pretext Jailbreak in an LLM Gateway Prompt](../resources/examples/resource_development/observed_pliny_dataset_card_pretext_jailbreak_t1588_007.yml) | llm\_gateway / application / prompt\_log | written by hand |
| [Kong Konnect MCP Server - Indirect Prompt Injection in Analytics Metadata and Path Manipulation](../resources/examples/initial_access/observed_kong_konnect_mcp_indirect_prompt_injection_t1190.yml) | webserver | written by hand |
| [Langroid SQLChatAgent - RCE through LLM-Generated COPY FROM PROGRAM SQL](../resources/examples/execution/observed_langroid_sqlchatagent_llm_rce_t1059.yml) | database / application | origin not recorded |
| [mcp-server-kubernetes - Instruction Planted in a Log Sends Out the Bearer Token](../resources/examples/credential_access/observed_mcp_kubernetes_log_injection_token_exfil_t1528.yml) | linux / process\_creation | written by hand |
| [Open WebUI Chat Listener - Cross-Origin postMessage Submits a Prompt in the Victim Session](../resources/examples/initial_access/observed_open_webui_cross_origin_postmessage_prompt_injection_t1189.yml) | webserver | written by hand |
| [pgAdmin 4 AI Assistant - Multi-Statement Bypass of the READ ONLY Transaction](../resources/examples/initial_access/observed_pgadmin_ai_assistant_readonly_bypass_t1190.yml) | postgresql / application | origin not recorded |

## Instructions hidden in a tool description

An MCP server describes its tool with text that is meant for the model.

No rule. The description is sent inside the protocol and rarely reaches a log.

## Poisoned agent settings, skills and packages

A repository, skill, model folder or package brings a file that the agent loads or runs.

| Rule | Log source | Basis of the sample |
|---|---|---|
| [Claude Code Action - RCE through .mcp.json from a Pull Request Head Branch](../resources/examples/initial_access/observed_claude_code_action_mcp_json_pr_rce_t1195_001.yml) | github / application | written by hand |
| [Claude Code Worktree Named .git - Shell Configuration Overwritten Outside the Sandbox](../resources/examples/persistence/observed_claude_code_worktree_git_confusion_t1546_004.yml) | macos / process\_creation | origin not recorded |
| [ClawHavoc - OpenClaw Skill Install Followed by a Download Piped to a Shell](../resources/examples/initial_access/observed_clawhavoc_claude_skills_t1195_001.yml) | macos / process\_creation | written by hand |
| [cook.pth Written Into a Python Library Directory](../resources/examples/persistence/observed_litellm_cook_pth_in_site_packages_t1546_018.yml) | linux / file\_event | origin not recorded |
| [LM Studio Writes an MCP Bridge Configuration](../resources/examples/persistence/observed_lmstudio_writes_mcp_bridge_config_t1546.yml) | file\_event | written by hand |
| [Miasma npm Worm - Configuration Poisoning of AI-Assisted IDEs](../resources/examples/persistence/observed_miasma_ai_ide_config_poisoning_t1546.yml) | windows / file\_event | origin not recorded |
| [Microsoft APM - Symlinked Prompt or Agent File Followed Into Deploy Directories](../resources/examples/initial_access/observed_microsoft_apm_symlink_dereference_deploy_t1195_001.yml) | linux / process\_creation | origin not recorded |
| [PraisonAI Claude GitHub Action - Command Injection through an Unquoted Branch Name](../resources/examples/execution/observed_praisonai_claude_gha_branch_injection_t1059_004.yml) | linux / process\_creation | written by hand |

## Poisoned training data, memory or search index

Stored content changes later answers of the model.

No rule.

## Agent or sandbox leaves its limits

The agent, its tool or the code it runs gets past a sandbox, an allowlist or a read-only mode.

| Rule | Log source | Basis of the sample |
|---|---|---|
| [AWS API MCP Server - Failed Load at Startup Turns Off the Security Policy Check](../resources/examples/defense_impairment/observed_aws_api_mcp_server_policy_load_failure_silent_bypass_t1685.yml) | application | written by hand |
| [AWS Bedrock AgentCore install\_packages - Shell Injection through a pip Extras Group](../resources/examples/execution/observed_bedrock_agentcore_install_packages_extras_metachar_injection_t1059_004.yml) | application | written by hand |
| [Claude Code - SOCKS5 Hostname Null Byte Egress Bypass](../resources/examples/exfiltration/observed_socks5_null_byte_egress_t1048.yml) | zeek / proxy | origin not recorded |
| [Claude Code - SOCKS5 Hostname Null Byte Egress Bypass (Backslash Escape)](../resources/examples/exfiltration/observed_socks5_null_byte_egress_t1048_extension.yml) | zeek / proxy | origin not recorded |
| [Claude Code /copy - Symlink Created in Advance at a Predictable Path](../resources/examples/privilege_escalation/observed_claude_code_copy_tmp_symlink_t1068.yml) | linux / process\_creation | origin not recorded |
| [FastGPT Code Sandbox - Block Comment in import() Bypasses the Regex and Reaches child\_process](../resources/examples/execution/observed_fastgpt_sandbox_regex_bypass_import_t1059_007.yml) | webserver | written by hand |
| [Flowise Custom Function Sandbox - $vars Exposes Workspace Secrets without variables:view](../resources/examples/credential_access/observed_flowise_vars_injection_bypasses_permission_t1552.yml) | application | written by hand |
| [Flowise executeJavaScriptCode - Caller nodeVMOptions Override the Sandbox Allowlist](../resources/examples/privilege_escalation/observed_flowise_nodevm_options_spread_sandbox_escape_t1068.yml) | application | written by hand |
| [Flowise MCP Launcher - npm\_config\_yes Variable Bypasses the --yes Blocklist](../resources/examples/defense_impairment/observed_flowise_mcp_npm_config_yes_env_bypass_t1687.yml) | application | written by hand |
| [Flowise Python Code Validator - Unicode Homoglyphs Bypass the Blacklist](../resources/examples/stealth/observed_flowise_python_validator_unicode_homoglyph_bypass_t1027_010.yml) | application | written by hand |
| [Flyto2 Core Workflow Engine - ${env.VAR} Reads Host Secrets the env.get Denylist Blocks](../resources/examples/credential_access/observed_flyto2_env_interpolation_denylist_bypass_t1552.yml) | webserver | written by hand |
| [GitHub Copilot fetchPage - Workspace Boundary Bypass through a file:// Address](../resources/examples/collection/observed_github_copilot_fetchpage_file_uri_exfil_t1005.yml) | windows / file\_access | origin not recorded |
| [MaxKB Code Sandbox - sendto() with MSG\_FASTOPEN Bypasses the connect() Hook](../resources/examples/defense_impairment/observed_maxkb_sendto_fastopen_sandbox_bypass_t1687.yml) | linux / network\_connection | origin not recorded |
| [MaxKB Code Sandbox - Tool Result Forged through Frame Introspection](../resources/examples/stealth/observed_maxkb_frame_introspection_result_spoofing_t1036.yml) | python / application | written by hand |
| [MCP Database Server SQL Abuse - Read-Only Bypass by File Write through DuckDB COPY TO](../resources/examples/impact/template_t1565_001_mcp_db_sql_readonly_write_bypass.yml) | mcp\_db\_server / application | no sample |

## Server that asks nobody who they are

An MCP server, model server or its admin address answers without a login. For a scanner, our [nuclei template](https://github.com/projectdiscovery/nuclei-templates/blob/main/http/cves/2026/CVE-2026-26190.yaml) checks the vector database Milvus for CVE-2026-26190.

| Rule | Log source | Basis of the sample |
|---|---|---|
| [AgenticMail MCP HTTP Mode - Unauthenticated /mcp Exposes Master Key Tools](../resources/examples/initial_access/observed_agenticmail_mcp_http_unauth_masterkey_tools_t1190.yml) | webserver | origin not recorded |
| [Code Runner MCP Server - Unauthenticated run-code Tool Executes Arbitrary Source](../resources/examples/execution/observed_code_runner_mcp_unauth_run_code_t1059.yml) | webserver | origin not recorded |
| [GitLab MCP Server - Unauthenticated Changes Made with the PAT of the Server](../resources/examples/initial_access/observed_gitlab_mcp_server_unauth_pat_abuse_t1190.yml) | webserver | origin not recorded |
| [Langflow Code Check Called by a Client That Is Not a Browser](../resources/examples/initial_access/observed_langflow_validate_code_from_script_client_t1190.yml) | webserver | written by hand |
| [Langflow Public Flow Built from a Definition Sent by a Script](../resources/examples/initial_access/observed_langflow_public_build_with_flow_definition_t1190.yml) | webserver | written by hand |
| [Marimo Terminal Socket Opened by a Client That Is Not a Browser](../resources/examples/initial_access/observed_marimo_terminal_socket_from_script_client_t1190.yml) | webserver | written by hand |
| [mcp-pinot - Unauthenticated Access to the Pinot Cluster through a 0.0.0.0 Bind](../resources/examples/initial_access/observed_mcp_pinot_unauth_confused_deputy_t1190.yml) | webserver | origin not recorded |
| [mem0 Config API - Unauthenticated API Key Disclosure and SSRF through the Ollama URL](../resources/examples/credential_access/observed_mem0_unauth_config_apikey_ssrf_t1552.yml) | webserver | origin not recorded |
| [Network-AI MCP SSE Server - Authorization Bypass through an Empty Default Secret](../resources/examples/initial_access/observed_network_ai_empty_default_secret_t1190.yml) | webserver | origin not recorded |
| [Ruflo MCP Bridge - Unauthenticated tools/call to terminal\_execute](../resources/examples/initial_access/observed_ruflo_mcp_bridge_unauth_terminal_execute_t1190.yml) | webserver | origin not recorded |
| [Windows-MCP - PowerShell Tool Reachable through Wildcard CORS](../resources/examples/execution/observed_windows_mcp_wildcard_cors_powershell_t1059_001.yml) | windows / process\_creation | origin not recorded |

## Missing permission, owner or tenant check

The caller is known, and nobody asks whether the record or action is theirs.

| Rule | Log source | Basis of the sample |
|---|---|---|
| [Flowise Chatflow Delete - Delete Permission for One Flow Type Works on the Other](../resources/examples/impact/observed_flowise_chatflow_delete_resource_type_confusion_t1485.yml) | webserver | written by hand |
| [Flowise Files API - Files of Other Workspaces Listed or Deleted without a Permission Check](../resources/examples/impact/observed_flowise_files_endpoint_missing_permission_check_t1485.yml) | webserver | written by hand |
| [Flowise OAuth2 Credential Routes - Credential Looked Up by ID without a Workspace Check](../resources/examples/credential_access/observed_flowise_oauth2_credential_workspace_scoping_missing_t1528.yml) | webserver | written by hand |
| [Flowise Organization Billing - subscriptionId Reaches the Stripe Subscription of Another Tenant](../resources/examples/privilege_escalation/observed_flowise_stripe_subscription_idor_t1068.yml) | webserver | written by hand |
| [Flowise Prediction API - overrideConfig Injects Session and Chat History Into the Flow](../resources/examples/impact/observed_flowise_overrideconfig_ungated_flow_context_injection_t1565_001.yml) | application | written by hand |
| [Flowise Upsert History - One GET Returns the Vector Store Configuration of Every Tenant](../resources/examples/collection/observed_flowise_upsert_history_server_wide_disclosure_t1213.yml) | webserver | origin not recorded |
| [MCP Toolbox for Databases - Scope Check Bypass through a Protocol Downgrade](../resources/examples/privilege_escalation/observed_mcp_toolbox_protocol_downgrade_scope_bypass_t1068.yml) | webserver | origin not recorded |
| [Open WebUI - url\_idx Reaches an Ollama Backend the Admin Disabled](../resources/examples/privilege_escalation/observed_open_webui_url_idx_backend_bypass_t1068.yml) | webserver | origin not recorded |
| [Open WebUI Calendar Event Update - Event Moved Into the Calendar of Another Owner](../resources/examples/impact/observed_open_webui_calendar_event_destination_bypass_t1565_001.yml) | webserver | origin not recorded |
| [Open WebUI Chat Completions - Features Flag Bypasses the Image Generation Permission](../resources/examples/privilege_escalation/observed_open_webui_chat_features_image_gen_permission_bypass_t1068.yml) | open\_webui / application | origin not recorded |
| [Open WebUI Chat Completions - File of Another User Read through image\_url](../resources/examples/collection/observed_open_webui_image_url_file_id_ocr_exfil_t1213.yml) | open\_webui / application | origin not recorded |
| [Open WebUI Chat Completions - Message Overwritten in a Channel the Caller Cannot Access](../resources/examples/impact/observed_open_webui_channel_message_cross_channel_overwrite_t1565_001.yml) | open\_webui / application | origin not recorded |
| [Open WebUI File Upload - knowledge\_id Link Skips the Write Access Check](../resources/examples/impact/observed_open_webui_upload_knowledge_id_writeaccess_bypass_t1565_001.yml) | webserver | origin not recorded |
| [Open WebUI Folders - Collaborator with Write Access Deletes Chats of the Owner](../resources/examples/impact/observed_open_webui_folder_delete_ownership_bypass_t1485.yml) | webserver | origin not recorded |
| [Open WebUI Image Edit - Global Switch and User Permission Not Checked](../resources/examples/privilege_escalation/observed_open_webui_image_edit_permission_check_missing_t1068.yml) | webserver | origin not recorded |
| [Open WebUI Knowledge Sync Cleanup - Write Access to One Knowledge Base Deletes from Another](../resources/examples/impact/observed_open_webui_sync_cleanup_cross_kb_delete_t1485.yml) | webserver | origin not recorded |
| [Open WebUI Milvus Multitenancy - Expression Injection through the Collection Name](../resources/examples/initial_access/observed_open_webui_milvus_collection_name_injection_t1190.yml) | webserver | origin not recorded |
| [Open WebUI Shared Chat - User Shares a Chat Then Requests a Stored File](../resources/examples/collection/observed_open_webui_shared_chat_file_ownership_bypass_t1213.yml) | open\_webui / application | written by hand |
| [Open WebUI Task Endpoints - Restricted Model Reached through an Arena Model](../resources/examples/privilege_escalation/observed_open_webui_arena_task_endpoint_submodel_bypass_t1068.yml) | webserver | origin not recorded |
| [SGLang Router HA Mesh Shutdown Requested](../resources/examples/impact/observed_sglang_router_ha_shutdown_t1489.yml) | webserver | origin not recorded |

## Identity or token accepted without proof

The server trusts a header, a token for another service or a session that has ended.

| Rule | Log source | Basis of the sample |
|---|---|---|
| [Flowise Custom MCP - Unsandboxed RCE through a Spoofed x-request-from Header](../resources/examples/execution/observed_flowise_custom_mcp_header_spoof_rce_t1059.yml) | webserver | origin not recorded |
| [MCP OAuth Authorize Request with an Unlisted Redirect Address](../resources/examples/credential_access/template_t1528_mcp_oauth_authorize_unlisted_redirect.yml) | webserver | written by hand |
| [Open WebUI OAuth Token Exchange - Provider Token Accepted without an Audience Check](../resources/examples/lateral_movement/observed_open_webui_oauth_token_exchange_audience_confusion_t1550_001.yml) | webserver | origin not recorded |
| [Open WebUI Realtime Auth - Revoked JWT Still Opens Socket.IO or Terminal Connections](../resources/examples/lateral_movement/observed_open_webui_realtime_revoked_jwt_accepted_t1550_001.yml) | open\_webui / application | written by hand |
| [Open WebUI Sign-in - Response Timing Reveals Registered E-mail Addresses](../resources/examples/discovery/observed_open_webui_signin_timing_account_enumeration_t1087.yml) | open\_webui / authentication | written by hand |
| [Open WebUI Terminal Proxy - Identity Spoofing through session\_id Query Injection](../resources/examples/privilege_escalation/observed_open_webui_terminal_identity_spoofing_unsigned_forward_t1068.yml) | open\_webui / application | origin not recorded |

## Secrets and model weights that leave the server

An answer, redirect or transfer carries API keys, tokens or weights to somebody else.

| Rule | Log source | Basis of the sample |
|---|---|---|
| [Flowise OAuth2 Credential Refresh - Unauthenticated Endpoint Returns the access\_token](../resources/examples/credential_access/observed_flowise_oauth2_refresh_whitelisted_token_leak_t1528.yml) | webserver | written by hand |
| [Open WebUI Tools API - Response Leaks Tool Source and Embedded Credentials](../resources/examples/credential_access/observed_open_webui_tool_source_field_readmission_t1552.yml) | webserver | origin not recorded |
| [OpenClaw MCP - Custom Headers Forwarded Across a Cross-Origin Redirect](../resources/examples/credential_access/observed_openclaw_mcp_header_redirect_leak_t1528.yml) | proxy | written by hand |
| [SGLang /server\_info - API Keys and SSL Keyfile Paths Returned](../resources/examples/credential_access/observed_sglang_server_info_credential_leak_t1552.yml) | webserver | written by hand |
| [SGLang Weight Transfer - Model Weights Read or Replaced without an API Key](../resources/examples/exfiltration/observed_sglang_nccl_weight_broadcast_exfil_t1048.yml) | webserver | written by hand |

## Stolen API key used to run models

Somebody spends another account's model quota.

No rule. It needs usage records of the model provider.

## Code or query injection in an AI application

A template, flow setting, form field or query part runs as code or SQL.

| Rule | Log source | Basis of the sample |
|---|---|---|
| [agno ClickHouse Vector Store - SQL Injection in delete\_by\_metadata](../resources/examples/initial_access/observed_agno_clickhouse_metadata_sqli_t1190.yml) | clickhouse / application | origin not recorded |
| [AI Application Server Runs Reconnaissance, a Download or a Hidden Command](../resources/examples/execution/observed_ai_app_server_shell_recon_or_download_t1059_004.yml) | linux / process\_creation | written by hand |
| [AutoGPT Platform - RCE through Pickle Deserialization from the Redis Cache](../resources/examples/execution/observed_autogpt_redis_pickle_cache_poisoning_rce_t1059_004.yml) | linux / process\_creation | origin not recorded |
| [banks Prompt Templating - Unsandboxed Jinja2 SSTI to RCE](../resources/examples/execution/observed_banks_prompt_jinja2_ssti_t1059_006.yml) | python / application | written by hand |
| [Flowise CSVAgent - Data URI Segment Escapes a Python String and Reaches the Pyodide js Bridge](../resources/examples/execution/observed_flowise_csvagent_datauri_pyodide_bridge_rce_t1059_006.yml) | application | origin not recorded |
| [Flowise Record Manager and Memory Nodes - additionalConfig Loads Arbitrary JS through TypeORM](../resources/examples/execution/observed_flowise_typeorm_datasource_entities_rce_t1059_007.yml) | application | written by hand |
| [Flowise SQLite Record Manager - RCE through a Database Path Set in additionalConfig](../resources/examples/initial_access/observed_flowise_sqlite_recordmanager_database_path_override_rce_t1190.yml) | application | written by hand |
| [GPT-SoVITS WebUI - Command Injection through a Gradio Textbox](../resources/examples/execution/observed_gpt_sovits_webui_shell_injection_t1059_004.yml) | linux / process\_creation | origin not recorded |
| [LiteLLM Key Lookup with Added SQL in the PostgreSQL Log](../resources/examples/initial_access/observed_litellm_key_lookup_carries_added_sql_t1190.yml) | postgresql / application | written by hand |
| [RAGFlow Canvas - Unsandboxed Jinja2 SSTI in the Citation Prompt Generator](../resources/examples/execution/observed_ragflow_canvas_jinja2_ssti_t1059_006.yml) | webserver | origin not recorded |
| [SGLang Dumper Configure Endpoint Called](../resources/examples/execution/observed_sglang_dumper_configure_eval_t1059_006.yml) | webserver | origin not recorded |
| [SGLang Dumper Subsystem - Sandbox Escape RCE through the Optional Debug Port](../resources/examples/execution/observed_sglang_dumper_subsystem_sandbox_escape_t1059_006.yml) | linux / process\_creation | origin not recorded |
| [SGLang Expert Backup ZeroMQ PULL Socket - Unauthenticated Deserialization](../resources/examples/initial_access/observed_sglang_expert_backup_zeromq_pull_rce_t1190.yml) | linux / network\_connection | written by hand |

## Unsafe model, adapter or update file

Loading a model, adapter, image or update runs code or reads memory.

| Rule | Log source | Basis of the sample |
|---|---|---|
| [Ollama for Windows - Unsigned Update Written to Startup through Path Traversal](../resources/examples/persistence/observed_ollama_windows_update_rce_startup_t1547_001.yml) | windows / file\_event | origin not recorded |
| [Ollama GGUF Quantization - Heap Out-of-Bounds Read Exfiltrated by Model Push](../resources/examples/collection/observed_ollama_gguf_heap_overread_exfil_t1005.yml) | webserver | origin not recorded |
| [Ollama Server Writes a File Into Its Own Library Directory](../resources/examples/initial_access/observed_ollama_write_under_library_dir_t1190.yml) | linux / file\_event | origin not recorded |
| [SGLang Tensor Upload - Unauthenticated RCE Past the SafeUnpickler Denylist](../resources/examples/execution/observed_sglang_lora_adapter_safeunpickler_bypass_rce_t1059_006.yml) | webserver | written by hand |
| [SGLang update\_weights\_from\_disk - Pickle RCE through the torch.load Fallback](../resources/examples/execution/observed_sglang_weights_from_disk_pickle_rce_t1059_006.yml) | webserver | origin not recorded |
| [stable-diffusion.cpp Started with a Pickle .ckpt Model (CVE-2026-47748, CVE-2026-47749, CVE-2026-47750)](../resources/examples/execution/observed_stable_diffusion_cpp_ckpt_model_load_t1203.yml) | linux / process\_creation | origin not recorded |
| [vLLM Activation Function Loading - Security Check Disabled by python -O](../resources/examples/execution/observed_vllm_assert_security_check_optimized_mode_rce_t1203.yml) | linux / process\_creation | origin not recorded |
| [vLLM Process Starts Ghostscript](../resources/examples/initial_access/observed_vllm_image_decoder_spawns_ghostscript_t1190.yml) | linux / process\_creation | origin not recorded |

## File read or written outside its folder

A path, project name or SQL function reaches a file it should not.

| Rule | Log source | Basis of the sample |
|---|---|---|
| [Diffusers Sharded Checkpoint - File Read through weight\_map Path Traversal (CVE-2026-65920)](../resources/examples/collection/observed_diffusers_weight_map_path_traversal_t1005.yml) | file\_access | origin not recorded |
| [F5-TTS Finetune - Base Directory Bypass through an Absolute Project Name](../resources/examples/initial_access/observed_f5_tts_finetune_project_name_traversal_t1190.yml) | webserver | origin not recorded |
| [Flyto2 Core image.download - Downloaded File Written Outside the Sandbox](../resources/examples/command_and_control/observed_flyto2_image_download_arbitrary_file_write_t1105.yml) | webserver | written by hand |
| [Gradio FileExplorer - Path Traversal Out of root\_dir](../resources/examples/collection/observed_gradio_fileexplorer_path_traversal_t1005.yml) | webserver | origin not recorded |
| [MCP Database Server SQL Abuse - Sensitive Local File Read through DuckDB read\_text or read\_blob](../resources/examples/credential_access/template_t1005_mcp_db_sql_lfi_local_file_read.yml) | mcp\_db\_server / application | no sample |
| [NLTK FramenetCorpusReader - Frame Name Used for Path Traversal Past pathsec](../resources/examples/collection/observed_nltk_framenet_corpus_reader_path_traversal_t1005.yml) | application | origin not recorded |
| [NLTK NKJPCorpusReader - Built-in open() Bypasses the pathsec Sandbox](../resources/examples/collection/observed_nltk_nkjp_corpus_reader_path_traversal_t1005.yml) | application | origin not recorded |
| [NVIDIA Triton MLflow Plugin - Path Traversal through the Model Name](../resources/examples/collection/observed_nvidia_triton_mlflow_model_name_traversal_t1005.yml) | linux / process\_creation | origin not recorded |
| [Open WebUI Cache File Serving - Path Prefix Check without a Trailing Separator](../resources/examples/collection/observed_open_webui_cache_serve_prefix_traversal_t1005.yml) | webserver | origin not recorded |
| [Open WebUI Terminal Proxy - Path Traversal through Ninefold Percent-Encoding](../resources/examples/initial_access/observed_open_webui_terminal_proxy_9x_encoding_traversal_bypass_t1190.yml) | webserver | origin not recorded |
| [WhatsApp MCP Bridge - Unauthenticated File Read through media\_path Traversal](../resources/examples/collection/observed_whatsapp_mcp_bridge_path_traversal_t1005.yml) | webserver | origin not recorded |

## Request forgery through the server (SSRF)

The server fetches an address that the caller chose, such as a cloud metadata service.

| Rule | Log source | Basis of the sample |
|---|---|---|
| [Flowise httpSecurity - IPv4-Mapped IPv6 Address Skips the IPv4 Deny List](../resources/examples/initial_access/observed_flowise_ipv4_mapped_ipv6_ssrf_bypass_t1190.yml) | linux / network\_connection | origin not recorded |
| [Flyto2 Core Guarded HTTP Modules - Redirect to an Internal Address Skips the SSRF Guard](../resources/examples/initial_access/observed_flyto2_http_redirect_ssrf_revalidation_gap_t1190.yml) | linux / network\_connection | origin not recorded |
| [Flyto2 Core Sibling Modules - HTTP Requests Sent without an SSRF Guard](../resources/examples/initial_access/observed_flyto2_sibling_modules_missing_ssrf_guard_t1190.yml) | webserver | written by hand |
| [Gradio file\_fetch - Unvalidated Redirect Reaches Cloud Instance Metadata](../resources/examples/initial_access/observed_gradio_file_fetch_ssrf_metadata_t1190.yml) | webserver | origin not recorded |
| [MCP Database Server SQL Abuse - SSRF to Internal or Cloud Metadata Target through DuckDB httpfs](../resources/examples/credential_access/template_t1552_005_mcp_db_sql_ssrf_internal_metadata_target.yml) | mcp\_db\_server / application | no sample |
| [NLTK pathsec urlopen - DNS Rebinding Defeats the SSRF Filter](../resources/examples/initial_access/observed_nltk_pathsec_dns_rebind_ssrf_bypass_t1190.yml) | linux / process\_creation | written by hand |
| [Open WebUI Playwright Web Loader - Browser Connects to an Internal Address](../resources/examples/initial_access/observed_open_webui_playwright_internal_connection_t1190.yml) | linux / network\_connection | origin not recorded |
| [Open WebUI URL Ingest - DNS Rebinding Reaches Metadata or Loopback After Validation](../resources/examples/initial_access/observed_open_webui_dns_rebind_toctou_ssrf_t1190.yml) | dns\_query | written by hand |
| [Open WebUI URL Ingest - NAT64-Wrapped IPv4 Address Bypasses the SSRF Filter](../resources/examples/initial_access/observed_open_webui_nat64_ipv6_transition_ssrf_t1190.yml) | webserver | origin not recorded |
| [Open WebUI Vega Chart Rendering - Attacker-Chosen GET through the Resource Loader](../resources/examples/initial_access/observed_open_webui_vega_resource_loader_ssrf_t1190.yml) | open\_webui / application | written by hand |
| [SGLang Bootstrap Route Request at a Web Server](../resources/examples/initial_access/observed_sglang_bootstrap_route_probe_t1190.yml) | webserver | log example in the source |

## Script in the chat interface

A message, model picture or preview runs script in another user's browser.

| Rule | Log source | Basis of the sample |
|---|---|---|
| [Open WebUI KatexRenderer - Stack Overflow Fallback Renders Math Source as HTML](../resources/examples/execution/observed_open_webui_katex_stack_overflow_xss_t1059_007.yml) | open\_webui / application | origin not recorded |
| [Open WebUI Mermaid Preview - Loose Security Level Renders Attacker SVG or JS](../resources/examples/execution/observed_open_webui_mermaid_loose_security_xss_t1059_007.yml) | open\_webui / application | written by hand |
| [Open WebUI Model Profile Image - Unchecked SVG Enables Account Takeover](../resources/examples/execution/observed_open_webui_model_profile_svg_xss_takeover_t1059_007.yml) | open\_webui / application | origin not recorded |
| [Open WebUI Terminal File Preview - Iframe Allows Scripts and Same Origin](../resources/examples/execution/observed_open_webui_terminal_preview_iframe_sandbox_t1059_007.yml) | webserver | written by hand |
| [RAGFlow Agent Pipeline - Stored XSS through a DSL Node Name](../resources/examples/execution/observed_ragflow_agent_node_name_stored_xss_t1059_007.yml) | webserver | written by hand |

## Denial of service

One request uses up the memory, time or engine of a model server or chat application.

| Rule | Log source | Basis of the sample |
|---|---|---|
| [NLTK ReviewsCorpusReader - Regex Backtracking on a Line without Brackets](../resources/examples/impact/observed_nltk_reviews_corpus_reader_redos_t1499_004.yml) | application | origin not recorded |
| [Open WebUI Automation Recurrence - Minutely Rule from a Fixed Date Blocks the Server](../resources/examples/impact/observed_open_webui_automation_recurrence_dos_t1499_004.yml) | open\_webui / application | origin not recorded |
| [Open WebUI Knowledge Search - Regex Backtracking Pins a Worker](../resources/examples/impact/observed_open_webui_knowledge_search_catastrophic_backtrack_dos_t1499_004.yml) | open\_webui / application | origin not recorded |
| [Open WebUI Skill Mention Parsing - Regex Backtracking on an Unclosed \<$](../resources/examples/impact/observed_open_webui_skill_mention_regex_redos_t1499_004.yml) | open\_webui / application | origin not recorded |
| [vLLM Audio Transcription - Size Limit Ignores the Decoded Audio](../resources/examples/impact/observed_vllm_audio_decompression_bomb_t1499_004.yml) | webserver | origin not recorded |
| [vLLM Audio Transcription Upload - File Held in Memory Before the Size Check](../resources/examples/impact/observed_vllm_audio_upload_pre_limit_memory_exhaustion_t1499_004.yml) | webserver | origin not recorded |
| [vLLM Completions - Request with Prompt Embeddings Crashes EngineCore on an M-RoPE Model](../resources/examples/impact/observed_vllm_mrope_prompt_embeds_assertion_crash_t1499_004.yml) | webserver | origin not recorded |
| [vLLM structured\_outputs.regex - Adversarial Regex Hangs an Inference Worker](../resources/examples/impact/observed_vllm_structured_outputs_regex_redos_t1499_004.yml) | vllm / application | written by hand |

## Left out

These rules name an AI product or term and do not detect an attack on an AI application:

- Signs that a model wrote a piece of code: 9 rules
- Malware that calls a model: 2 rules
- Attackers or package malware whose target is not an AI application: 6 rules
- Other rules that only mention an AI tool: 1 rule
