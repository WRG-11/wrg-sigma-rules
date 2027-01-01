# Rules by product

132 of the 389 rules here are about one of these 54 products or product types. The other rules are not listed.

A rule can be about a flaw that nobody has been seen using. Its description says which one it is, and its `falsepositives:` block says what else can match. "none" means there is no CVE or advisory number in the rule's title or tags.

The links go to `rules/`, which holds 388 files: the 389 in `resources/examples/` minus 1 templates that repeat the detection of an `observed_*` rule.

`python scripts/product_table.py` writes this page; do not edit it.

| Product | Rules |
|---|---|
| [AgenticMail](#agenticmail) | 1 |
| [agno](#agno) | 1 |
| [ApostropheCMS](#apostrophecms) | 1 |
| [AutoGPT Platform](#autogpt-platform) | 1 |
| [AWS API MCP Server](#aws-api-mcp-server) | 1 |
| [AWS Bedrock AgentCore](#aws-bedrock-agentcore) | 1 |
| [banks](#banks) | 1 |
| [Claude Code](#claude-code) | 5 |
| [Code Runner MCP Server](#code-runner-mcp-server) | 1 |
| [Diffusers](#diffusers) | 1 |
| [F5-TTS](#f5-tts) | 1 |
| [FastGPT](#fastgpt) | 1 |
| [Flowise](#flowise) | 16 |
| [Flyto2 Core](#flyto2-core) | 4 |
| [GitHub Copilot](#github-copilot) | 1 |
| [GitLab MCP Server](#gitlab-mcp-server) | 1 |
| [Gogs](#gogs) | 1 |
| [GPT-SoVITS](#gpt-sovits) | 1 |
| [Gradio](#gradio) | 2 |
| [Jellyfin](#jellyfin) | 1 |
| [Kestra](#kestra) | 1 |
| [Kong Konnect MCP Server](#kong-konnect-mcp-server) | 1 |
| [Langflow](#langflow) | 2 |
| [Langflow, LiteLLM, n8n, Flowise, Node-RED and Open WebUI (server process)](#langflow-litellm-n8n-flowise-node-red-and-open-webui-server-process) | 1 |
| [Langroid](#langroid) | 1 |
| [LiteLLM](#litellm) | 2 |
| [LM Studio](#lm-studio) | 1 |
| [marimo](#marimo) | 1 |
| [MaxKB](#maxkb) | 2 |
| [MCP database servers (any)](#mcp-database-servers-any) | 3 |
| [MCP servers with OAuth (any)](#mcp-servers-with-oauth-any) | 1 |
| [MCP Toolbox for Databases](#mcp-toolbox-for-databases) | 1 |
| [mcp-pinot](#mcp-pinot) | 1 |
| [mcp-server-kubernetes](#mcp-server-kubernetes) | 1 |
| [mem0](#mem0) | 1 |
| [Microsoft APM](#microsoft-apm) | 1 |
| [Microsoft SharePoint Server](#microsoft-sharepoint-server) | 1 |
| [N-able N-central](#n-able-n-central) | 1 |
| [Network-AI](#network-ai) | 1 |
| [NLTK](#nltk) | 4 |
| [NVIDIA Triton Inference Server](#nvidia-triton-inference-server) | 1 |
| [Ollama](#ollama) | 3 |
| [Open WebUI](#open-webui) | 31 |
| [OpenClaw](#openclaw) | 2 |
| [pgAdmin 4](#pgadmin-4) | 1 |
| [PraisonAI](#praisonai) | 1 |
| [RAGFlow](#ragflow) | 2 |
| [Ruflo](#ruflo) | 1 |
| [SGLang](#sglang) | 9 |
| [stable-diffusion.cpp](#stable-diffusioncpp) | 1 |
| [vLLM](#vllm) | 6 |
| [WhatsApp MCP bridge](#whatsapp-mcp-bridge) | 1 |
| [Windows Active Directory](#windows-active-directory) | 1 |
| [Windows-MCP](#windows-mcp) | 1 |

## AgenticMail

| CVE or advisory | Rule | Log source |
|---|---|---|
| CVE-2026-50287 | [AgenticMail MCP HTTP Mode - Unauthenticated /mcp Exposes Master Key Tools](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/initial_access/observed_agenticmail_mcp_http_unauth_masterkey_tools_t1190.yml) | webserver |

## agno

| CVE or advisory | Rule | Log source |
|---|---|---|
| CVE-2026-10105 | [agno ClickHouse Vector Store - SQL Injection in delete\_by\_metadata](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/initial_access/observed_agno_clickhouse_metadata_sqli_t1190.yml) | clickhouse / application |

## ApostropheCMS

| CVE or advisory | Rule | Log source |
|---|---|---|
| CVE-2026-42853 | [ApostropheCMS apos create - Shell Command Injection through the Password Prompt](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/execution/observed_apostrophecms_apos_create_password_injection_t1059_004.yml) | linux / process\_creation |

## AutoGPT Platform

| CVE or advisory | Rule | Log source |
|---|---|---|
| CVE-2026-33233 | [AutoGPT Platform - RCE through Pickle Deserialization from the Redis Cache](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/execution/observed_autogpt_redis_pickle_cache_poisoning_rce_t1059_004.yml) | linux / process\_creation |

## AWS API MCP Server

| CVE or advisory | Rule | Log source |
|---|---|---|
| CVE-2026-16584 | [AWS API MCP Server - Failed Load at Startup Turns Off the Security Policy Check](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/defense_impairment/observed_aws_api_mcp_server_policy_load_failure_silent_bypass_t1685.yml) | application |

## AWS Bedrock AgentCore

| CVE or advisory | Rule | Log source |
|---|---|---|
| CVE-2026-16796 | [AWS Bedrock AgentCore install\_packages - Shell Injection through a pip Extras Group](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/execution/observed_bedrock_agentcore_install_packages_extras_metachar_injection_t1059_004.yml) | application |

## banks

| CVE or advisory | Rule | Log source |
|---|---|---|
| CVE-2026-44209 | [banks Prompt Templating - Unsandboxed Jinja2 SSTI to RCE](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/execution/observed_banks_prompt_jinja2_ssti_t1059_006.yml) | python / application |

## Claude Code

| CVE or advisory | Rule | Log source |
|---|---|---|
| CVE-2025-66479 | [Claude Code - SOCKS5 Hostname Null Byte Egress Bypass (Backslash Escape)](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/exfiltration/observed_socks5_null_byte_egress_t1048_extension.yml) | zeek / proxy |
| CVE-2025-66479 | [Claude Code - SOCKS5 Hostname Null Byte Egress Bypass](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/exfiltration/observed_socks5_null_byte_egress_t1048.yml) | zeek / proxy |
| CVE-2026-46406 | [Claude Code /copy - Symlink Created in Advance at a Predictable Path](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/privilege_escalation/observed_claude_code_copy_tmp_symlink_t1068.yml) | linux / process\_creation |
| CVE-2026-47751 | [Claude Code Action - RCE through .mcp.json from a Pull Request Head Branch](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/initial_access/observed_claude_code_action_mcp_json_pr_rce_t1195_001.yml) | github / application |
| CVE-2026-55607 | [Claude Code Worktree Named .git - Shell Configuration Overwritten Outside the Sandbox](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/persistence/observed_claude_code_worktree_git_confusion_t1546_004.yml) | macos / process\_creation |

## Code Runner MCP Server

| CVE or advisory | Rule | Log source |
|---|---|---|
| CVE-2026-5029 | [Code Runner MCP Server - Unauthenticated run-code Tool Executes Arbitrary Source](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/execution/observed_code_runner_mcp_unauth_run_code_t1059.yml) | webserver |

## Diffusers

| CVE or advisory | Rule | Log source |
|---|---|---|
| CVE-2026-65920 | [Diffusers Sharded Checkpoint - File Read through weight\_map Path Traversal (CVE-2026-65920)](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/collection/observed_diffusers_weight_map_path_traversal_t1005.yml) | file\_access |

## F5-TTS

| CVE or advisory | Rule | Log source |
|---|---|---|
| CVE-2026-43624 | [F5-TTS Finetune - Base Directory Bypass through an Absolute Project Name](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/initial_access/observed_f5_tts_finetune_project_name_traversal_t1190.yml) | webserver |

## FastGPT

| CVE or advisory | Rule | Log source |
|---|---|---|
| CVE-2026-44287 | [FastGPT Code Sandbox - Block Comment in import() Bypasses the Regex and Reaches child\_process](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/execution/observed_fastgpt_sandbox_regex_bypass_import_t1059_007.yml) | webserver |

## Flowise

| CVE or advisory | Rule | Log source |
|---|---|---|
| CVE-2025-71336 | [Flowise Custom MCP - Unsandboxed RCE through a Spoofed x-request-from Header](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/execution/observed_flowise_custom_mcp_header_spoof_rce_t1059.yml) | webserver |
| CVE-2026-69251 | [Flowise Record Manager and Memory Nodes - additionalConfig Loads Arbitrary JS through TypeORM](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/execution/observed_flowise_typeorm_datasource_entities_rce_t1059_007.yml) | application |
| CVE-2026-69252 | [Flowise Files API - Files of Other Workspaces Listed or Deleted without a Permission Check](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/impact/observed_flowise_files_endpoint_missing_permission_check_t1485.yml) | webserver |
| CVE-2026-69254 | [Flowise executeJavaScriptCode - Caller nodeVMOptions Override the Sandbox Allowlist](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/privilege_escalation/observed_flowise_nodevm_options_spread_sandbox_escape_t1068.yml) | application |
| CVE-2026-69257 | [Flowise httpSecurity - IPv4-Mapped IPv6 Address Skips the IPv4 Deny List](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/initial_access/observed_flowise_ipv4_mapped_ipv6_ssrf_bypass_t1190.yml) | linux / network\_connection |
| CVE-2026-69258 | [Flowise Prediction API - overrideConfig Injects Session and Chat History Into the Flow](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/impact/observed_flowise_overrideconfig_ungated_flow_context_injection_t1565_001.yml) | application |
| CVE-2026-69259 | [Flowise SQLite Record Manager - RCE through a Database Path Set in additionalConfig](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/initial_access/observed_flowise_sqlite_recordmanager_database_path_override_rce_t1190.yml) | application |
| CVE-2026-69262 | [Flowise Chatflow Delete - Delete Permission for One Flow Type Works on the Other](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/impact/observed_flowise_chatflow_delete_resource_type_confusion_t1485.yml) | webserver |
| CVE-2026-69263 | [Flowise MCP Launcher - npm\_config\_yes Variable Bypasses the --yes Blocklist](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/defense_impairment/observed_flowise_mcp_npm_config_yes_env_bypass_t1687.yml) | application |
| CVE-2026-69264 | [Flowise CSVAgent - Data URI Segment Escapes a Python String and Reaches the Pyodide js Bridge](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/execution/observed_flowise_csvagent_datauri_pyodide_bridge_rce_t1059_006.yml) | application |
| CVE-2026-70470 | [Flowise Python Code Validator - Unicode Homoglyphs Bypass the Blacklist](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/stealth/observed_flowise_python_validator_unicode_homoglyph_bypass_t1027_010.yml) | application |
| CVE-2026-70471 | [Flowise Custom Function Sandbox - $vars Exposes Workspace Secrets without variables:view](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/credential_access/observed_flowise_vars_injection_bypasses_permission_t1552.yml) | application |
| CVE-2026-70473 | [Flowise Upsert History - One GET Returns the Vector Store Configuration of Every Tenant](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/collection/observed_flowise_upsert_history_server_wide_disclosure_t1213.yml) | webserver |
| CVE-2026-70474 | [Flowise OAuth2 Credential Routes - Credential Looked Up by ID without a Workspace Check](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/credential_access/observed_flowise_oauth2_credential_workspace_scoping_missing_t1528.yml) | webserver |
| CVE-2026-70476 | [Flowise Organization Billing - subscriptionId Reaches the Stripe Subscription of Another Tenant](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/privilege_escalation/observed_flowise_stripe_subscription_idor_t1068.yml) | webserver |
| CVE-2026-70478 | [Flowise OAuth2 Credential Refresh - Unauthenticated Endpoint Returns the access\_token](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/credential_access/observed_flowise_oauth2_refresh_whitelisted_token_leak_t1528.yml) | webserver |

## Flyto2 Core

| CVE or advisory | Rule | Log source |
|---|---|---|
| CVE-2026-67424 | [Flyto2 Core Guarded HTTP Modules - Redirect to an Internal Address Skips the SSRF Guard](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/initial_access/observed_flyto2_http_redirect_ssrf_revalidation_gap_t1190.yml) | linux / network\_connection |
| CVE-2026-67427 | [Flyto2 Core Workflow Engine - ${env.VAR} Reads Host Secrets the env.get Denylist Blocks](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/credential_access/observed_flyto2_env_interpolation_denylist_bypass_t1552.yml) | webserver |
| CVE-2026-67428 | [Flyto2 Core Sibling Modules - HTTP Requests Sent without an SSRF Guard](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/initial_access/observed_flyto2_sibling_modules_missing_ssrf_guard_t1190.yml) | webserver |
| CVE-2026-67429 | [Flyto2 Core image.download - Downloaded File Written Outside the Sandbox](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/command_and_control/observed_flyto2_image_download_arbitrary_file_write_t1105.yml) | webserver |

## GitHub Copilot

| CVE or advisory | Rule | Log source |
|---|---|---|
| CVE-2025-66389 | [GitHub Copilot fetchPage - Workspace Boundary Bypass through a file:// Address](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/collection/observed_github_copilot_fetchpage_file_uri_exfil_t1005.yml) | windows / file\_access |

## GitLab MCP Server

| CVE or advisory | Rule | Log source |
|---|---|---|
| CVE-2026-44895 | [GitLab MCP Server - Unauthenticated Changes Made with the PAT of the Server](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/initial_access/observed_gitlab_mcp_server_unauth_pat_abuse_t1190.yml) | webserver |

## Gogs

| CVE or advisory | Rule | Log source |
|---|---|---|
| none | [Gogs Rebase - RCE through --exec Argument Injection](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/execution/observed_gogs_rebase_rce_t1059_004.yml) | linux / process\_creation |

## GPT-SoVITS

| CVE or advisory | Rule | Log source |
|---|---|---|
| CVE-2026-63766 | [GPT-SoVITS WebUI - Command Injection through a Gradio Textbox](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/execution/observed_gpt_sovits_webui_shell_injection_t1059_004.yml) | linux / process\_creation |

## Gradio

| CVE or advisory | Rule | Log source |
|---|---|---|
| CVE-2026-49119 | [Gradio FileExplorer - Path Traversal Out of root\_dir](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/collection/observed_gradio_fileexplorer_path_traversal_t1005.yml) | webserver |
| CVE-2026-59806 | [Gradio file\_fetch - Unvalidated Redirect Reaches Cloud Instance Metadata](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/initial_access/observed_gradio_file_fetch_ssrf_metadata_t1190.yml) | webserver |

## Jellyfin

| CVE or advisory | Rule | Log source |
|---|---|---|
| CVE-2026-35033 | [Jellyfin FFmpeg Argument Injection - File Read through drawtext textfile (CVE-2026-35033)](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/initial_access/observed_jellyfin_ffmpeg_arg_injection_lfi_t1190.yml) | process\_creation |

## Kestra

| CVE or advisory | Rule | Log source |
|---|---|---|
| CVE-2026-49869 | [Kestra Write Request Whose Path Ends in Configs](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/initial_access/observed_kestra_write_to_path_ending_in_configs_t1190.yml) | webserver |

## Kong Konnect MCP Server

| CVE or advisory | Rule | Log source |
|---|---|---|
| CVE-2026-13341 | [Kong Konnect MCP Server - Indirect Prompt Injection in Analytics Metadata and Path Manipulation](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/initial_access/observed_kong_konnect_mcp_indirect_prompt_injection_t1190.yml) | webserver |

## Langflow

| CVE or advisory | Rule | Log source |
|---|---|---|
| CVE-2025-3248, CVE-2026-0770, CVE-2026-9198 | [Langflow Code Check Called by a Client That Is Not a Browser](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/initial_access/observed_langflow_validate_code_from_script_client_t1190.yml) | webserver |
| CVE-2026-33017 | [Langflow Public Flow Built from a Definition Sent by a Script](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/initial_access/observed_langflow_public_build_with_flow_definition_t1190.yml) | webserver |

## Langflow, LiteLLM, n8n, Flowise, Node-RED and Open WebUI (server process)

| CVE or advisory | Rule | Log source |
|---|---|---|
| none | [AI Application Server Runs Reconnaissance, a Download or a Hidden Command](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/execution/observed_ai_app_server_shell_recon_or_download_t1059_004.yml) | linux / process\_creation |

## Langroid

| CVE or advisory | Rule | Log source |
|---|---|---|
| CVE-2026-25879 | [Langroid SQLChatAgent - RCE through LLM-Generated COPY FROM PROGRAM SQL](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/execution/observed_langroid_sqlchatagent_llm_rce_t1059.yml) | database / application |

## LiteLLM

| CVE or advisory | Rule | Log source |
|---|---|---|
| CVE-2026-42208 | [LiteLLM Key Lookup with Added SQL in the PostgreSQL Log](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/initial_access/observed_litellm_key_lookup_carries_added_sql_t1190.yml) | postgresql / application |
| none | [cook.pth Written Into a Python Library Directory](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/persistence/observed_litellm_cook_pth_in_site_packages_t1546_018.yml) | linux / file\_event |

## LM Studio

| CVE or advisory | Rule | Log source |
|---|---|---|
| CVE-2026-119979 | [LM Studio Writes an MCP Bridge Configuration](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/persistence/observed_lmstudio_writes_mcp_bridge_config_t1546.yml) | file\_event |

## marimo

| CVE or advisory | Rule | Log source |
|---|---|---|
| CVE-2026-39987 | [Marimo Terminal Socket Opened by a Client That Is Not a Browser](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/initial_access/observed_marimo_terminal_socket_from_script_client_t1190.yml) | webserver |

## MaxKB

| CVE or advisory | Rule | Log source |
|---|---|---|
| CVE-2026-39418 | [MaxKB Code Sandbox - sendto() with MSG\_FASTOPEN Bypasses the connect() Hook](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/defense_impairment/observed_maxkb_sendto_fastopen_sandbox_bypass_t1687.yml) | linux / network\_connection |
| CVE-2026-39419 | [MaxKB Code Sandbox - Tool Result Forged through Frame Introspection](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/stealth/observed_maxkb_frame_introspection_result_spoofing_t1036.yml) | python / application |

## MCP database servers (any)

| CVE or advisory | Rule | Log source |
|---|---|---|
| none | [MCP Database Server SQL Abuse - Read-Only Bypass by File Write through DuckDB COPY TO](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/impact/template_t1565_mcp_db_sql_readonly_write_bypass.yml) | mcp\_db\_server / application |
| none | [MCP Database Server SQL Abuse - SSRF to Internal or Cloud Metadata Target through DuckDB httpfs](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/credential_access/template_t1552_005_mcp_db_sql_ssrf_internal_metadata_target.yml) | mcp\_db\_server / application |
| none | [MCP Database Server SQL Abuse - Sensitive Local File Read through DuckDB read\_text or read\_blob](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/credential_access/template_t1005_mcp_db_sql_lfi_local_file_read.yml) | mcp\_db\_server / application |

## MCP servers with OAuth (any)

| CVE or advisory | Rule | Log source |
|---|---|---|
| CVE-2026-142275, CVE-2026-149207, CVE-2026-151213, CVE-2026-157282, CVE-2026-68556, CVE-2026-72002, CVE-2026-92614 | [MCP OAuth Authorize Request with an Unlisted Redirect Address](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/credential_access/template_t1528_mcp_oauth_authorize_unlisted_redirect.yml) | webserver |

## MCP Toolbox for Databases

| CVE or advisory | Rule | Log source |
|---|---|---|
| CVE-2026-11719 | [MCP Toolbox for Databases - Scope Check Bypass through a Protocol Downgrade](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/privilege_escalation/observed_mcp_toolbox_protocol_downgrade_scope_bypass_t1068.yml) | webserver |

## mcp-pinot

| CVE or advisory | Rule | Log source |
|---|---|---|
| CVE-2026-49257 | [mcp-pinot - Unauthenticated Access to the Pinot Cluster through a 0.0.0.0 Bind](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/initial_access/observed_mcp_pinot_unauth_confused_deputy_t1190.yml) | webserver |

## mcp-server-kubernetes

| CVE or advisory | Rule | Log source |
|---|---|---|
| CVE-2026-47250 | [mcp-server-kubernetes - Instruction Planted in a Log Sends Out the Bearer Token](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/credential_access/observed_mcp_kubernetes_log_injection_token_exfil_t1528.yml) | linux / process\_creation |

## mem0

| CVE or advisory | Rule | Log source |
|---|---|---|
| CVE-2026-59706 | [mem0 Config API - Unauthenticated API Key Disclosure and SSRF through the Ollama URL](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/credential_access/observed_mem0_unauth_config_apikey_ssrf_t1552.yml) | webserver |

## Microsoft APM

| CVE or advisory | Rule | Log source |
|---|---|---|
| CVE-2026-45539 | [Microsoft APM - Symlinked Prompt or Agent File Followed Into Deploy Directories](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/initial_access/observed_microsoft_apm_symlink_dereference_deploy_t1195_001.yml) | linux / process\_creation |

## Microsoft SharePoint Server

| CVE or advisory | Rule | Log source |
|---|---|---|
| CVE-2026-58644 | [SharePoint Server RCE - w3wp.exe Starts a Shell or Script Interpreter (CVE-2026-58644)](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/initial_access/observed_sharepoint_cve_2026_58644_w3wp_shell_spawn_t1190.yml) | windows / process\_creation |

## N-able N-central

| CVE or advisory | Rule | Log source |
|---|---|---|
| CVE-2026-18577 | [N-able N-central Exploitation - svchost Masquerade and Cloudflared Persistence (CVE-2026-18577)](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/command_and_control/observed_ncentral_cve_2026_18577_cloudflared_persistence_t1572.yml) | windows / process\_creation |

## Network-AI

| CVE or advisory | Rule | Log source |
|---|---|---|
| CVE-2026-48814 | [Network-AI MCP SSE Server - Authorization Bypass through an Empty Default Secret](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/initial_access/observed_network_ai_empty_default_secret_t1190.yml) | webserver |

## NLTK

| CVE or advisory | Rule | Log source |
|---|---|---|
| CVE-2026-12061 | [NLTK ReviewsCorpusReader - Regex Backtracking on a Line without Brackets](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/impact/observed_nltk_reviews_corpus_reader_redos_t1499_004.yml) | application |
| CVE-2026-12072 | [NLTK NKJPCorpusReader - Built-in open() Bypasses the pathsec Sandbox](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/collection/observed_nltk_nkjp_corpus_reader_path_traversal_t1005.yml) | application |
| CVE-2026-12074 | [NLTK FramenetCorpusReader - Frame Name Used for Path Traversal Past pathsec](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/collection/observed_nltk_framenet_corpus_reader_path_traversal_t1005.yml) | application |
| CVE-2026-12075 | [NLTK pathsec - Python Invocation That Names NLTK Loading (Base)](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/initial_access/observed_nltk_pathsec_dns_rebind_ssrf_bypass_t1190.yml) | linux / process\_creation |

## NVIDIA Triton Inference Server

| CVE or advisory | Rule | Log source |
|---|---|---|
| CVE-2026-47487 | [NVIDIA Triton MLflow Plugin - Path Traversal through the Model Name](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/collection/observed_nvidia_triton_mlflow_model_name_traversal_t1005.yml) | linux / process\_creation |

## Ollama

| CVE or advisory | Rule | Log source |
|---|---|---|
| CVE-2026-103663 | [Ollama Server Writes a File Into Its Own Library Directory](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/initial_access/observed_ollama_write_under_library_dir_t1190.yml) | linux / file\_event |
| CVE-2026-42248, CVE-2026-42249 | [Ollama for Windows - Unsigned Update Written to Startup through Path Traversal](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/persistence/observed_ollama_windows_update_rce_startup_t1547_001.yml) | windows / file\_event |
| CVE-2026-7482 | [Ollama GGUF Quantization - Heap Out-of-Bounds Read Exfiltrated by Model Push](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/collection/observed_ollama_gguf_heap_overread_exfil_t1005.yml) | webserver |

## Open WebUI

| CVE or advisory | Rule | Log source |
|---|---|---|
| CVE-2026-54006 | [Open WebUI Calendar Event Update - Event Moved Into the Calendar of Another Owner](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/impact/observed_open_webui_calendar_event_destination_bypass_t1565_001.yml) | webserver |
| CVE-2026-54007 | [Open WebUI postMessage - Cross-Site Navigation to the Application (Base)](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/initial_access/observed_open_webui_cross_origin_postmessage_prompt_injection_t1189.yml) | webserver |
| CVE-2026-54009 | [Open WebUI Chat Completions - File of Another User Read through image\_url](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/collection/observed_open_webui_image_url_file_id_ocr_exfil_t1213.yml) | open\_webui / application |
| CVE-2026-54010 | [Open WebUI Shared Chat - Chat Shared (Base)](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/collection/observed_open_webui_shared_chat_file_ownership_bypass_t1213.yml) | open\_webui / application |
| CVE-2026-54011 | [Open WebUI Mermaid Preview - Loose Security Level Renders Attacker SVG or JS](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/execution/observed_open_webui_mermaid_loose_security_xss_t1059_007.yml) | open\_webui / application |
| CVE-2026-54013 | [Open WebUI Model Profile Image - Unchecked SVG Enables Account Takeover](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/execution/observed_open_webui_model_profile_svg_xss_takeover_t1059_007.yml) | open\_webui / application |
| CVE-2026-54014 | [Open WebUI Cache File Serving - Path Prefix Check without a Trailing Separator](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/collection/observed_open_webui_cache_serve_prefix_traversal_t1005.yml) | webserver |
| CVE-2026-54018, CVE-2026-70479 | [Open WebUI Playwright Web Loader - Browser Connects to an Internal Address](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/initial_access/observed_open_webui_playwright_internal_connection_t1190.yml) | linux / network\_connection |
| CVE-2026-54019 | [Open WebUI Milvus Multitenancy - Expression Injection through the Collection Name](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/initial_access/observed_open_webui_milvus_collection_name_injection_t1190.yml) | webserver |
| CVE-2026-54020 | [Open WebUI - DNS Answer with a Public Address (Base)](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/initial_access/observed_open_webui_dns_rebind_toctou_ssrf_t1190.yml) | dns\_query |
| CVE-2026-54021 | [Open WebUI - url\_idx Reaches an Ollama Backend the Admin Disabled](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/privilege_escalation/observed_open_webui_url_idx_backend_bypass_t1068.yml) | webserver |
| CVE-2026-59217 | [Open WebUI File Upload - knowledge\_id Link Skips the Write Access Check](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/impact/observed_open_webui_upload_knowledge_id_writeaccess_bypass_t1565_001.yml) | webserver |
| CVE-2026-59218 | [Open WebUI Sign-in - Request (Base)](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/discovery/observed_open_webui_signin_timing_account_enumeration_t1087.yml) | open\_webui / authentication |
| CVE-2026-59219 | [Open WebUI Realtime Auth - Sign-out (Base)](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/lateral_movement/observed_open_webui_realtime_revoked_jwt_accepted_t1550_001.yml) | open\_webui / application |
| CVE-2026-59220 | [Open WebUI Skill Mention Parsing - Regex Backtracking on an Unclosed \<$](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/impact/observed_open_webui_skill_mention_regex_redos_t1499_004.yml) | open\_webui / application |
| CVE-2026-59221 | [Open WebUI Terminal Proxy - Path Traversal through Ninefold Percent-Encoding](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/initial_access/observed_open_webui_terminal_proxy_9x_encoding_traversal_bypass_t1190.yml) | webserver |
| CVE-2026-59224 | [Open WebUI Terminal Proxy - Identity Spoofing through session\_id Query Injection](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/privilege_escalation/observed_open_webui_terminal_identity_spoofing_unsigned_forward_t1068.yml) | open\_webui / application |
| CVE-2026-59225 | [Open WebUI Task Endpoints - Restricted Model Reached through an Arena Model](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/privilege_escalation/observed_open_webui_arena_task_endpoint_submodel_bypass_t1068.yml) | webserver |
| CVE-2026-59227 | [Open WebUI Image Edit - Global Switch and User Permission Not Checked](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/privilege_escalation/observed_open_webui_image_edit_permission_check_missing_t1068.yml) | webserver |
| CVE-2026-59714 | [Open WebUI Chat Completions - Message Overwritten in a Channel the Caller Cannot Access](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/impact/observed_open_webui_channel_message_cross_channel_overwrite_t1565_001.yml) | open\_webui / application |
| CVE-2026-70480 | [Open WebUI Vega Chart Rendering - Attacker-Chosen GET through the Resource Loader](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/initial_access/observed_open_webui_vega_resource_loader_ssrf_t1190.yml) | open\_webui / application |
| CVE-2026-70482 | [Open WebUI OAuth Token Exchange - Provider Token Accepted without an Audience Check](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/lateral_movement/observed_open_webui_oauth_token_exchange_audience_confusion_t1550_001.yml) | webserver |
| CVE-2026-70484 | [Open WebUI Chat Completions - Features Flag Bypasses the Image Generation Permission](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/privilege_escalation/observed_open_webui_chat_features_image_gen_permission_bypass_t1068.yml) | open\_webui / application |
| CVE-2026-70485 | [Open WebUI URL Ingest - NAT64-Wrapped IPv4 Address Bypasses the SSRF Filter](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/initial_access/observed_open_webui_nat64_ipv6_transition_ssrf_t1190.yml) | webserver |
| CVE-2026-70486 | [Open WebUI Terminal File Preview - Iframe Allows Scripts and Same Origin](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/execution/observed_open_webui_terminal_preview_iframe_sandbox_t1059_007.yml) | webserver |
| CVE-2026-70488 | [Open WebUI Knowledge Sync Cleanup - Write Access to One Knowledge Base Deletes from Another](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/impact/observed_open_webui_sync_cleanup_cross_kb_delete_t1485.yml) | webserver |
| CVE-2026-70489 | [Open WebUI Automation Recurrence - Minutely Rule from a Fixed Date Blocks the Server](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/impact/observed_open_webui_automation_recurrence_dos_t1499_004.yml) | open\_webui / application |
| CVE-2026-70491 | [Open WebUI Tools API - Response Leaks Tool Source and Embedded Credentials](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/credential_access/observed_open_webui_tool_source_field_readmission_t1552.yml) | webserver |
| CVE-2026-70492 | [Open WebUI KatexRenderer - Stack Overflow Fallback Renders Math Source as HTML](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/execution/observed_open_webui_katex_stack_overflow_xss_t1059_007.yml) | open\_webui / application |
| CVE-2026-70493 | [Open WebUI Knowledge Search - Regex Backtracking Pins a Worker](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/impact/observed_open_webui_knowledge_search_catastrophic_backtrack_dos_t1499_004.yml) | open\_webui / application |
| CVE-2026-70494 | [Open WebUI Folders - Collaborator with Write Access Deletes Chats of the Owner](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/impact/observed_open_webui_folder_delete_ownership_bypass_t1485.yml) | webserver |

## OpenClaw

| CVE or advisory | Rule | Log source |
|---|---|---|
| CVE-2026-53840 | [OpenClaw MCP - Custom Headers Forwarded Across a Cross-Origin Redirect](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/credential_access/observed_openclaw_mcp_header_redirect_leak_t1528.yml) | proxy |
| none | [ClawHavoc - Skill Installed from ClawHub (Base)](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/initial_access/observed_clawhavoc_claude_skills_t1195_001.yml) | macos / process\_creation |

## pgAdmin 4

| CVE or advisory | Rule | Log source |
|---|---|---|
| CVE-2026-12045 | [pgAdmin 4 AI Assistant - Multi-Statement Bypass of the READ ONLY Transaction](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/initial_access/observed_pgadmin_ai_assistant_readonly_bypass_t1190.yml) | postgresql / application |

## PraisonAI

| CVE or advisory | Rule | Log source |
|---|---|---|
| CVE-2026-48168 | [PraisonAI Claude Workflow - Pull Request Head Fetched by a Step Script (Base)](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/execution/observed_praisonai_claude_gha_branch_injection_t1059_004.yml) | linux / process\_creation |

## RAGFlow

| CVE or advisory | Rule | Log source |
|---|---|---|
| CVE-2026-45312 | [RAGFlow Canvas - Unsandboxed Jinja2 SSTI in the Citation Prompt Generator](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/execution/observed_ragflow_canvas_jinja2_ssti_t1059_006.yml) | webserver |
| CVE-2026-58579 | [RAGFlow Agent Pipeline - Stored XSS through a DSL Node Name](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/execution/observed_ragflow_agent_node_name_stored_xss_t1059_007.yml) | webserver |

## Ruflo

| CVE or advisory | Rule | Log source |
|---|---|---|
| CVE-2026-59726 | [Ruflo MCP Bridge - Unauthenticated tools/call to terminal\_execute](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/initial_access/observed_ruflo_mcp_bridge_unauth_terminal_execute_t1190.yml) | webserver |

## SGLang

| CVE or advisory | Rule | Log source |
|---|---|---|
| CVE-2026-111391 | [SGLang Dumper Configure Endpoint Called](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/execution/observed_sglang_dumper_configure_eval_t1059_006.yml) | webserver |
| CVE-2026-112267 | [SGLang Bootstrap Route Request at a Web Server](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/initial_access/observed_sglang_bootstrap_route_probe_t1190.yml) | webserver |
| CVE-2026-112268 | [SGLang Router HA Mesh Shutdown Requested](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/impact/observed_sglang_router_ha_shutdown_t1489.yml) | webserver |
| CVE-2026-14890 | [SGLang Expert Backup ZeroMQ PULL Socket - Unauthenticated Deserialization](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/initial_access/observed_sglang_expert_backup_zeromq_pull_rce_t1190.yml) | linux / network\_connection |
| CVE-2026-15969, CVE-2026-86793 | [SGLang Tensor Upload - Unauthenticated RCE Past the SafeUnpickler Denylist](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/execution/observed_sglang_lora_adapter_safeunpickler_bypass_rce_t1059_006.yml) | webserver |
| CVE-2026-15971 | [SGLang Dumper Subsystem - Sandbox Escape RCE through the Optional Debug Port](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/execution/observed_sglang_dumper_subsystem_sandbox_escape_t1059_006.yml) | linux / process\_creation |
| CVE-2026-15976 | [SGLang update\_weights\_from\_disk - Pickle RCE through the torch.load Fallback](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/execution/observed_sglang_weights_from_disk_pickle_rce_t1059_006.yml) | webserver |
| CVE-2026-15977 | [SGLang /server\_info - API Keys and SSL Keyfile Paths Returned](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/credential_access/observed_sglang_server_info_credential_leak_t1552.yml) | webserver |
| CVE-2026-15978 | [SGLang Weight Transfer - Model Weights Read or Replaced without an API Key](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/exfiltration/observed_sglang_nccl_weight_broadcast_exfil_t1048.yml) | webserver |

## stable-diffusion.cpp

| CVE or advisory | Rule | Log source |
|---|---|---|
| CVE-2026-47748, CVE-2026-47749, CVE-2026-47750 | [stable-diffusion.cpp Started with a Pickle .ckpt Model (CVE-2026-47748, CVE-2026-47749, CVE-2026-47750)](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/execution/observed_stable_diffusion_cpp_ckpt_model_load_t1203.yml) | linux / process\_creation |

## vLLM

| CVE or advisory | Rule | Log source |
|---|---|---|
| CVE-2026-115915 | [vLLM Process Starts Ghostscript](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/initial_access/observed_vllm_image_decoder_spawns_ghostscript_t1190.yml) | linux / process\_creation |
| CVE-2026-41523 | [vLLM Activation Function Loading - Security Check Disabled by python -O](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/execution/observed_vllm_assert_security_check_optimized_mode_rce_t1203.yml) | linux / process\_creation |
| CVE-2026-54233 | [vLLM Audio Transcription - Size Limit Ignores the Decoded Audio](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/impact/observed_vllm_audio_decompression_bomb_t1499_004.yml) | webserver |
| CVE-2026-55514 | [vLLM Completions - Request with Prompt Embeddings Crashes EngineCore on an M-RoPE Model](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/impact/observed_vllm_mrope_prompt_embeds_assertion_crash_t1499_004.yml) | webserver |
| CVE-2026-55574 | [vLLM structured\_outputs.regex - Adversarial Regex Hangs an Inference Worker](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/impact/observed_vllm_structured_outputs_regex_redos_t1499_004.yml) | vllm / application |
| CVE-2026-55646 | [vLLM Audio Transcription Upload - File Held in Memory Before the Size Check](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/impact/observed_vllm_audio_upload_pre_limit_memory_exhaustion_t1499_004.yml) | webserver |

## WhatsApp MCP bridge

| CVE or advisory | Rule | Log source |
|---|---|---|
| CVE-2026-46555 | [WhatsApp MCP Bridge - Unauthenticated File Read through media\_path Traversal](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/collection/observed_whatsapp_mcp_bridge_path_traversal_t1005.yml) | webserver |

## Windows Active Directory

| CVE or advisory | Rule | Log source |
|---|---|---|
| CVE-2021-42278, CVE-2021-42287 | [Computer Account Renamed without a Trailing $ (noPac, CVE-2021-42278 and CVE-2021-42287)](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/initial_access/template_t1078_002_domain_account_exploitation_nopac_cve_2021_42278_42287.yml) | windows / security |

## Windows-MCP

| CVE or advisory | Rule | Log source |
|---|---|---|
| CVE-2026-48989 | [Windows-MCP - PowerShell Tool Reachable through Wildcard CORS](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/execution/observed_windows_mcp_wildcard_cors_powershell_t1059_001.yml) | windows / process\_creation |
