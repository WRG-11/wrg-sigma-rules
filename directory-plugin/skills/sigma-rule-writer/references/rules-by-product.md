# Rules by product

132 of the 412 rules here are about one of these 54 products or product types. The other rules are not listed.

A rule can be about a flaw that nobody has been seen using. Its description says which one it is, and its `falsepositives:` block says what else can match. "none" means there is no CVE or advisory number in the rule's title or tags.

The links go to `rules/`, which holds 388 files: the 412 in `resources/examples/` minus 24 templates that repeat the detection of an `observed_*` rule.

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
| [Claude Code](#claude-code) | 6 |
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
| [Langflow, LiteLLM and n8n (server process)](#langflow-litellm-and-n8n-server-process) | 1 |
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
| [OpenClaw](#openclaw) | 1 |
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
| CVE-2026-50287 | [AgenticMail MCP HTTP mode -- T1190 unauthenticated /mcp exposes master-key tools](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/initial_access/observed_agenticmail_mcp_http_unauth_masterkey_tools_t1190.yml) | webserver |

## agno

| CVE or advisory | Rule | Log source |
|---|---|---|
| CVE-2026-10105 | [agno ClickHouse vector store -- T1059 unsafe f-string metadata SQL injection in delete\_by\_metadata](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/execution/observed_agno_clickhouse_metadata_sqli_t1059.yml) | clickhouse / application |

## ApostropheCMS

| CVE or advisory | Rule | Log source |
|---|---|---|
| CVE-2026-42853 | [ApostropheCMS apos create -- T1059.004 password-prompt shell command injection](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/execution/observed_apostrophecms_apos_create_password_injection_t1059_004.yml) | linux / process\_creation |

## AutoGPT Platform

| CVE or advisory | Rule | Log source |
|---|---|---|
| CVE-2026-33233 | [AutoGPT Platform -- T1059 Redis cache pickle deserialization RCE](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/execution/observed_autogpt_redis_pickle_cache_poisoning_rce_t1059.yml) | linux / process\_creation |

## AWS API MCP Server

| CVE or advisory | Rule | Log source |
|---|---|---|
| CVE-2026-16584 | [AWS API MCP Server -- T1685 a startup policy-load failure silently disables the per-request security-policy gate for the process lifetime](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/defense_impairment/observed_aws_api_mcp_server_policy_load_failure_silent_bypass_t1685.yml) | application |

## AWS Bedrock AgentCore

| CVE or advisory | Rule | Log source |
|---|---|---|
| CVE-2026-16796 | [AWS Bedrock AgentCore install\_packages -- T1059 unescaped extras group smuggles shell metacharacters into a pip install command](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/execution/observed_bedrock_agentcore_install_packages_extras_metachar_injection_t1059.yml) | application |

## banks

| CVE or advisory | Rule | Log source |
|---|---|---|
| CVE-2026-44209 | [banks (LLM prompt templating) -- T1059 unsandboxed Jinja2 SSTI to RCE](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/execution/observed_banks_prompt_jinja2_ssti_t1059.yml) | python / application |

## Claude Code

| CVE or advisory | Rule | Log source |
|---|---|---|
| CVE-2025-66479 | [SOCKS5 hostname null-byte egress (backslash-escape extension) -- T1041 Claude Code v2.0.24-v2.1.89 bypass (extension of observed\_socks5\_null\_byte\_egress\_t1041)](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/exfiltration/observed_socks5_null_byte_egress_t1041_extension.yml) | zeek / proxy |
| CVE-2025-66479 | [SOCKS5 hostname null-byte egress -- T1041 Claude Code v2.0.24-v2.1.89 bypass (Anthropic silent fix v2.1.90)](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/exfiltration/observed_socks5_null_byte_egress_t1041.yml) | zeek / proxy |
| CVE-2026-46406 | [Claude Code /copy -- T1552 predictable-path symlink pre-creation local disclosure/overwrite](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/credential_access/observed_claude_code_copy_tmp_symlink_t1552.yml) | linux / process\_creation |
| CVE-2026-47751 | [Claude Code Action -- T1195.002 malicious .mcp.json from PR head branch RCE](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/initial_access/observed_claude_code_action_mcp_json_pr_rce_t1195_002.yml) | github / application |
| CVE-2026-55607 | [Claude Code worktree ".git" naming -- T1546.004 sandbox-escaping shell config overwrite](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/persistence/observed_claude_code_worktree_git_confusion_t1546_004.yml) | macos / process\_creation |
| none | [ClawHavoc Claude Code Skills -- skill install/egress touchpoint (base)](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/initial_access/observed_clawhavoc_claude_skills_t1195_002.yml) | windows / process\_creation |

## Code Runner MCP Server

| CVE or advisory | Rule | Log source |
|---|---|---|
| CVE-2026-5029 | [Code Runner MCP Server -- T1059 unauthenticated run-code tool executes arbitrary source](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/execution/observed_code_runner_mcp_unauth_run_code_t1059.yml) | webserver |

## Diffusers

| CVE or advisory | Rule | Log source |
|---|---|---|
| CVE-2026-65920 | [Diffusers Sharded-Checkpoint weight\_map Path Traversal Arbitrary File Read -- CVE-2026-65920 (T1005)](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/collection/observed_diffusers_weight_map_path_traversal_t1005.yml) | file\_access |

## F5-TTS

| CVE or advisory | Rule | Log source |
|---|---|---|
| CVE-2026-43624 | [F5-TTS finetune -- T1005 project\_name os.path.join absolute-path base-dir bypass](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/collection/observed_f5_tts_finetune_project_name_traversal_t1005.yml) | webserver |

## FastGPT

| CVE or advisory | Rule | Log source |
|---|---|---|
| CVE-2026-44287 | [FastGPT code sandbox -- T1059.007 block-comment regex bypass on dynamic import() reaches child\_process](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/execution/observed_fastgpt_sandbox_regex_bypass_import_t1059_007.yml) | webserver |

## Flowise

| CVE or advisory | Rule | Log source |
|---|---|---|
| CVE-2025-71336 | [Flowise Custom MCP -- T1059 x-request-from header spoof unsandboxed RCE](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/execution/observed_flowise_custom_mcp_header_spoof_rce_t1059.yml) | webserver |
| CVE-2026-69251 | [Flowise record-manager and memory nodes -- T1059 additionalConfig grants full TypeORM DataSource control, entities loads arbitrary JS](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/execution/observed_flowise_typeorm_datasource_entities_rce_t1059.yml) | application |
| CVE-2026-69252 | [Flowise files API -- T1485 a feature-flag gate with no permission check lets any API key list and delete other workspaces' files](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/impact/observed_flowise_files_endpoint_missing_permission_check_t1485.yml) | webserver |
| CVE-2026-69254 | [Flowise executeJavaScriptCode -- T1611 caller-supplied nodeVMOptions spread overrides the sandbox's require allowlist](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/privilege_escalation/observed_flowise_nodevm_options_spread_sandbox_escape_t1611.yml) | application |
| CVE-2026-69257 | [Flowise httpSecurity -- T1190 an ipaddr.js kind() mismatch skips every IPv4 deny-list CIDR check for IPv4-mapped IPv6 addresses](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/initial_access/observed_flowise_ipv4_mapped_ipv6_ssrf_bypass_t1190.yml) | linux / network\_connection |
| CVE-2026-69258 | [Flowise prediction API -- T1565.001 overrideConfig spreads unchecked into flow execution context, enabling session hijack and chat-history injection](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/impact/observed_flowise_overrideconfig_ungated_flow_context_injection_t1565_001.yml) | application |
| CVE-2026-69259 | [Flowise SQLite Record Manager -- T1059 additionalConfig spread overwrites the database path, planted content becomes a config-file RCE](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/execution/observed_flowise_sqlite_recordmanager_database_path_override_rce_t1059.yml) | application |
| CVE-2026-69262 | [Flowise chatflow delete -- T1485 either delete permission deletes either flow type, RBAC domains are not bound to resource type](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/impact/observed_flowise_chatflow_delete_resource_type_confusion_t1485.yml) | webserver |
| CVE-2026-69263 | [Flowise MCP launcher -- T1685 npm\_config\_yes environment variable reproduces the --yes flag the patched blocklist only checks by name](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/defense_impairment/observed_flowise_mcp_npm_config_yes_env_bypass_t1685.yml) | application |
| CVE-2026-69264 | [Flowise CSVAgent -- T1059 an attacker-controlled data URI segment escapes a Python string literal and reaches Pyodide's js bridge](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/execution/observed_flowise_csvagent_datauri_pyodide_bridge_rce_t1059.yml) | application |
| CVE-2026-70470 | [Flowise Python code validator -- T1027 mathematical bold Unicode homoglyphs slip past an ASCII-only word-boundary blacklist](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/stealth/observed_flowise_python_validator_unicode_homoglyph_bypass_t1027.yml) | application |
| CVE-2026-70471 | [Flowise custom-function sandbox -- T1552 $vars is pre-populated with every workspace secret regardless of the caller's variables:view permission](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/credential_access/observed_flowise_vars_injection_bypasses_permission_t1552.yml) | application |
| CVE-2026-70473 | [Flowise upsert-history -- T1005 a single unscoped GET returns every tenant's vector-store configuration in one response](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/collection/observed_flowise_upsert_history_server_wide_disclosure_t1005.yml) | webserver |
| CVE-2026-70474 | [Flowise OAuth2 credential routes -- T1552 three handlers look up credentials by id alone, two are whitelisted from auth entirely](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/credential_access/observed_flowise_oauth2_credential_workspace_scoping_missing_t1552.yml) | webserver |
| CVE-2026-70476 | [Flowise organization billing -- T1548 attacker-supplied subscriptionId reaches another tenant's Stripe subscription](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/privilege_escalation/observed_flowise_stripe_subscription_idor_t1548.yml) | webserver |
| CVE-2026-70478 | [Flowise OAuth2 credential refresh -- T1528 an unauthenticated, whitelisted endpoint returns the live access\_token in its response body](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/credential_access/observed_flowise_oauth2_refresh_whitelisted_token_leak_t1528.yml) | webserver |

## Flyto2 Core

| CVE or advisory | Rule | Log source |
|---|---|---|
| CVE-2026-67424 | [Flyto2 Core guarded HTTP modules -- T1190 SSRF guard validates only the initial URL, aiohttp follows the 302 into internal space](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/initial_access/observed_flyto2_http_redirect_ssrf_revalidation_gap_t1190.yml) | linux / network\_connection |
| CVE-2026-67427 | [Flyto2 Core workflow engine -- T1552 ${env.VAR} interpolation reads any host secret the env.get denylist was meant to block](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/credential_access/observed_flyto2_env_interpolation_denylist_bypass_t1552.yml) | webserver |
| CVE-2026-67428 | [Flyto2 Core sibling modules -- T1190 numerous HTTP-emitting modules carry an inert SSRF metadata tag and call no guard at all](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/initial_access/observed_flyto2_sibling_modules_missing_ssrf_guard_t1190.yml) | webserver |
| CVE-2026-67429 | [Flyto2 Core image.download -- T1105 attacker-hosted bytes land outside the sandbox because the path check's base is caller-controlled](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/command_and_control/observed_flyto2_image_download_arbitrary_file_write_t1105.yml) | webserver |

## GitHub Copilot

| CVE or advisory | Rule | Log source |
|---|---|---|
| CVE-2025-66389 | [GitHub Copilot fetchPage -- T1005 file:// URI workspace-boundary bypass + JSON-schema exfiltration](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/collection/observed_github_copilot_fetchpage_file_uri_exfil_t1005.yml) | windows / file\_access |

## GitLab MCP Server

| CVE or advisory | Rule | Log source |
|---|---|---|
| CVE-2026-44895 | [GitLab MCP Server -- T1190 no-host-bind unauthenticated PAT-backed mutation endpoint](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/initial_access/observed_gitlab_mcp_server_unauth_pat_abuse_t1190.yml) | webserver |

## Gogs

| CVE or advisory | Rule | Log source |
|---|---|---|
| none | [Gogs Rebase RCE (argument injection via --exec) -- T1059](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/execution/observed_gogs_rebase_rce_t1059.yml) | linux / process\_creation |

## GPT-SoVITS

| CVE or advisory | Rule | Log source |
|---|---|---|
| CVE-2026-63766 | [GPT-SoVITS webui -- T1059 Gradio textbox shell=True command injection](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/execution/observed_gpt_sovits_webui_shell_injection_t1059.yml) | linux / process\_creation |

## Gradio

| CVE or advisory | Rule | Log source |
|---|---|---|
| CVE-2026-49119 | [Gradio FileExplorer -- T1005 os.path.join root\_dir prefix discard path traversal](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/collection/observed_gradio_fileexplorer_path_traversal_t1005.yml) | webserver |
| CVE-2026-59806 | [Gradio file\_fetch -- T1190 unvalidated redirect reaches cloud instance-metadata](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/initial_access/observed_gradio_file_fetch_ssrf_metadata_t1190.yml) | webserver |

## Jellyfin

| CVE or advisory | Rule | Log source |
|---|---|---|
| CVE-2026-35033 | [Jellyfin FFmpeg Argument Injection Arbitrary File Read via drawtext/textfile -- CVE-2026-35033 (T1190)](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/initial_access/observed_jellyfin_ffmpeg_arg_injection_lfi_t1190.yml) | process\_creation |

## Kestra

| CVE or advisory | Rule | Log source |
|---|---|---|
| CVE-2026-49869 | [Kestra Write Request Whose Path Ends In Configs](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/initial_access/observed_kestra_write_to_path_ending_in_configs_t1190.yml) | webserver |

## Kong Konnect MCP Server

| CVE or advisory | Rule | Log source |
|---|---|---|
| CVE-2026-13341 | [Kong Konnect MCP server -- T1190 analytics-metadata indirect prompt injection + path manipulation](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/initial_access/observed_kong_konnect_mcp_indirect_prompt_injection_t1190.yml) | webserver |

## Langflow

| CVE or advisory | Rule | Log source |
|---|---|---|
| CVE-2025-3248, CVE-2026-0770, CVE-2026-9198 | [Langflow Code Check Called By A Client That Is Not A Browser](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/initial_access/observed_langflow_validate_code_from_script_client_t1190.yml) | webserver |
| CVE-2026-33017 | [Langflow Public Flow Built From A Definition Sent By A Script](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/initial_access/observed_langflow_public_build_with_flow_definition_t1190.yml) | webserver |

## Langflow, LiteLLM and n8n (server process)

| CVE or advisory | Rule | Log source |
|---|---|---|
| none | [Langflow, LiteLLM Or n8n Server Runs Reconnaissance Or A Download](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/execution/observed_ai_app_server_shell_recon_or_download_t1059_004.yml) | linux / process\_creation |

## Langroid

| CVE or advisory | Rule | Log source |
|---|---|---|
| CVE-2026-25879 | [Langroid SQLChatAgent -- T1059 LLM-generated SQL COPY-FROM-PROGRAM RCE via prompt injection](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/execution/observed_langroid_sqlchatagent_llm_rce_t1059.yml) | database / application |

## LiteLLM

| CVE or advisory | Rule | Log source |
|---|---|---|
| CVE-2026-42208 | [LiteLLM Key Lookup With Added SQL In The PostgreSQL Log](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/initial_access/observed_litellm_key_lookup_carries_added_sql_t1190.yml) | postgresql / application |
| none | [cook.pth Written Into A Python Library Directory](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/persistence/observed_litellm_cook_pth_in_site_packages_t1546.yml) | linux / file\_event |

## LM Studio

| CVE or advisory | Rule | Log source |
|---|---|---|
| CVE-2026-119979 | [LM Studio Writes An MCP Bridge Configuration](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/persistence/observed_lmstudio_writes_mcp_bridge_config_t1546.yml) | file\_event |

## marimo

| CVE or advisory | Rule | Log source |
|---|---|---|
| CVE-2026-39987 | [Marimo Terminal Socket Opened By A Client That Is Not A Browser](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/initial_access/observed_marimo_terminal_socket_from_script_client_t1190.yml) | webserver |

## MaxKB

| CVE or advisory | Rule | Log source |
|---|---|---|
| CVE-2026-39418 | [MaxKB code sandbox -- T1685 sendto()+MSG\_FASTOPEN bypasses LD\_PRELOAD connect() hook](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/defense_impairment/observed_maxkb_sendto_fastopen_sandbox_bypass_t1685.yml) | linux / network\_connection |
| CVE-2026-39419 | [MaxKB code sandbox -- T1036 frame-introspected UUID forges tool-execution result via fd 1](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/stealth/observed_maxkb_frame_introspection_result_spoofing_t1036.yml) | python / application |

## MCP database servers (any)

| CVE or advisory | Rule | Log source |
|---|---|---|
| none | [MCP DB-Server SQL Abuse -- Local File Read via DuckDB read\_text/read\_blob to Sensitive Path (T1005)](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/credential_access/template_t1005_mcp_db_sql_lfi_local_file_read.yml) | mcp\_db\_server / application |
| none | [MCP DB-Server SQL Abuse -- Read-Only Bypass / File Write via DuckDB COPY TO (T1565)](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/impact/template_t1565_mcp_db_sql_readonly_write_bypass.yml) | mcp\_db\_server / application |
| none | [MCP DB-Server SQL Abuse -- SSRF to Internal / Cloud-Metadata Target via DuckDB httpfs (T1552.005)](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/credential_access/template_t1552_005_mcp_db_sql_ssrf_internal_metadata_target.yml) | mcp\_db\_server / application |

## MCP servers with OAuth (any)

| CVE or advisory | Rule | Log source |
|---|---|---|
| CVE-2026-142275, CVE-2026-149207, CVE-2026-151213, CVE-2026-157282, CVE-2026-68556, CVE-2026-72002, CVE-2026-92614 | [Template -- MCP OAuth Authorize Request With An Unlisted Redirect Address](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/credential_access/template_t1528_mcp_oauth_authorize_unlisted_redirect.yml) | webserver |

## MCP Toolbox for Databases

| CVE or advisory | Rule | Log source |
|---|---|---|
| CVE-2026-11719 | [MCP Toolbox for Databases -- T1548 protocol-version downgrade scope-enforcement bypass](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/privilege_escalation/observed_mcp_toolbox_protocol_downgrade_scope_bypass_t1548.yml) | webserver |

## mcp-pinot

| CVE or advisory | Rule | Log source |
|---|---|---|
| CVE-2026-49257 | [mcp-pinot -- T1190 unauthenticated 0.0.0.0 bind confused-deputy Pinot cluster access](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/initial_access/observed_mcp_pinot_unauth_confused_deputy_t1190.yml) | webserver |

## mcp-server-kubernetes

| CVE or advisory | Rule | Log source |
|---|---|---|
| CVE-2026-47250 | [mcp-server-kubernetes -- T1557 log-planted instruction redirects kubectl\_generic to exfiltrate the bearer token](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/credential_access/observed_mcp_kubernetes_log_injection_token_exfil_t1557.yml) | linux / process\_creation |

## mem0

| CVE or advisory | Rule | Log source |
|---|---|---|
| CVE-2026-59706 | [mem0 config API -- T1552 unauthenticated plaintext API-key disclosure + Ollama-URL SSRF](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/credential_access/observed_mem0_unauth_config_apikey_ssrf_t1552.yml) | webserver |

## Microsoft APM

| CVE or advisory | Rule | Log source |
|---|---|---|
| CVE-2026-45539 | [Microsoft APM -- T1195.002 symlinked prompt/agent file dereferenced into deploy directories](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/initial_access/observed_microsoft_apm_symlink_dereference_deploy_t1195_002.yml) | linux / process\_creation |

## Microsoft SharePoint Server

| CVE or advisory | Rule | Log source |
|---|---|---|
| CVE-2026-58644 | [SharePoint Server CVE-2026-58644 RCE -- w3wp.exe spawning a shell/script interpreter (2026-07)](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/initial_access/observed_sharepoint_cve_2026_58644_w3wp_shell_spawn_t1190.yml) | windows / process\_creation |

## N-able N-central

| CVE or advisory | Rule | Log source |
|---|---|---|
| CVE-2026-18577 | [N-able N-central CVE-2026-18577 exploitation -- svchost masquerade + Cloudflared persistence (2026-08-02)](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/command_and_control/observed_ncentral_cve_2026_18577_cloudflared_persistence_t1572.yml) | windows / process\_creation |

## Network-AI

| CVE or advisory | Rule | Log source |
|---|---|---|
| CVE-2026-48814 | [Network-AI MCP SSE server -- T1190 empty-default-secret always-authorized bypass](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/initial_access/observed_network_ai_empty_default_secret_t1190.yml) | webserver |

## NLTK

| CVE or advisory | Rule | Log source |
|---|---|---|
| CVE-2026-12061 | [NLTK ReviewsCorpusReader -- T1499 unbounded FEATURES regex label run causes quadratic backtracking on a bracket-less line](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/impact/observed_nltk_reviews_corpus_reader_redos_t1499.yml) | application |
| CVE-2026-12072 | [NLTK NKJPCorpusReader -- T1005 builtin open() bypasses the pathsec sandbox even under ENFORCE mode](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/collection/observed_nltk_nkjp_corpus_reader_path_traversal_t1005.yml) | application |
| CVE-2026-12074 | [NLTK FramenetCorpusReader -- T1005 caller-supplied frame name reaches builtin open(), same pathsec-bypass class as NKJPCorpusReader](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/collection/observed_nltk_framenet_corpus_reader_path_traversal_t1005.yml) | application |
| CVE-2026-12075 | [NLTK pathsec -- T1190 Python invocation that names NLTK loading (base)](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/initial_access/observed_nltk_pathsec_dns_rebind_ssrf_bypass_t1190.yml) | linux / process\_creation |

## NVIDIA Triton Inference Server

| CVE or advisory | Rule | Log source |
|---|---|---|
| CVE-2026-47487 | [NVIDIA Triton Inference Server MLflow plugin -- T1005 model-name path traversal escapes model repository](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/collection/observed_nvidia_triton_mlflow_model_name_traversal_t1005.yml) | linux / process\_creation |

## Ollama

| CVE or advisory | Rule | Log source |
|---|---|---|
| CVE-2026-103663 | [Ollama Server Writes A File Into Its Own Library Directory](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/initial_access/observed_ollama_write_under_library_dir_t1190.yml) | linux / file\_event |
| CVE-2026-42248, CVE-2026-42249 | [Ollama for Windows -- T1547.001 unsigned update + header-driven path traversal writes to Startup](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/persistence/observed_ollama_windows_update_rce_startup_t1547_001.yml) | windows / file\_event |
| CVE-2026-7482 | [Ollama GGUF quantization -- T1005 heap out-of-bounds read exfiltrated via model push](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/collection/observed_ollama_gguf_heap_overread_exfil_t1005.yml) | webserver |

## Open WebUI

| CVE or advisory | Rule | Log source |
|---|---|---|
| CVE-2026-54006 | [Open WebUI calendar event update -- T1565.001 unchecked destination calendar\_id moves events across owners](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/impact/observed_open_webui_calendar_event_destination_bypass_t1565_001.yml) | webserver |
| CVE-2026-54007 | [Open WebUI postMessage -- cross-site navigation to the application (base)](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/execution/observed_open_webui_cross_origin_postmessage_prompt_injection_t1059.yml) | webserver |
| CVE-2026-54009 | [Open WebUI chat completions -- T1005 image\_url resolved as a foreign file id, exfiltrated via LLM OCR](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/collection/observed_open_webui_image_url_file_id_ocr_exfil_t1005.yml) | open\_webui / application |
| CVE-2026-54010 | [Open WebUI shared chat -- T1005 self-shared file\_id grants access to a file the caller never owned](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/collection/observed_open_webui_shared_chat_file_ownership_bypass_t1005.yml) | open\_webui / application |
| CVE-2026-54011 | [Open WebUI Mermaid preview -- T1059.007 securityLevel:'loose' + innerHTML renders attacker SVG/JS](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/execution/observed_open_webui_mermaid_loose_security_xss_t1059_007.yml) | open\_webui / application |
| CVE-2026-54013 | [Open WebUI model profile image -- T1059.007 missing SVG validator on ModelMeta enables account takeover](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/execution/observed_open_webui_model_profile_svg_xss_takeover_t1059_007.yml) | open\_webui / application |
| CVE-2026-54014 | [Open WebUI cache file serving -- T1005 startswith containment check without trailing separator](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/collection/observed_open_webui_cache_serve_prefix_traversal_t1005.yml) | webserver |
| CVE-2026-54018, CVE-2026-70479 | [Open WebUI Playwright web loader -- T1190 the loader's browser connects to an internal address](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/initial_access/observed_open_webui_playwright_internal_connection_t1190.yml) | linux / network\_connection |
| CVE-2026-54019 | [Open WebUI Milvus multitenancy -- T1190 unescaped collection name interpolated into a Milvus expression](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/initial_access/observed_open_webui_milvus_collection_name_injection_t1190.yml) | webserver |
| CVE-2026-54020 | [Open WebUI -- T1190 DNS answer with a public address (base)](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/initial_access/observed_open_webui_dns_rebind_toctou_ssrf_t1190.yml) | dns\_query |
| CVE-2026-54021 | [Open WebUI -- T1548 caller-supplied url\_idx routes to an admin-disabled Ollama backend](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/privilege_escalation/observed_open_webui_url_idx_backend_bypass_t1548.yml) | webserver |
| CVE-2026-59217 | [Open WebUI file upload -- T1005 metadata.knowledge\_id auto-links skip the write-access check](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/collection/observed_open_webui_upload_knowledge_id_writeaccess_bypass_t1005.yml) | webserver |
| CVE-2026-59218 | [Open WebUI signin -- request (base)](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/discovery/observed_open_webui_signin_timing_account_enumeration_t1087.yml) | open\_webui / authentication |
| CVE-2026-59219 | [Open WebUI realtime auth -- sign-out (base)](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/lateral_movement/observed_open_webui_realtime_revoked_jwt_accepted_t1550.yml) | open\_webui / application |
| CVE-2026-59220 | [Open WebUI skill mention parsing -- T1499 unclosed \<$ triggers quadratic backtracking, blocks event loop](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/impact/observed_open_webui_skill_mention_regex_redos_t1499.yml) | open\_webui / application |
| CVE-2026-59221 | [Open WebUI terminal proxy -- T1027 9x percent-encoding survives an 8-round decode cap and reaches a traversal path](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/stealth/observed_open_webui_terminal_proxy_9x_encoding_traversal_bypass_t1027.yml) | webserver |
| CVE-2026-59224 | [Open WebUI terminal proxy -- T1548 unsigned forwarded identity is spoofable via WebSocket session\_id query injection](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/privilege_escalation/observed_open_webui_terminal_identity_spoofing_unsigned_forward_t1548.yml) | open\_webui / application |
| CVE-2026-59225 | [Open WebUI task endpoints -- T1548 arena wrapper access reaches a restricted underlying model via bypass\_filter](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/privilege_escalation/observed_open_webui_arena_task_endpoint_submodel_bypass_t1548.yml) | webserver |
| CVE-2026-59227 | [Open WebUI image edit -- T1548 verified-account-only gate skips the global switch and per-user permission](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/privilege_escalation/observed_open_webui_image_edit_permission_check_missing_t1548.yml) | webserver |
| CVE-2026-59714 | [Open WebUI chat completions -- T1565.001 channel-prefixed chat\_id overwrites a message in a channel the caller cannot access](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/impact/observed_open_webui_channel_message_cross_channel_overwrite_t1565_001.yml) | open\_webui / application |
| CVE-2026-70480 | [Open WebUI Vega chart rendering -- T1190 unrestricted resource loader issues attacker-chosen GETs](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/initial_access/observed_open_webui_vega_resource_loader_ssrf_t1190.yml) | open\_webui / application |
| CVE-2026-70482 | [Open WebUI OAuth token exchange -- T1528 raw provider token accepted with no audience check](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/credential_access/observed_open_webui_oauth_token_exchange_audience_confusion_t1528.yml) | webserver |
| CVE-2026-70484 | [Open WebUI legacy chat completions -- T1548 client-supplied features flag bypasses the revoked image-generation permission](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/privilege_escalation/observed_open_webui_chat_features_image_gen_permission_bypass_t1548.yml) | open\_webui / application |
| CVE-2026-70485 | [Open WebUI URL ingest -- T1190 NAT64-wrapped IPv4 bypasses is\_global SSRF filter](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/initial_access/observed_open_webui_nat64_ipv6_transition_ssrf_t1190.yml) | webserver |
| CVE-2026-70486 | [Open WebUI terminal file-preview -- T1059.007 iframe grants allow-same-origin with allow-scripts](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/execution/observed_open_webui_terminal_preview_iframe_sandbox_t1059_007.yml) | webserver |
| CVE-2026-70488 | [Open WebUI knowledge sync cleanup -- T1485 write-access-to-one-KB deletes files from another](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/impact/observed_open_webui_sync_cleanup_cross_kb_delete_t1485.yml) | webserver |
| CVE-2026-70489 | [Open WebUI automation recurrence -- T1499 fixed-epoch minutely rule walks ~25 years synchronously](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/impact/observed_open_webui_automation_recurrence_dos_t1499.yml) | open\_webui / application |
| CVE-2026-70491 | [Open WebUI tools API -- T1552 response-model field readmission leaks tool source + embedded credentials](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/credential_access/observed_open_webui_tool_source_field_readmission_t1552.yml) | webserver |
| CVE-2026-70492 | [Open WebUI KatexRenderer -- T1059.007 stack-overflow fallback renders raw math source as HTML](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/execution/observed_open_webui_katex_stack_overflow_xss_t1059_007.yml) | open\_webui / application |
| CVE-2026-70493 | [Open WebUI knowledge search -- T1499 unbounded backtracking regex pins a worker for as long as the attacker wants](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/impact/observed_open_webui_knowledge_search_catastrophic_backtrack_dos_t1499.yml) | open\_webui / application |
| CVE-2026-70494 | [Open WebUI folders -- T1485 shared-write collaborator deletes owner's chat subtree](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/impact/observed_open_webui_folder_delete_ownership_bypass_t1485.yml) | webserver |

## OpenClaw

| CVE or advisory | Rule | Log source |
|---|---|---|
| CVE-2026-53840 | [OpenClaw MCP -- T1567 operator custom headers forwarded across a cross-origin redirect](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/exfiltration/observed_openclaw_mcp_header_redirect_leak_t1567.yml) | proxy |

## pgAdmin 4

| CVE or advisory | Rule | Log source |
|---|---|---|
| CVE-2026-12045 | [pgAdmin 4 AI Assistant -- T1059 multi-statement READ ONLY transaction bypass](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/execution/observed_pgadmin_ai_assistant_readonly_bypass_t1059.yml) | postgresql / application |

## PraisonAI

| CVE or advisory | Rule | Log source |
|---|---|---|
| CVE-2026-48168 | [PraisonAI Claude workflow -- pull request head fetched by a step script (base)](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/execution/observed_praisonai_claude_gha_branch_injection_t1059_004.yml) | linux / process\_creation |

## RAGFlow

| CVE or advisory | Rule | Log source |
|---|---|---|
| CVE-2026-45312 | [RAGFlow Canvas -- T1059 unsandboxed Jinja2 SSTI in citation prompt generator](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/execution/observed_ragflow_canvas_jinja2_ssti_t1059.yml) | webserver |
| CVE-2026-58579 | [RAGFlow agent pipeline -- T1059.007 unsanitized DSL node name stored XSS via dangerouslySetInnerHTML](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/execution/observed_ragflow_agent_node_name_stored_xss_t1059_007.yml) | webserver |

## Ruflo

| CVE or advisory | Rule | Log source |
|---|---|---|
| CVE-2026-59726 | [Ruflo MCP bridge -- T1190 unauthenticated tools/call to terminal\_execute](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/initial_access/observed_ruflo_mcp_bridge_unauth_terminal_execute_t1190.yml) | webserver |

## SGLang

| CVE or advisory | Rule | Log source |
|---|---|---|
| CVE-2026-111391 | [SGLang Dumper Configure Endpoint Called](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/execution/observed_sglang_dumper_configure_eval_t1059.yml) | webserver |
| CVE-2026-112267 | [SGLang Bootstrap Route Request At A Web Server](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/initial_access/observed_sglang_bootstrap_route_probe_t1190.yml) | webserver |
| CVE-2026-112268 | [SGLang Router HA Mesh Shutdown Requested](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/impact/observed_sglang_router_ha_shutdown_t1489.yml) | webserver |
| CVE-2026-14890 | [SGLang expert-backup ZeroMQ PULL socket -- T1190 no-auth deserialization on a routable interface](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/initial_access/observed_sglang_expert_backup_zeromq_pull_rce_t1190.yml) | linux / network\_connection |
| CVE-2026-15969 | [SGLang LoRA adapter loader -- T1059 SafeUnpickler denylist bypass unauthenticated RCE](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/execution/observed_sglang_lora_adapter_safeunpickler_bypass_rce_t1059.yml) | webserver |
| CVE-2026-15971 | [SGLang dumper subsystem -- T1059 optional debug port enables sandbox-escape RCE on inference requests](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/execution/observed_sglang_dumper_subsystem_sandbox_escape_t1059.yml) | linux / process\_creation |
| CVE-2026-15976 | [SGLang update\_weights\_from\_disk -- T1059 torch.load weights\_only=False fallback enables pickle RCE](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/execution/observed_sglang_weights_from_disk_pickle_rce_t1059.yml) | webserver |
| CVE-2026-15977 | [SGLang /server\_info -- T1552 admin-api-key-only config returns API keys and SSL keyfile paths](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/credential_access/observed_sglang_server_info_credential_leak_t1552.yml) | webserver |
| CVE-2026-15978 | [SGLang NCCL weight broadcast -- T1041 no-API-key deployment lets a remote caller exfiltrate all model weights](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/exfiltration/observed_sglang_nccl_weight_broadcast_exfil_t1041.yml) | webserver |

## stable-diffusion.cpp

| CVE or advisory | Rule | Log source |
|---|---|---|
| CVE-2026-47748, CVE-2026-47749, CVE-2026-47750 | [stable-diffusion.cpp started with a pickle .ckpt model (CVE-2026-47748, CVE-2026-47749, CVE-2026-47750)](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/execution/observed_stable_diffusion_cpp_ckpt_model_load_t1059.yml) | linux / process\_creation |

## vLLM

| CVE or advisory | Rule | Log source |
|---|---|---|
| CVE-2026-115915 | [vLLM Process Starts Ghostscript](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/initial_access/observed_vllm_image_decoder_spawns_ghostscript_t1190.yml) | linux / process\_creation |
| CVE-2026-41523 | [vLLM activation function loading -- T1195.002 assert-based security check disabled by python -O](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/initial_access/observed_vllm_assert_security_check_optimized_mode_rce_t1195_002.yml) | linux / process\_creation |
| CVE-2026-54233 | [vLLM audio transcription -- T1499 compressed-size limit ignores decoded PCM expansion](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/impact/observed_vllm_audio_decompression_bomb_t1499.yml) | webserver |
| CVE-2026-55514 | [vLLM completions -- T1499 pure prompt-embeds payload with M-RoPE model fatally crashes EngineCore](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/impact/observed_vllm_mrope_prompt_embeds_assertion_crash_t1499.yml) | webserver |
| CVE-2026-55574 | [vLLM structured\_outputs.regex -- T1499 uncompiled-timeout adversarial regex hangs an inference worker](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/impact/observed_vllm_structured_outputs_regex_redos_t1499.yml) | vllm / application |
| CVE-2026-55646 | [vLLM audio transcription upload -- T1499 file fully buffered in memory before size-limit check](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/impact/observed_vllm_audio_upload_pre_limit_memory_exhaustion_t1499.yml) | webserver |

## WhatsApp MCP bridge

| CVE or advisory | Rule | Log source |
|---|---|---|
| CVE-2026-46555 | [WhatsApp MCP bridge -- T1005 unauthenticated media\_path traversal file read](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/collection/observed_whatsapp_mcp_bridge_path_traversal_t1005.yml) | webserver |

## Windows Active Directory

| CVE or advisory | Rule | Log source |
|---|---|---|
| CVE-2021-42278, CVE-2021-42287 | [Template -- Computer account renamed to a name without a trailing $ (noPac, CVE-2021-42278/42287)](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/initial_access/template_t1078_002_domain_account_exploitation_nopac_cve_2021_42278_42287.yml) | windows / security |

## Windows-MCP

| CVE or advisory | Rule | Log source |
|---|---|---|
| CVE-2026-48989 | [Windows-MCP -- T1059.001 wildcard-CORS reachable PowerShell tool execution](https://github.com/WRG-11/wrg-sigma-rules/blob/main/rules/execution/observed_windows_mcp_wildcard_cors_powershell_t1059_001.yml) | windows / process\_creation |
