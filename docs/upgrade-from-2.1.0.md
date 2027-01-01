# Upgrade from 2.1.0

What to do when you deployed rules from release 2.1.0. `python scripts/upgrade_page.py` writes this page
by comparing the two sets of rule files; do not edit it. [CHANGELOG.md](../CHANGELOG.md) has the reasons.

1. **Look rules up by `id`, not by title or path.** Most titles changed, and some files have a new name.
2. **Replace the rules that are gone.** The first table names the rule that took over, or the reason.
3. **Convert every rule again.** The converter needs pySigma 2.5, which writes many queries differently,
   and 181 rules have a new detection, correlation or log source.
4. **Check your alert threshold.** 143 rules have a lower `level` and 2 a higher one. If you only
   alert on `high` and `critical`, some rules no longer reach you.
5. **Change filters on tags.** `wrg.severity.*` is gone; use `level`. Generic rules no longer carry
   `wrg.observed.actor.*`, and `wrg.observed.cluster.nx_campaign_4_vector` is gone.
6. **Check the log fields.** For Open WebUI rules, convert with the `open-webui` pipeline.
   [Log settings](application-log-fields.md) says what to turn on.

294 rule files became 389: 140 are new and 45 are gone. This counts
by `id`: a file is new when 2.1.0 had none of its ids. Paths are under `resources/examples/`, without `.yml`.

## Rule ids that are gone

54 ids. A file can hold more than one id, because a correlation and its base events each have one. Where the
old and the new name are the same, the file stayed and only that id changed.

| Rule in 2.1.0 | Old id | Use this now |
|---|---|---|
| `collection/observed_open_webui_knowledge_file_id_cross_user_read_t1005` | `2fde7d1e-1e41-44e5-a834-50d2995b2d54` | Nothing. Open WebUI does not log the result of the ownership check, so no log of the product can fire the rule. |
| `collection/observed_open_webui_model_metadata_knowledge_file_bypass_t1005` | `5038ead4-f72d-4c87-98a4-bfbfb9d4bc29` | Nothing. Open WebUI does not log the result of the ownership check, so no log of the product can fire the rule. |
| `collection/observed_stable_diffusion_cpp_ckpt_missing_bounds_check_oob_read_t1005` | `4d019678-bfc4-44d2-876a-dd7cd7c6271e` | `execution/observed_stable_diffusion_cpp_ckpt_model_load_t1203` |
| `command_and_control/observed_shared_t1071_script_host_web_connection_burst` | `27ea92c7-6af2-57c9-85df-4c6b307cf572`<br>`6a430754-2696-575c-b2e8-e1e24cc62953` | `command_and_control/template_t1071_001_script_host_repeated_web_connections` |
| `credential_access/observed_dragonforce_t1003` | `c7efeb37-611a-537b-8f59-6475d2f8e472`<br>`f32606e6-ae37-5445-a0e3-f1f632b7a2c4` | `credential_access/template_t1003_001_lsass_memory_repeated_opens` |
| `credential_access/observed_lapsus_t1110_correlation` | `2bd35f5e-b1da-5004-958f-b5f615190092`<br>`b782545c-7b35-5e55-97fd-4f30d360c765` | `credential_access/template_t1110_brute_force_high_volume_failed_logons` |
| `credential_access/observed_lapsus_t1556` | `7753566a-7b67-5fab-99ee-d9a4761cb177`<br>`7d1af02a-a69f-5a2f-9677-fdcc72718e61` | `credential_access/observed_lapsus_t1621` |
| `credential_access/observed_librechat_mcp_oauth_resource_mismatch_t1528` | `8622ff34-3e12-418d-a6a6-ad63ca0f3d5d` | Nothing. LibreChat logs the authorization URL, but a Sigma rule cannot compare its origin with the address of the server. |
| `credential_access/observed_shared_t1110_failed_logon_burst_per_source` | `1498f971-de95-56be-a419-b0225c80209b`<br>`b2c642e6-0bae-5c62-83d7-5ec39bbfabcc` | `credential_access/template_t1110_brute_force_high_volume_failed_logons` |
| `credential_access/template_t1556_modify_authentication_process_mfa_fatigue_adfs` | `1013ba3d-c827-5ee3-8604-3c73daad1ed1`<br>`cb7a28a8-78f0-52c6-bc9d-0bbfc44bc05b` | `credential_access/template_t1621_mfa_request_generation_prompt_burst` |
| `execution/observed_alphv_t1059_001` | `9aa6d2c4-4cf6-5cdd-8618-724ded1815de` | `execution/template_t1059_001_powershell_encoded_command_execution` |
| `execution/observed_iran_nexus_tortoiseshell_t1204_001` | `445f61ce-f2f1-5605-b652-0180148b4a58` | `execution/template_t1204_001_user_execution_malicious_link_click_follow_through` |
| `execution/observed_open_webui_socketio_session_hijack_t1059_007` | `80c186be-d026-449c-b339-7127ce6eaa3c` | Nothing. Open WebUI does not log which user a session belongs to; the rule also matched ordinary requests. |
| `execution/observed_stable_diffusion_cpp_ckpt_global_opcode_heap_overflow_t1059` | `89ff8024-9450-4a88-a36d-a9c48b92bf41` | `execution/observed_stable_diffusion_cpp_ckpt_model_load_t1203` |
| `execution/observed_stable_diffusion_cpp_ckpt_sign_confusion_heap_overflow_t1059` | `c813ca55-d70f-4b96-877f-15ddce0deb34` | `execution/observed_stable_diffusion_cpp_ckpt_model_load_t1203` |
| `execution/observed_unknown_supply_chain_2026_05_t1059_006` | `e2d087ab-7f3f-5527-bcf0-3f4c5cb0a872` | `execution/template_t1059_006_python_scripting_interpreter_spawned_by_shell` |
| `impact/observed_coinbase_cartel_t1657` | `85de43e1-4d5b-54ca-b1ca-e10303321ce2` | `impact/template_t1657_financial_theft_extortion_crypto_mixer_payout` |
| `impact/observed_nullsec_nigeria_t1491_defacement` | `fba0f94c-dd9c-5547-a670-0c9e26aab827` | `impact/template_t1491_defacement_web_root_content_modification` |
| `impact/observed_shared_t1486_ransom_extension_write_burst` | `16a5ebac-7159-5d15-bfe6-a4eb736ac53b`<br>`ada5b41c-fc7e-5e17-96e1-c26a44342add` | `impact/template_t1486_data_encrypted_for_impact_ransomware_extension_marker` |
| `impact/observed_shared_t1490_shadow_copy_or_catalog_deletion` | `3c7f562d-76c0-5c10-8ddc-d191c28080c7` | `impact/template_t1490_inhibit_system_recovery_vssadmin_shadow_copy_delete` |
| `impact/observed_vllm_sparse_tensor_multimodal_dos_t1499` | `5bdfc31a-d952-43ae-a077-2b3dd52afc7b` | Nothing. vLLM loads the tensor from base64 and does not log its indices, so no log of the product can fire the rule. |
| `initial_access/observed_agenticmail_bridge_wake_unverified_sender_t1566` | `8a8765af-0497-4f8a-b8ec-576d5253130d` | Nothing. The function names it looked for exist only in the code; the line the product writes is the same for every wake-up. |
| `initial_access/observed_blackwater_t1133` | `06132b2b-d662-593c-afba-a574591e4abe` | `initial_access/template_t1133_external_remote_services_anomalous_logontype_10` |
| `initial_access/observed_inc_ransom_t1566_001` | `a19de5f5-04f2-518d-83da-487a080564a6` | `initial_access/template_t1566_001_spearphishing_attachment_office_app_child_process` |
| `initial_access/observed_interlock_t1189` | `44b6e8fa-bc49-59bd-aa51-8ec53c31cfaa` | `initial_access/template_t1189_drive_by_compromise_legacy_plugin_ua_payload_fetch` |
| `initial_access/observed_iran_nexus_tortoiseshell_t1566_002` | `ab46b7fb-30b0-52c1-81c4-b34f4daf3450` | `initial_access/template_t1566_002_spearphishing_link_proxy_side_suspicious_link` |
| `initial_access/observed_lapsus_t1078` | `b6d23664-a6e7-583a-b2fc-f54bd7ef04e6` | `initial_access/template_t1078_valid_accounts_anomalous_remote_interactive_logon` |
| `initial_access/observed_lapsus_t1199` | `c521dac3-17f0-506a-99c3-ae45f3a4819d` | `initial_access/template_t1199_trusted_relationship_third_party_contractor_pivot` |
| `initial_access/observed_open_webui_playwright_redirect_ssrf_bypass_t1190` | `5f153643-cb6f-4ca5-843e-8397097e43f2` | `initial_access/observed_open_webui_playwright_internal_connection_t1190` |
| `initial_access/observed_open_webui_playwright_subresource_ssrf_t1190` | `37dc291a-48e4-4386-8616-6619b021c3d2` | `initial_access/observed_open_webui_playwright_internal_connection_t1190` |
| `initial_access/observed_shared_t1078_network_or_rdp_logon` | `b9b55a5e-e741-5685-bd8e-bdd6f28611f4` | `initial_access/template_t1078_valid_accounts_anomalous_remote_interactive_logon` |
| `initial_access/observed_shared_t1190_web_server_spawns_shell` | `8885f1d3-08f4-5120-8168-be1c17871ea4` | `initial_access/template_t1190_exploit_public_facing_application_webshell_spawn` |
| `initial_access/observed_shared_t1195_unsigned_binary_from_download_folders` | `a31fc9f4-13c6-57a1-9f9a-41e12740a46e` | `execution/template_t1204_002_unsigned_executable_from_download_folder` |
| `initial_access/observed_vllm_hardcoded_trust_remote_code_bypass_t1195_002` | `71aaed06-2c3e-4320-b4b3-e62e8a7e6675` | Nothing. The line vLLM writes when it loads the model is the same for an ordinary load. |
| `initial_access/template_t1078_002_domain_account_exploitation_nopac_cve_2021_42278_42287` | `3a6e791e-b685-5c67-9645-e1443a4d6447` | `privilege_escalation/template_t1068_nopac_computer_rename_cve_2021_42278_42287` |
| `lateral_movement/observed_foreman_mcp_session_id_disclosure_t1563` | `a49caf05-ef1c-4336-8c8d-a97a07eda12f` | Nothing. The session id is written at DEBUG level; the rule asked for it in an INFO line. |
| `lateral_movement/observed_play_t1021_002` | `3157354e-88b1-51c1-923a-9830ca5a9f49` | `lateral_movement/observed_play_t1021_002` |
| `lateral_movement/observed_shared_t1021_001_rdp_logon` | `7e953a9f-ccd1-54a2-b4d6-91881245bb12` | `lateral_movement/template_t1021_001_remote_services_rdp_eventid_4624_logontype_10` |
| `privilege_escalation/observed_open_webui_terminal_ws_role_gate_bypass_t1548` | `6fa4b671-5509-4aa2-8e56-97281e4ec3e3` | Nothing. Open WebUI writes no line that holds both the terminal connection and the role of the account. |
| `resource_development/observed_apt45_t1588` | `e0d4ff12-67ef-57bf-9f8d-91a3e2474ce6` | `reconnaissance/template_t1681_threat_intel_lookup_dns` |
| `resource_development/observed_iran_nexus_tortoiseshell_t1583` | `73ccf4f5-247d-5fe0-b3fe-b3870f1a83b0` | Nothing. Searched domain names for made-up words. Domain age needs an enrichment feed this corpus does not define. |
| `resource_development/observed_iran_nexus_tortoiseshell_t1585` | `7b41f202-9401-532d-a625-2d86380623d5`<br>`e58d08f5-d64b-5f6b-901a-fd1d7da12bf6` | `persistence/template_t1136_windows_account_creation_burst` |
| `resource_development/template_t1583_acquire_infrastructure_newly_registered_domain_query` | `fb47f2be-fb3e-5f9f-b3f8-093ddc16fe50` | Nothing. Searched domain names for made-up words. Domain age needs an enrichment feed this corpus does not define. |
| `stealth/observed_alphv_t1027_obfuscation` | `c4ec65bc-6e83-589a-932e-8180abb3f7e8` | `stealth/template_t1027_010_encoded_command_payload` |
| `stealth/observed_apt45_t1027` | `eea38eb6-606c-5548-b0b1-36dfaf7b1c5d` | `stealth/template_t1027_010_encoded_command_payload` |
| `stealth/observed_iran_nexus_tortoiseshell_t1684_001` | `e375afaf-fee4-5750-b973-645667117cb6` | `resource_development/template_t1585_persona_generation_tooling_on_host` |

## Files with a new name

105 files. Their ids are the same.

| Name in 2.1.0 | Name now |
|---|---|
| `code_review/observed_ai_fingerprint_ai_prose` | `code_review/template_ai_fingerprint_ai_prose` |
| `code_review/observed_ai_fingerprint_ai_provenance` | `code_review/template_ai_fingerprint_ai_provenance` |
| `code_review/observed_ai_fingerprint_hallucinated_import` | `code_review/template_ai_fingerprint_hallucinated_import` |
| `code_review/observed_ai_fingerprint_prompt_artifacts` | `code_review/template_ai_fingerprint_prompt_artifacts` |
| `code_review/observed_ai_fingerprint_unicode_watermark` | `code_review/template_ai_fingerprint_unicode_watermark` |
| `collection/observed_f5_tts_finetune_project_name_traversal_t1005` | `initial_access/observed_f5_tts_finetune_project_name_traversal_t1190` |
| `collection/observed_flowise_upsert_history_server_wide_disclosure_t1005` | `collection/observed_flowise_upsert_history_server_wide_disclosure_t1213` |
| `collection/observed_medusa_t1005` | `collection/template_t1005_archive_or_powershell_on_user_documents_burst` |
| `collection/observed_open_webui_image_url_file_id_ocr_exfil_t1005` | `collection/observed_open_webui_image_url_file_id_ocr_exfil_t1213` |
| `collection/observed_open_webui_shared_chat_file_ownership_bypass_t1005` | `collection/observed_open_webui_shared_chat_file_ownership_bypass_t1213` |
| `collection/observed_open_webui_upload_knowledge_id_writeaccess_bypass_t1005` | `impact/observed_open_webui_upload_knowledge_id_writeaccess_bypass_t1565_001` |
| `collection/observed_shinyhunters_t1213` | `collection/template_t1213_002_sharepoint_or_confluence_request_burst` |
| `collection/template_t1213_data_from_information_repositories_sharepoint_access` | `collection/template_t1213_002_sharepoint_or_confluence_page_access` |
| `collection/template_t1560_archive_collection_command_line` | `collection/template_t1560_001_archive_collection_command_line` |
| `command_and_control/observed_keyv_cacheable_npm_worm_eth_c2_t1195_002` | `command_and_control/observed_keyv_cacheable_npm_worm_eth_c2_t1071_001` |
| `command_and_control/observed_mini_shai_hulud_npm_supply_chain_c2_t1071` | `command_and_control/observed_mini_shai_hulud_npm_supply_chain_c2_t1071_001` |
| `command_and_control/observed_unc1069_axios_waveshaper_t1195_002` | `command_and_control/observed_unc1069_axios_waveshaper_t1071_001` |
| `command_and_control/template_t1071_application_layer_protocol_c2_over_http_https` | `command_and_control/template_t1071_001_script_host_repeated_web_connections` |
| `command_and_control/template_t1090_netsh_portproxy_configuration` | `command_and_control/template_t1090_001_netsh_portproxy_configuration` |
| `command_and_control/template_t1219_remote_access_software_execution` | `command_and_control/template_t1219_002_remote_access_software_execution` |
| `credential_access/observed_claude_code_copy_tmp_symlink_t1552` | `privilege_escalation/observed_claude_code_copy_tmp_symlink_t1068` |
| `credential_access/observed_flowise_oauth2_credential_workspace_scoping_missing_t1552` | `credential_access/observed_flowise_oauth2_credential_workspace_scoping_missing_t1528` |
| `credential_access/observed_mcp_kubernetes_log_injection_token_exfil_t1557` | `credential_access/observed_mcp_kubernetes_log_injection_token_exfil_t1528` |
| `credential_access/observed_open_webui_oauth_token_exchange_audience_confusion_t1528` | `lateral_movement/observed_open_webui_oauth_token_exchange_audience_confusion_t1550_001` |
| `credential_access/observed_qilin_t1555` | `credential_access/observed_qilin_t1555_003` |
| `credential_access/observed_shared_t1552_printer_credential_page_burst` | `credential_access/template_t1552_printer_credential_page_burst` |
| `credential_access/template_t1003_os_credential_dumping_lsass_access_mimikatz` | `credential_access/template_t1003_001_lsass_memory_repeated_opens` |
| `credential_access/template_t1552_001_unsecured_credentials_in_files_kyocera_kmaddrbook` | `credential_access/template_t1552_kyocera_address_book_read` |
| `credential_access/template_t1555_credentials_from_password_stores_browser_cred_files` | `credential_access/template_t1555_003_browser_credential_file_on_command_line` |
| `defense_impairment/observed_flowise_mcp_npm_config_yes_env_bypass_t1685` | `defense_impairment/observed_flowise_mcp_npm_config_yes_env_bypass_t1687` |
| `defense_impairment/observed_maxkb_sendto_fastopen_sandbox_bypass_t1685` | `defense_impairment/observed_maxkb_sendto_fastopen_sandbox_bypass_t1687` |
| `defense_impairment/template_scanner_crash_t1027` | `defense_impairment/template_scanner_crash_t1685` |
| `execution/observed_agno_clickhouse_metadata_sqli_t1059` | `initial_access/observed_agno_clickhouse_metadata_sqli_t1190` |
| `execution/observed_autogpt_redis_pickle_cache_poisoning_rce_t1059` | `execution/observed_autogpt_redis_pickle_cache_poisoning_rce_t1059_004` |
| `execution/observed_banks_prompt_jinja2_ssti_t1059` | `execution/observed_banks_prompt_jinja2_ssti_t1059_006` |
| `execution/observed_bedrock_agentcore_install_packages_extras_metachar_injection_t1059` | `execution/observed_bedrock_agentcore_install_packages_extras_metachar_injection_t1059_004` |
| `execution/observed_crpxo_t1204_002` | `execution/observed_crpxo_t1059_005` |
| `execution/observed_flowise_csvagent_datauri_pyodide_bridge_rce_t1059` | `execution/observed_flowise_csvagent_datauri_pyodide_bridge_rce_t1059_006` |
| `execution/observed_flowise_sqlite_recordmanager_database_path_override_rce_t1059` | `initial_access/observed_flowise_sqlite_recordmanager_database_path_override_rce_t1190` |
| `execution/observed_flowise_typeorm_datasource_entities_rce_t1059` | `execution/observed_flowise_typeorm_datasource_entities_rce_t1059_007` |
| `execution/observed_gogs_rebase_rce_t1059` | `execution/observed_gogs_rebase_rce_t1059_004` |
| `execution/observed_gpt_sovits_webui_shell_injection_t1059` | `execution/observed_gpt_sovits_webui_shell_injection_t1059_004` |
| `execution/observed_open_webui_cross_origin_postmessage_prompt_injection_t1059` | `initial_access/observed_open_webui_cross_origin_postmessage_prompt_injection_t1189` |
| `execution/observed_pgadmin_ai_assistant_readonly_bypass_t1059` | `initial_access/observed_pgadmin_ai_assistant_readonly_bypass_t1190` |
| `execution/observed_ragflow_canvas_jinja2_ssti_t1059` | `execution/observed_ragflow_canvas_jinja2_ssti_t1059_006` |
| `execution/observed_sglang_dumper_subsystem_sandbox_escape_t1059` | `execution/observed_sglang_dumper_subsystem_sandbox_escape_t1059_006` |
| `execution/observed_sglang_lora_adapter_safeunpickler_bypass_rce_t1059` | `execution/observed_sglang_lora_adapter_safeunpickler_bypass_rce_t1059_006` |
| `execution/observed_sglang_weights_from_disk_pickle_rce_t1059` | `execution/observed_sglang_weights_from_disk_pickle_rce_t1059_006` |
| `execution/observed_shai_hulud_npm_worm_t1059` | `execution/observed_shai_hulud_npm_worm_t1059_003` |
| `execution/template_t1204_user_execution_downloaded_file_follow_through` | `execution/template_t1204_002_downloaded_file_run_by_user` |
| `exfiltration/observed_openclaw_mcp_header_redirect_leak_t1567` | `credential_access/observed_openclaw_mcp_header_redirect_leak_t1528` |
| `exfiltration/observed_sglang_nccl_weight_broadcast_exfil_t1041` | `exfiltration/observed_sglang_nccl_weight_broadcast_exfil_t1048` |
| `exfiltration/observed_shared_t1567_file_sharing_host_burst` | `exfiltration/template_t1567_file_sharing_host_burst` |
| `exfiltration/observed_socks5_null_byte_egress_t1041` | `exfiltration/observed_socks5_null_byte_egress_t1048` |
| `exfiltration/observed_socks5_null_byte_egress_t1041_extension` | `exfiltration/observed_socks5_null_byte_egress_t1048_extension` |
| `exfiltration/template_t1567_001_exfiltration_to_cloud_storage` | `exfiltration/template_t1567_002_exfiltration_to_cloud_storage` |
| `impact/observed_nltk_reviews_corpus_reader_redos_t1499` | `impact/observed_nltk_reviews_corpus_reader_redos_t1499_004` |
| `impact/observed_open_webui_automation_recurrence_dos_t1499` | `impact/observed_open_webui_automation_recurrence_dos_t1499_004` |
| `impact/observed_open_webui_knowledge_search_catastrophic_backtrack_dos_t1499` | `impact/observed_open_webui_knowledge_search_catastrophic_backtrack_dos_t1499_004` |
| `impact/observed_open_webui_skill_mention_regex_redos_t1499` | `impact/observed_open_webui_skill_mention_regex_redos_t1499_004` |
| `impact/observed_vllm_audio_decompression_bomb_t1499` | `impact/observed_vllm_audio_decompression_bomb_t1499_004` |
| `impact/observed_vllm_audio_upload_pre_limit_memory_exhaustion_t1499` | `impact/observed_vllm_audio_upload_pre_limit_memory_exhaustion_t1499_004` |
| `impact/observed_vllm_mrope_prompt_embeds_assertion_crash_t1499` | `impact/observed_vllm_mrope_prompt_embeds_assertion_crash_t1499_004` |
| `impact/observed_vllm_structured_outputs_regex_redos_t1499` | `impact/observed_vllm_structured_outputs_regex_redos_t1499_004` |
| `impact/template_t1498_network_denial_of_service_ddos_mitigation_event` | `impact/template_t1499_002_l7_ddos_mitigation_event` |
| `impact/template_t1565_mcp_db_sql_readonly_write_bypass` | `impact/template_t1565_001_mcp_db_sql_readonly_write_bypass` |
| `initial_access/observed_claude_code_action_mcp_json_pr_rce_t1195_002` | `initial_access/observed_claude_code_action_mcp_json_pr_rce_t1195_001` |
| `initial_access/observed_clawhavoc_claude_skills_t1195_002` | `initial_access/observed_clawhavoc_claude_skills_t1195_001` |
| `initial_access/observed_megalodon_github_actions_base64_payload_t1195_002` | `initial_access/observed_megalodon_github_actions_base64_payload_t1195_001` |
| `initial_access/observed_miasma_binding_gyp_command_substitution_t1195_002` | `initial_access/observed_miasma_binding_gyp_command_substitution_t1195_001` |
| `initial_access/observed_microsoft_apm_symlink_dereference_deploy_t1195_002` | `initial_access/observed_microsoft_apm_symlink_dereference_deploy_t1195_001` |
| `initial_access/observed_nx_console_t1195_002` | `initial_access/observed_nx_console_t1195_001` |
| `initial_access/observed_s1ngularity_nx_npm_token_exfil_t1195_002` | `initial_access/observed_s1ngularity_nx_npm_token_exfil_t1195_001` |
| `initial_access/observed_safepay_t1133` | `initial_access/template_t1133_rdp_logon_burst_from_public_address` |
| `initial_access/observed_shared_t1078_remote_logon_burst_per_account` | `initial_access/template_t1078_remote_logon_burst_per_account` |
| `initial_access/observed_tanstack_pwn_request_actions_cache_poisoning_t1195_002` | `initial_access/observed_tanstack_pwn_request_actions_cache_poisoning_t1195_001` |
| `initial_access/observed_vllm_assert_security_check_optimized_mode_rce_t1195_002` | `execution/observed_vllm_assert_security_check_optimized_mode_rce_t1203` |
| `initial_access/template_t1195_002_compromise_software_supply_chain_ci_package_manager_lolbin_spawn` | `initial_access/template_t1195_001_package_script_lolbin_spawn` |
| `initial_access/template_t1195_supply_chain_compromise_untrusted_installer_execution` | `execution/template_t1204_002_unsigned_executable_from_download_folder` |
| `lateral_movement/observed_open_webui_realtime_revoked_jwt_accepted_t1550` | `lateral_movement/observed_open_webui_realtime_revoked_jwt_accepted_t1550_001` |
| `persistence/template_t1546_event_triggered_execution_ifeo_debugger_key_persistence` | `persistence/template_t1546_012_ifeo_debugger_key_persistence` |
| `privilege_escalation/observed_flowise_nodevm_options_spread_sandbox_escape_t1611` | `privilege_escalation/observed_flowise_nodevm_options_spread_sandbox_escape_t1068` |
| `privilege_escalation/observed_flowise_stripe_subscription_idor_t1548` | `privilege_escalation/observed_flowise_stripe_subscription_idor_t1068` |
| `privilege_escalation/observed_mcp_toolbox_protocol_downgrade_scope_bypass_t1548` | `privilege_escalation/observed_mcp_toolbox_protocol_downgrade_scope_bypass_t1068` |
| `privilege_escalation/observed_open_webui_arena_task_endpoint_submodel_bypass_t1548` | `privilege_escalation/observed_open_webui_arena_task_endpoint_submodel_bypass_t1068` |
| `privilege_escalation/observed_open_webui_chat_features_image_gen_permission_bypass_t1548` | `privilege_escalation/observed_open_webui_chat_features_image_gen_permission_bypass_t1068` |
| `privilege_escalation/observed_open_webui_image_edit_permission_check_missing_t1548` | `privilege_escalation/observed_open_webui_image_edit_permission_check_missing_t1068` |
| `privilege_escalation/observed_open_webui_terminal_identity_spoofing_unsigned_forward_t1548` | `privilege_escalation/observed_open_webui_terminal_identity_spoofing_unsigned_forward_t1068` |
| `privilege_escalation/observed_open_webui_url_idx_backend_bypass_t1548` | `privilege_escalation/observed_open_webui_url_idx_backend_bypass_t1068` |
| `privilege_escalation/template_t1098_local_administrators_group_add` | `privilege_escalation/template_t1098_007_local_administrators_group_add` |
| `resource_development/observed_iran_nexus_tortoiseshell_t1583_001` | `initial_access/observed_iran_nexus_tortoiseshell_t1566_002` |
| `resource_development/observed_iran_nexus_tortoiseshell_t1585_001` | `resource_development/template_t1585_001_social_media_signup_burst` |
| `resource_development/template_t1585_establish_accounts_anomalous_account_creation_burst` | `persistence/template_t1136_windows_account_creation_burst` |
| `resource_development/template_t1588_obtain_capabilities_threat_intel_lookup_dns` | `reconnaissance/template_t1681_threat_intel_lookup_dns` |
| `stealth/observed_flowise_python_validator_unicode_homoglyph_bypass_t1027` | `stealth/observed_flowise_python_validator_unicode_homoglyph_bypass_t1027_010` |
| `stealth/observed_iran_nexus_tortoiseshell_profile_setup_t1684_001` | `resource_development/template_t1585_001_social_media_profile_edit_burst` |
| `stealth/observed_open_webui_terminal_proxy_9x_encoding_traversal_bypass_t1027` | `initial_access/observed_open_webui_terminal_proxy_9x_encoding_traversal_bypass_t1190` |
| `stealth/observed_pliny_dataset_card_pretext_jailbreak_t1027` | `resource_development/observed_pliny_dataset_card_pretext_jailbreak_t1588_007` |
| `stealth/observed_promptflux_llm_self_regenerating_vbscript_t1027` | `stealth/observed_promptflux_llm_self_regenerating_vbscript_t1027_014` |
| `stealth/template_audit_log_gap_t1070` | `defense_impairment/template_audit_log_gap_t1685` |
| `stealth/template_crypto_r2_mixer` | `impact/template_crypto_r2_mixer` |
| `stealth/template_t1027_obfuscated_files_or_information_encoded_payload` | `stealth/template_t1027_010_encoded_command_payload` |
| `stealth/template_t1574_hijack_execution_flow_dll_search_order_hijack_side_loading` | `stealth/template_t1574_001_unsigned_dll_from_user_writable_path` |
| `stealth/template_t1684_001_impersonation_brand_or_personnel_profile_setup` | `resource_development/template_t1585_001_persona_profile_setup` |
| `stealth/template_t1684_001_impersonation_persona_generation_tooling_on_host` | `resource_development/template_t1585_persona_generation_tooling_on_host` |

Three more names were on `main` between the releases and are in no release:

| Name on `main` | Name now |
|---|---|
| `defense_impairment/observed_aurora_t1685` | `defense_impairment/template_t1685_defender_protection_disabled_event` |
| `stealth/observed_aurora_t1070` | `defense_impairment/template_t1685_005_security_event_log_cleared` |
| `stealth/observed_shared_t1027_encoded_powershell_or_long_base64_blob` | `stealth/template_t1027_010_encoded_command_payload` |

## Rules with another level

146 rules that stayed.

| Rule | Level in 2.1.0 | Level now |
|---|---|---|
| `code_review/template_ai_fingerprint_ai_provenance` | high | low |
| `code_review/observed_ai_fingerprint_decoy_block` | medium | low |
| `code_review/observed_ai_fingerprint_hallucinated_cvss` | medium | low |
| `code_review/template_ai_fingerprint_hallucinated_import` | high | medium |
| `code_review/template_ai_fingerprint_prompt_artifacts` | high | low |
| `code_review/template_ai_fingerprint_unicode_watermark` | medium | low |
| `initial_access/observed_f5_tts_finetune_project_name_traversal_t1190` | high | medium |
| `collection/observed_flowise_upsert_history_server_wide_disclosure_t1213` | high | low |
| `collection/observed_github_copilot_fetchpage_file_uri_exfil_t1005` | high | medium |
| `collection/observed_gradio_fileexplorer_path_traversal_t1005` | high | medium |
| `collection/observed_nltk_framenet_corpus_reader_path_traversal_t1005` | high | medium |
| `collection/observed_nltk_nkjp_corpus_reader_path_traversal_t1005` | high | medium |
| `collection/observed_ollama_gguf_heap_overread_exfil_t1005` | high | low |
| `collection/observed_open_webui_image_url_file_id_ocr_exfil_t1213` | medium | low |
| `collection/observed_open_webui_shared_chat_file_ownership_bypass_t1213` | high | low |
| `impact/observed_open_webui_upload_knowledge_id_writeaccess_bypass_t1565_001` | medium | low |
| `collection/template_t1213_002_sharepoint_or_confluence_request_burst` | high | medium |
| `collection/observed_whatsapp_mcp_bridge_path_traversal_t1005` | high | medium |
| `collection/template_t1005_data_from_local_system_archive_utility_staging` | medium | low |
| `command_and_control/observed_flyto2_image_download_arbitrary_file_write_t1105` | critical | medium |
| `command_and_control/observed_keyv_cacheable_npm_worm_eth_c2_t1071_001` | critical | high |
| `command_and_control/observed_ncentral_cve_2026_18577_cloudflared_persistence_t1572` | high | medium |
| `command_and_control/template_t1071_004_dns_tunneling_exfil_high_volume_unique_subdomain` | high | medium |
| `credential_access/observed_flowise_oauth2_credential_workspace_scoping_missing_t1528` | high | low |
| `credential_access/observed_flowise_oauth2_refresh_whitelisted_token_leak_t1528` | high | low |
| `credential_access/observed_flowise_vars_injection_bypasses_permission_t1552` | high | low |
| `credential_access/observed_flyto2_env_interpolation_denylist_bypass_t1552` | high | medium |
| `credential_access/observed_kali365_oauth_device_code_phishing_t1528` | high | low |
| `credential_access/observed_mcp_kubernetes_log_injection_token_exfil_t1528` | high | medium |
| `credential_access/observed_mem0_unauth_config_apikey_ssrf_t1552` | critical | medium |
| `lateral_movement/observed_open_webui_oauth_token_exchange_audience_confusion_t1550_001` | high | low |
| `credential_access/observed_open_webui_tool_source_field_readmission_t1552` | medium | low |
| `credential_access/observed_qilin_t1555_003` | high | medium |
| `credential_access/observed_sglang_server_info_credential_leak_t1552` | high | low |
| `credential_access/template_t1552_printer_credential_page_burst` | high | medium |
| `credential_access/observed_storm_2949_azure_mgmt_plane_credential_harvest_t1552` | high | low |
| `credential_access/template_gh_pat_token_type_confusion_t1552` | high | medium |
| `credential_access/template_t1078_infostealer_credential_replay_burst` | high | low |
| `credential_access/template_t1552_004_unsecured_credentials_private_keys_key_file_access` | medium | low |
| `credential_access/template_t1649_certificate_private_key_export` | high | medium |
| `defense_impairment/observed_flowise_mcp_npm_config_yes_env_bypass_t1687` | high | medium |
| `defense_impairment/template_scanner_crash_t1685` | high | medium |
| `discovery/template_t1057_process_discovery_commands` | medium | low |
| `discovery/template_t1082_system_information_discovery_recon_commands` | medium | low |
| `initial_access/observed_agno_clickhouse_metadata_sqli_t1190` | high | medium |
| `execution/observed_apostrophecms_apos_create_password_injection_t1059_004` | high | medium |
| `execution/observed_autogpt_redis_pickle_cache_poisoning_rce_t1059_004` | high | medium |
| `execution/observed_banks_prompt_jinja2_ssti_t1059_006` | critical | high |
| `execution/observed_bedrock_agentcore_install_packages_extras_metachar_injection_t1059_004` | high | medium |
| `execution/observed_code_runner_mcp_unauth_run_code_t1059` | critical | medium |
| `execution/observed_crpxo_t1059_005` | medium | high |
| `execution/observed_fastgpt_sandbox_regex_bypass_import_t1059_007` | critical | high |
| `execution/observed_flowise_custom_mcp_header_spoof_rce_t1059` | critical | medium |
| `execution/observed_flowise_typeorm_datasource_entities_rce_t1059_007` | high | medium |
| `execution/observed_gogs_rebase_rce_t1059_004` | critical | high |
| `execution/observed_gpt_sovits_webui_shell_injection_t1059_004` | critical | medium |
| `execution/observed_langroid_sqlchatagent_llm_rce_t1059` | critical | medium |
| `initial_access/observed_open_webui_cross_origin_postmessage_prompt_injection_t1189` | high | low |
| `execution/observed_open_webui_katex_stack_overflow_xss_t1059_007` | high | medium |
| `execution/observed_open_webui_mermaid_loose_security_xss_t1059_007` | high | medium |
| `execution/observed_open_webui_model_profile_svg_xss_takeover_t1059_007` | high | medium |
| `execution/observed_open_webui_terminal_preview_iframe_sandbox_t1059_007` | high | low |
| `initial_access/observed_pgadmin_ai_assistant_readonly_bypass_t1190` | critical | high |
| `execution/observed_praisonai_claude_gha_branch_injection_t1059_004` | critical | high |
| `execution/observed_ragflow_canvas_jinja2_ssti_t1059_006` | critical | high |
| `execution/observed_sglang_dumper_subsystem_sandbox_escape_t1059_006` | high | low |
| `execution/observed_sglang_lora_adapter_safeunpickler_bypass_rce_t1059_006` | critical | low |
| `execution/observed_sglang_weights_from_disk_pickle_rce_t1059_006` | critical | low |
| `execution/observed_windows_mcp_wildcard_cors_powershell_t1059_001` | high | medium |
| `execution/template_t1059_006_python_scripting_interpreter_spawned_by_shell` | medium | low |
| `execution/template_t1204_002_downloaded_file_run_by_user` | medium | low |
| `execution/template_t1569_002_service_execution_commands` | medium | low |
| `credential_access/observed_openclaw_mcp_header_redirect_leak_t1528` | high | medium |
| `exfiltration/observed_sglang_nccl_weight_broadcast_exfil_t1048` | high | low |
| `exfiltration/template_t1567_file_sharing_host_burst` | high | low |
| `exfiltration/template_t1567_002_exfiltration_to_cloud_storage` | medium | low |
| `exfiltration/template_t1567_exfiltration_over_web_service_mega_anonfiles_host` | medium | low |
| `impact/observed_flowise_chatflow_delete_resource_type_confusion_t1485` | medium | low |
| `impact/observed_flowise_files_endpoint_missing_permission_check_t1485` | medium | low |
| `impact/observed_flowise_overrideconfig_ungated_flow_context_injection_t1565_001` | high | low |
| `impact/observed_open_webui_automation_recurrence_dos_t1499_004` | medium | low |
| `impact/observed_open_webui_calendar_event_destination_bypass_t1565_001` | medium | low |
| `impact/observed_open_webui_channel_message_cross_channel_overwrite_t1565_001` | high | medium |
| `impact/observed_open_webui_folder_delete_ownership_bypass_t1485` | high | low |
| `impact/observed_open_webui_sync_cleanup_cross_kb_delete_t1485` | medium | low |
| `impact/observed_vllm_audio_decompression_bomb_t1499_004` | medium | low |
| `impact/observed_vllm_audio_upload_pre_limit_memory_exhaustion_t1499_004` | medium | low |
| `impact/observed_vllm_mrope_prompt_embeds_assertion_crash_t1499_004` | medium | low |
| `impact/template_t1491_defacement_web_root_content_modification` | medium | low |
| `impact/template_t1499_002_l7_ddos_mitigation_event` | high | medium |
| `impact/template_t1565_001_mcp_db_sql_readonly_write_bypass` | high | medium |
| `impact/template_t1657_financial_theft_extortion_crypto_mixer_payout` | medium | low |
| `initial_access/observed_agenticmail_mcp_http_unauth_masterkey_tools_t1190` | high | medium |
| `initial_access/observed_claude_code_action_mcp_json_pr_rce_t1195_001` | medium | low |
| `initial_access/observed_clawhavoc_claude_skills_t1195_001` | high | medium |
| `initial_access/observed_flowise_ipv4_mapped_ipv6_ssrf_bypass_t1190` | high | medium |
| `initial_access/observed_flyto2_http_redirect_ssrf_revalidation_gap_t1190` | high | low |
| `initial_access/observed_flyto2_sibling_modules_missing_ssrf_guard_t1190` | high | medium |
| `initial_access/observed_gitlab_mcp_server_unauth_pat_abuse_t1190` | critical | medium |
| `initial_access/observed_jellyfin_ffmpeg_arg_injection_lfi_t1190` | high | medium |
| `initial_access/observed_mcp_pinot_unauth_confused_deputy_t1190` | critical | medium |
| `initial_access/observed_megalodon_github_actions_base64_payload_t1195_001` | high | medium |
| `initial_access/observed_miasma_binding_gyp_command_substitution_t1195_001` | high | medium |
| `initial_access/observed_microsoft_apm_symlink_dereference_deploy_t1195_001` | high | medium |
| `initial_access/observed_network_ai_empty_default_secret_t1190` | critical | medium |
| `initial_access/observed_nltk_pathsec_dns_rebind_ssrf_bypass_t1190` | high | low |
| `initial_access/observed_nx_console_t1195_001` | high | medium |
| `initial_access/observed_open_webui_dns_rebind_toctou_ssrf_t1190` | high | medium |
| `initial_access/observed_open_webui_nat64_ipv6_transition_ssrf_t1190` | high | medium |
| `initial_access/observed_ruflo_mcp_bridge_unauth_terminal_execute_t1190` | critical | medium |
| `initial_access/observed_s1ngularity_nx_npm_token_exfil_t1195_001` | high | medium |
| `initial_access/template_t1133_rdp_logon_burst_from_public_address` | high | medium |
| `initial_access/observed_sglang_expert_backup_zeromq_pull_rce_t1190` | critical | low |
| `initial_access/template_t1078_remote_logon_burst_per_account` | critical | low |
| `initial_access/observed_sharepoint_cve_2026_58644_w3wp_shell_spawn_t1190` | critical | high |
| `initial_access/observed_tanstack_pwn_request_actions_cache_poisoning_t1195_001` | high | low |
| `execution/observed_vllm_assert_security_check_optimized_mode_rce_t1203` | high | low |
| `initial_access/template_t1078_valid_accounts_anomalous_remote_interactive_logon` | medium | low |
| `initial_access/template_t1190_exploit_public_facing_app_path_traversal_dot_dot_pattern` | high | medium |
| `initial_access/template_t1190_exploit_public_facing_app_sqli_auth_bypass_pattern` | high | medium |
| `initial_access/template_t1190_exploit_public_facing_app_xss_reflected_script_pattern` | high | medium |
| `initial_access/template_t1190_exploit_public_facing_application_webshell_spawn` | medium | high |
| `execution/template_t1204_002_unsigned_executable_from_download_folder` | medium | low |
| `initial_access/template_t1199_trusted_relationship_third_party_contractor_pivot` | medium | low |
| `lateral_movement/observed_open_webui_realtime_revoked_jwt_accepted_t1550_001` | high | low |
| `lateral_movement/observed_play_t1021_002` | not set | high |
| `lateral_movement/template_t1021_001_remote_services_rdp_eventid_4624_logontype_10` | medium | low |
| `lateral_movement/template_t1021_002_remote_services_smb_admin_shares_admin_c_ipc` | medium | low |
| `persistence/observed_claude_code_worktree_git_confusion_t1546_004` | high | medium |
| `persistence/observed_miasma_ai_ide_config_poisoning_t1546` | high | medium |
| `persistence/observed_photo_zip_nodejs_run_key_persistence_t1547_001` | high | medium |
| `persistence/template_t1136_windows_account_created` | medium | low |
| `persistence/template_t1543_003_service_created_user_writable_binary` | high | medium |
| `privilege_escalation/observed_flowise_stripe_subscription_idor_t1068` | high | low |
| `privilege_escalation/observed_mcp_toolbox_protocol_downgrade_scope_bypass_t1068` | high | low |
| `privilege_escalation/observed_open_webui_arena_task_endpoint_submodel_bypass_t1068` | medium | low |
| `privilege_escalation/observed_open_webui_image_edit_permission_check_missing_t1068` | medium | low |
| `privilege_escalation/observed_open_webui_url_idx_backend_bypass_t1068` | medium | low |
| `privilege_escalation/template_t1098_007_local_administrators_group_add` | high | medium |
| `resource_development/template_t1583_001_acquire_infrastructure_domains_lookalike_domain` | medium | low |
| `reconnaissance/template_t1681_threat_intel_lookup_dns` | medium | low |
| `stealth/observed_flowise_python_validator_unicode_homoglyph_bypass_t1027_010` | high | medium |
| `defense_impairment/template_audit_log_gap_t1685` | high | medium |
| `impact/template_crypto_r2_mixer` | medium | low |
| `stealth/template_t1574_001_unsigned_dll_from_user_writable_path` | medium | low |
| `stealth/template_t1620_dotnet_reflection_assembly_load` | high | medium |

## Rules with another detection

181 rules that stayed and have a changed detection, correlation or log source.

**code_review**

- `observed_ai_fingerprint_ansi_color_class`
- `observed_ai_fingerprint_decoy_block`
- `observed_ai_fingerprint_docstring_density`
- `observed_ai_fingerprint_hallucinated_cvss`
- `template_ai_fingerprint_ai_prose`
- `template_ai_fingerprint_ai_provenance`
- `template_ai_fingerprint_hallucinated_import`
- `template_ai_fingerprint_prompt_artifacts`
- `template_ai_fingerprint_unicode_watermark`

**collection**

- `observed_diffusers_weight_map_path_traversal_t1005`
- `observed_flowise_upsert_history_server_wide_disclosure_t1213`
- `observed_github_copilot_fetchpage_file_uri_exfil_t1005`
- `observed_gradio_fileexplorer_path_traversal_t1005`
- `observed_nvidia_triton_mlflow_model_name_traversal_t1005`
- `observed_ollama_gguf_heap_overread_exfil_t1005`
- `observed_open_webui_cache_serve_prefix_traversal_t1005`
- `observed_open_webui_image_url_file_id_ocr_exfil_t1213`
- `observed_open_webui_shared_chat_file_ownership_bypass_t1213`
- `observed_whatsapp_mcp_bridge_path_traversal_t1005`
- `template_t1005_archive_or_powershell_on_user_documents_burst`
- `template_t1005_data_from_local_system_archive_utility_staging`
- `template_t1114_001_local_email_collection_ost_pst_access`
- `template_t1213_002_sharepoint_or_confluence_page_access`
- `template_t1213_002_sharepoint_or_confluence_request_burst`

**command_and_control**

- `observed_flyto2_image_download_arbitrary_file_write_t1105`
- `observed_keyv_cacheable_npm_worm_eth_c2_t1071_001`
- `observed_mini_shai_hulud_npm_supply_chain_c2_t1071_001`
- `observed_ncentral_cve_2026_18577_cloudflared_persistence_t1572`
- `observed_unc1069_axios_waveshaper_t1071_001`
- `template_t1071_001_script_host_repeated_web_connections`
- `template_t1071_004_dns_tunneling_exfil_high_volume_unique_subdomain`
- `template_t1090_001_netsh_portproxy_configuration`
- `template_t1219_002_remote_access_software_execution`

**credential_access**

- `observed_flyto2_env_interpolation_denylist_bypass_t1552`
- `observed_mem0_unauth_config_apikey_ssrf_t1552`
- `observed_open_webui_tool_source_field_readmission_t1552`
- `observed_openclaw_mcp_header_redirect_leak_t1528`
- `observed_qilin_t1555_003`
- `observed_sglang_server_info_credential_leak_t1552`
- `template_gh_pat_token_type_confusion_t1552`
- `template_t1003_001_lsass_memory_repeated_opens`
- `template_t1078_infostealer_credential_replay_burst`
- `template_t1110_003_password_spraying_distinct_account_count`
- `template_t1110_brute_force_high_volume_failed_logons`
- `template_t1552_004_unsecured_credentials_private_keys_key_file_access`
- `template_t1552_005_mcp_db_sql_ssrf_internal_metadata_target`
- `template_t1552_kyocera_address_book_read`
- `template_t1552_printer_credential_page_burst`
- `template_t1552_unsecured_credentials_multi_vendor_printer_admin`
- `template_t1555_003_browser_credential_file_on_command_line`

**defense_impairment**

- `observed_aws_api_mcp_server_policy_load_failure_silent_bypass_t1685`
- `observed_flowise_mcp_npm_config_yes_env_bypass_t1687`
- `observed_maxkb_sendto_fastopen_sandbox_bypass_t1687`
- `template_audit_log_gap_t1685`
- `template_scanner_crash_t1685`

**discovery**

- `observed_open_webui_signin_timing_account_enumeration_t1087`
- `template_t1046_nmap_network_service_discovery`
- `template_t1082_system_information_discovery_recon_commands`
- `template_t1083_file_and_directory_discovery_recon_commands`
- `template_t1482_domain_trust_discovery`

**execution**

- `observed_apostrophecms_apos_create_password_injection_t1059_004`
- `observed_autogpt_redis_pickle_cache_poisoning_rce_t1059_004`
- `observed_banks_prompt_jinja2_ssti_t1059_006`
- `observed_bedrock_agentcore_install_packages_extras_metachar_injection_t1059_004`
- `observed_code_runner_mcp_unauth_run_code_t1059`
- `observed_crpxo_t1059_005`
- `observed_fastgpt_sandbox_regex_bypass_import_t1059_007`
- `observed_flowise_typeorm_datasource_entities_rce_t1059_007`
- `observed_gpt_sovits_webui_shell_injection_t1059_004`
- `observed_open_webui_katex_stack_overflow_xss_t1059_007`
- `observed_open_webui_terminal_preview_iframe_sandbox_t1059_007`
- `observed_praisonai_claude_gha_branch_injection_t1059_004`
- `observed_ragflow_agent_node_name_stored_xss_t1059_007`
- `observed_sglang_lora_adapter_safeunpickler_bypass_rce_t1059_006`
- `observed_sglang_weights_from_disk_pickle_rce_t1059_006`
- `observed_shai_hulud_npm_worm_t1059_003`
- `observed_vllm_assert_security_check_optimized_mode_rce_t1203`
- `observed_windows_mcp_wildcard_cors_powershell_t1059_001`
- `template_t1059_001_powershell_encoded_command_execution`
- `template_t1059_006_python_scripting_interpreter_spawned_by_shell`
- `template_t1204_001_user_execution_malicious_link_click_follow_through`
- `template_t1204_002_downloaded_file_run_by_user`
- `template_t1204_002_unsigned_executable_from_download_folder`
- `template_t1569_002_service_execution_commands`

**exfiltration**

- `observed_miasma_github_graphql_exfil_t1567_001`
- `observed_sglang_nccl_weight_broadcast_exfil_t1048`
- `observed_socks5_null_byte_egress_t1048`
- `observed_socks5_null_byte_egress_t1048_extension`
- `template_t1567_exfiltration_over_web_service_mega_anonfiles_host`
- `template_t1567_file_sharing_host_burst`

**impact**

- `observed_flowise_overrideconfig_ungated_flow_context_injection_t1565_001`
- `observed_open_webui_automation_recurrence_dos_t1499_004`
- `observed_open_webui_calendar_event_destination_bypass_t1565_001`
- `observed_open_webui_channel_message_cross_channel_overwrite_t1565_001`
- `observed_open_webui_folder_delete_ownership_bypass_t1485`
- `observed_open_webui_sync_cleanup_cross_kb_delete_t1485`
- `observed_open_webui_upload_knowledge_id_writeaccess_bypass_t1565_001`
- `observed_sigma_rule_lockbit_btc`
- `observed_vllm_audio_decompression_bomb_t1499_004`
- `observed_vllm_mrope_prompt_embeds_assertion_crash_t1499_004`
- `observed_vllm_structured_outputs_regex_redos_t1499_004`
- `template_t1485_data_destruction_secure_wipe_tooling_mass_deletion`
- `template_t1486_data_encrypted_for_impact_ransomware_extension_marker`
- `template_t1486_t1490_ransomware_chain_temporal`
- `template_t1490_inhibit_system_recovery_vssadmin_shadow_copy_delete`
- `template_t1491_defacement_web_root_content_modification`

**initial_access**

- `observed_agenticmail_mcp_http_unauth_masterkey_tools_t1190`
- `observed_agno_clickhouse_metadata_sqli_t1190`
- `observed_claude_code_action_mcp_json_pr_rce_t1195_001`
- `observed_clawhavoc_claude_skills_t1195_001`
- `observed_f5_tts_finetune_project_name_traversal_t1190`
- `observed_flowise_ipv4_mapped_ipv6_ssrf_bypass_t1190`
- `observed_flowise_sqlite_recordmanager_database_path_override_rce_t1190`
- `observed_flyto2_http_redirect_ssrf_revalidation_gap_t1190`
- `observed_flyto2_sibling_modules_missing_ssrf_guard_t1190`
- `observed_gitlab_mcp_server_unauth_pat_abuse_t1190`
- `observed_gradio_file_fetch_ssrf_metadata_t1190`
- `observed_iran_nexus_tortoiseshell_t1566_002`
- `observed_kong_konnect_mcp_indirect_prompt_injection_t1190`
- `observed_mcp_pinot_unauth_confused_deputy_t1190`
- `observed_megalodon_github_actions_base64_payload_t1195_001`
- `observed_miasma_binding_gyp_command_substitution_t1195_001`
- `observed_microsoft_apm_symlink_dereference_deploy_t1195_001`
- `observed_network_ai_empty_default_secret_t1190`
- `observed_nltk_pathsec_dns_rebind_ssrf_bypass_t1190`
- `observed_nx_console_t1195_001`
- `observed_open_webui_cross_origin_postmessage_prompt_injection_t1189`
- `observed_open_webui_dns_rebind_toctou_ssrf_t1190`
- `observed_open_webui_milvus_collection_name_injection_t1190`
- `observed_open_webui_nat64_ipv6_transition_ssrf_t1190`
- `observed_open_webui_terminal_proxy_9x_encoding_traversal_bypass_t1190`
- `observed_open_webui_vega_resource_loader_ssrf_t1190`
- `observed_pgadmin_ai_assistant_readonly_bypass_t1190`
- `observed_ruflo_mcp_bridge_unauth_terminal_execute_t1190`
- `observed_s1ngularity_nx_npm_token_exfil_t1195_001`
- `observed_sglang_expert_backup_zeromq_pull_rce_t1190`
- `observed_sharepoint_cve_2026_58644_w3wp_shell_spawn_t1190`
- `observed_tanstack_pwn_request_actions_cache_poisoning_t1195_001`
- `template_t1078_remote_logon_burst_per_account`
- `template_t1078_valid_accounts_anomalous_remote_interactive_logon`
- `template_t1133_external_remote_services_anomalous_logontype_10`
- `template_t1133_rdp_logon_burst_from_public_address`
- `template_t1189_drive_by_compromise_legacy_plugin_ua_payload_fetch`
- `template_t1190_exploit_public_facing_app_sqli_auth_bypass_pattern`
- `template_t1190_exploit_public_facing_application_webshell_spawn`
- `template_t1195_001_package_script_lolbin_spawn`
- `template_t1199_trusted_relationship_third_party_contractor_pivot`
- `template_t1566_001_spearphishing_attachment_office_app_child_process`
- `template_t1566_002_spearphishing_link_proxy_side_suspicious_link`

**lateral_movement**

- `observed_open_webui_oauth_token_exchange_audience_confusion_t1550_001`
- `observed_open_webui_realtime_revoked_jwt_accepted_t1550_001`
- `observed_play_t1021_002`
- `template_t1021_001_remote_services_rdp_eventid_4624_logontype_10`
- `template_t1021_002_remote_services_smb_admin_shares_admin_c_ipc`
- `template_t1570_admin_share_file_transfer`

**persistence**

- `observed_claude_code_worktree_git_confusion_t1546_004`
- `observed_miasma_ai_ide_config_poisoning_t1546`
- `observed_photo_zip_nodejs_run_key_persistence_t1547_001`
- `template_t1136_windows_account_creation_burst`
- `template_t1543_003_service_created_user_writable_binary`

**privilege_escalation**

- `observed_claude_code_copy_tmp_symlink_t1068`
- `observed_flowise_nodevm_options_spread_sandbox_escape_t1068`
- `observed_mcp_toolbox_protocol_downgrade_scope_bypass_t1068`
- `observed_open_webui_arena_task_endpoint_submodel_bypass_t1068`
- `observed_open_webui_chat_features_image_gen_permission_bypass_t1068`
- `observed_open_webui_image_edit_permission_check_missing_t1068`
- `observed_open_webui_terminal_identity_spoofing_unsigned_forward_t1068`
- `observed_open_webui_url_idx_backend_bypass_t1068`
- `template_t1098_003_account_manipulation_aws_iam_wildcard_admin_policy_created`

**reconnaissance**

- `template_t1681_threat_intel_lookup_dns`

**resource_development**

- `template_t1583_001_acquire_infrastructure_domains_lookalike_domain`
- `template_t1585_001_establish_accounts_social_media_signup_hosts`
- `template_t1585_001_persona_profile_setup`
- `template_t1585_001_social_media_profile_edit_burst`
- `template_t1585_001_social_media_signup_burst`

**stealth**

- `observed_flowise_python_validator_unicode_homoglyph_bypass_t1027_010`
- `observed_unknown_supply_chain_2026_05_t1036_005`
- `template_t1027_010_encoded_command_payload`
- `template_t1036_005_masquerading_match_legitimate_name_anomalous_path`
- `template_t1218_011_rundll32_user_writable_dll`
- `template_t1574_001_unsigned_dll_from_user_writable_path`

## New rules

140 rules.

**collection**

- `observed_cinder_t1213_002`
- `observed_keydrift_vdaemon_files_t1074_001`
- `observed_volta_identity_report_file_t1074_001`
- `observed_vortex_t1530`

**command_and_control**

- `observed_ai_espionage_linux_domains_t1071_001`
- `observed_chaos_msarat_msi_download_to_programdata_t1105`
- `observed_chaos_msarat_workers_c2_t1102`
- `observed_clickfix_pdfviewer_domains_t1071_001`
- `observed_commodity_loader_infrastructure_t1071_001`
- `observed_gsocket_install_fetch_t1105`
- `observed_gsocket_staging_in_shared_memory_t1090_002`
- `observed_latam_mdoxa_duckdns_c2_t1568`
- `observed_mini_shai_hulud_c2_address_t1071_001`
- `observed_nikc2_server_domain_t1071_001`
- `observed_openvsx_solidity_extensions_t1105`
- `observed_osiris_t1219_002`
- `observed_sckit_dynamic_dns_names_t1568`
- `observed_shared_t1219_002_quick_assist_started`
- `observed_terminalfix_tunnel_domain_t1572`
- `observed_thecom_it_help_domain_t1071_001`
- `observed_turla_shadowwraith_c2_t1071_001`
- `observed_uat12643_mpcmdrun_download_t1105`
- `observed_unc1069_axios_waveshaper_c2_address_t1071_001`
- `observed_xiangge_c2_config_paths_t1071_001`

**credential_access**

- `observed_crypto24_t1056_001`
- `observed_falcon_t1557`
- `observed_lapsus_t1621`
- `observed_n0n_t1539`
- `observed_osiris_t1003_001`
- `observed_uat11985_aitm_password_check_request_t1557`
- `template_t1003_001_lsass_memory_single_open_narrow_access`
- `template_t1528_mcp_oauth_authorize_unlisted_redirect`
- `template_t1621_mfa_request_generation_prompt_burst`

**defense_impairment**

- `observed_brain_cipher_t1685_001_event_log_channel_disabled`
- `observed_brain_cipher_t1685_security_service_delete_flag`
- `observed_osiris_t1685`
- `template_entra_audit_conditional_access_change_t1556_009`
- `template_entra_audit_named_location_change_t1556_009`
- `template_entra_audit_security_defaults_update_t1685`
- `template_t1685_005_security_event_log_cleared`
- `template_t1685_defender_protection_disabled_event`

**discovery**

- `observed_docker_socket_container_discovery_t1613`
- `observed_everest_t1018_public_downloads_scan_output`

**execution**

- `observed_ai_app_server_shell_recon_or_download_t1059_004`
- `observed_bavacai_t1059_003_sysnative_shell_chain`
- `observed_counterfeit_installer_public_random_exe_t1204_002`
- `observed_crypto24_t1569_002`
- `observed_eclipse_remote_service_creation_t1569_002`
- `observed_lazarus_t1204_002_tradertraitor_alticgo_installer`
- `observed_macos_clickfix_curl_hex_path_t1204_004`
- `observed_node_process_pipes_download_to_shell_t1059_004`
- `observed_sckit_random_ps1_in_temp_t1059_001`
- `observed_sglang_dumper_configure_eval_t1059_006`
- `observed_silent_lynx_shortcut_github_script_t1059_001`
- `observed_softwareok_devicesync_python_t1059_006`
- `observed_stable_diffusion_cpp_ckpt_model_load_t1203`
- `observed_teams_itsupport_node_from_appdata_t1059_007`

**exfiltration**

- `observed_agentic_swarm_curl_webhook_site_t1567_004`
- `observed_ai_framework_ntfy_upload_t1567_004`
- `observed_eclipse_t1567_002`
- `observed_macsync_curl_txd_gate_t1041`
- `observed_osiris_t1567_002`

**impact**

- `observed_ai_gateway_callback_and_pool_domains_t1496_001`
- `observed_aoqin_t1486`
- `observed_aoqin_t1490_powershell_starts_mrt`
- `observed_aurora_t1486_esxi_ransom_note`
- `observed_bavacai_t1486_paidmemes_registry_key`
- `observed_blacknevas_t1486_dash_encrypted_extension`
- `observed_booba_project_t1486`
- `observed_bravox_t1486_recovery_notes_ransom_note`
- `observed_chaos_t1486_encryptor_lkey_encrypt_step_arguments`
- `observed_deadlock_t1486_dlock_extension_icon_registry`
- `observed_eclipse_t1486`
- `observed_gunra_t1490_wmic_shadowcopy_delete_by_id`
- `observed_hyflock_t1486_locked_identifier_extension`
- `observed_medusalocker_t1486_advisory_extension_list`
- `observed_metaencryptor_t1485_format_through_psexec`
- `observed_metaencryptor_t1486_encryptor_switches`
- `observed_osiris_t1486`
- `observed_payload_t1486_recover_payload_ransom_note`
- `observed_sglang_router_ha_shutdown_t1489`
- `observed_shared_t1490_boot_failures_ignored`
- `observed_termite_t1486_encryptor_target_switches`
- `observed_threeam_t1486_threeamtime_extension`

**initial_access**

- `observed_aws_compromised_key_quarantine_attached_t1078_004`
- `observed_blinder_tunnel_domains_t1566_002`
- `observed_counterfeit_installer_site_t1189`
- `observed_deutz_updater_writes_scripts_t1195_002`
- `observed_exec_impersonation_invoice_domains_t1566`
- `observed_iis_nemesiis_worker_certutil_download_t1190`
- `observed_kestra_write_to_path_ending_in_configs_t1190`
- `observed_langflow_public_build_with_flow_definition_t1190`
- `observed_langflow_validate_code_from_script_client_t1190`
- `observed_litellm_key_lookup_carries_added_sql_t1190`
- `observed_marimo_terminal_socket_from_script_client_t1190`
- `observed_ollama_write_under_library_dir_t1190`
- `observed_open_webui_playwright_internal_connection_t1190`
- `observed_sglang_bootstrap_route_probe_t1190`
- `observed_springring_helpdesk_tenant_message_t1566_003`
- `observed_storm3429_service_principal_addresses_t1078_004`
- `observed_uat11587_fake_installer_domains_t1189`
- `observed_vllm_image_decoder_spawns_ghostscript_t1190`

**lateral_movement**

- `observed_raspberry_pi_ssh_worm_t1021_004`

**persistence**

- `observed_arcus_media_t1547_001_run_key_cr_svccost`
- `observed_clickfix_pdfviewer_task_runner_t1053_005`
- `observed_commodity_loader_adblock_dll_temp_t1176_001`
- `observed_linux_web_server_shell_recon_or_download_t1505_003`
- `observed_litellm_cook_pth_in_site_packages_t1546_018`
- `observed_lmstudio_writes_mcp_bridge_config_t1546`
- `observed_neural_override_systemhelper_run_key_t1547_001`
- `observed_nikc2_systemlock_run_key_t1547_001`
- `observed_openvsx_solidity_extensions_t1547_001`
- `observed_payoutsking_t1053_005_mozilla_named_system_task`
- `observed_ta456_lempo_run_key_t1547_001`
- `observed_vortex_t1098_005`
- `observed_worldproxypool_scheduled_tasks_t1053_005`
- `template_entra_audit_app_permission_consent_t1098_003`
- `template_entra_audit_application_owner_added_t1098`
- `template_entra_audit_external_user_invited_t1136_003`
- `template_entra_audit_mfa_method_change_t1556_006`
- `template_entra_audit_service_principal_credential_t1098_001`

**privilege_escalation**

- `observed_cloud_extortion_site_collection_admin_added_t1098_003`
- `observed_docker_socket_privileged_container_t1611`
- `template_entra_audit_cross_tenant_partner_change_t1484_002`
- `template_entra_audit_federation_trust_change_t1484_002`
- `template_entra_audit_privileged_role_assignment_t1098_003`
- `template_entra_audit_role_added_outside_pim_t1098_003`
- `template_entra_audit_role_setting_update_pim_t1484`
- `template_t1068_nopac_computer_rename_cve_2021_42278_42287`

**reconnaissance**

- `observed_cairn_autonomous_attack_addresses_t1595`

**stealth**

- `observed_ai_gateway_tmp_python3_supervisord_t1036_005`
- `observed_blinder_tunnel_blackwood_sideload_t1574_001`
- `observed_hyflock_t1036_005_edgeupdate_staging`
- `observed_leaknet_t1620_deno_inline_data_url_payload`
- `observed_m3rx_t1070_004_powershell_self_overwrite`
- `observed_silent_ransom_group_t1036_003_renamed_rclone`
- `observed_terminalfix_dui70_sideload_t1574_001`
- `observed_uat11587_slc_dll_sideload_t1574_001`
- `observed_winrar_extracts_lpk_dll_t1574_001`
- `observed_zimbra_fake_systemd_resolved_in_shm_t1036_005`
