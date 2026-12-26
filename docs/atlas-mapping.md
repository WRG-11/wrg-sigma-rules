# How our rules map to MITRE ATLAS

MITRE ATLAS describes attacks on AI systems. This table lists the 18 rules here whose detection sees behavior that an ATLAS technique describes.

Source: [ATLAS 2026.12](https://github.com/mitre-atlas/atlas-data/releases/tag/v2026.12), released on 2026-12-23. Technique names and IDs come from that release. The mapping is ours; MITRE has not reviewed it.

| ATLAS technique | Rule | Why it fits |
|---|---|---|
| AML.T0081 Modify AI Agent Configuration | [`observed_miasma_ai_ide_config_poisoning_t1546`](../resources/examples/persistence/observed_miasma_ai_ide_config_poisoning_t1546.yml) | A Node.js, Bun or pnpm process writes settings or autorun files of an AI coding assistant. |
| AML.T0081 Modify AI Agent Configuration | [`observed_lmstudio_writes_mcp_bridge_config_t1546`](../resources/examples/persistence/observed_lmstudio_writes_mcp_bridge_config_t1546.yml) | LM Studio writes the file that defines its MCP tool servers. Normal use can write it too. |
| AML.T0081 Modify AI Agent Configuration | [`observed_claude_code_action_mcp_json_pr_rce_t1195_002`](../resources/examples/initial_access/observed_claude_code_action_mcp_json_pr_rce_t1195_002.yml) | A changed `.mcp.json` makes a shell the command of an agent's tool server. |
| AML.T0093 Prompt Infiltration via Public-Facing Application | [`observed_kong_konnect_mcp_indirect_prompt_injection_t1190`](../resources/examples/initial_access/observed_kong_konnect_mcp_indirect_prompt_injection_t1190.yml) | A web request carries instructions for a model in its user agent, where an agent reading the logs will see them. |
| AML.T0054.000 LLM Jailbreak: Prompting | [`observed_pliny_dataset_card_pretext_jailbreak_t1027`](../resources/examples/stealth/observed_pliny_dataset_card_pretext_jailbreak_t1027.yml) | The prompt combines a dataset card frame with a pretext for filling in restricted content. |
| AML.T0053 AI Agent Tool Invocation | [`observed_langroid_sqlchatagent_llm_rce_t1059`](../resources/examples/execution/observed_langroid_sqlchatagent_llm_rce_t1059.yml) | The agent's SQL tool runs statements that execute commands or read and write files. |
| AML.T0053 AI Agent Tool Invocation | [`observed_pgadmin_ai_assistant_readonly_bypass_t1059`](../resources/examples/execution/observed_pgadmin_ai_assistant_readonly_bypass_t1059.yml) | The assistant's SQL tool ends its read-only transaction and then runs a write. |
| AML.T0011.002 User Execution: Poisoned AI Agent Tool | [`observed_clawhavoc_claude_skills_t1195_002`](../resources/examples/initial_access/observed_clawhavoc_claude_skills_t1195_002.yml) | The coding assistant starts a shell or download tool with a skill path on its command line. |
| AML.T0157 AI Agent Activation | [`observed_agenticmail_bridge_wake_unverified_sender_t1566`](../resources/examples/initial_access/observed_agenticmail_bridge_wake_unverified_sender_t1566.yml) | An incoming mail wakes an agent with permission checks off and no sender check in the log line. |
| AML.T0011.000 User Execution: Unsafe AI Artifacts | [`observed_diffusers_weight_map_path_traversal_t1005`](../resources/examples/collection/observed_diffusers_weight_map_path_traversal_t1005.yml) | A model's weight index points to a file outside the model folder, and the file is read. |
| AML.T0025 Exfiltration via Cyber Means | [`observed_sglang_nccl_weight_broadcast_exfil_t1041`](../resources/examples/exfiltration/observed_sglang_nccl_weight_broadcast_exfil_t1041.yml) | A request tells the inference server to send model weights to a remote instance. |
| AML.T0085.000 Data from AI Services: RAG Databases | [`observed_open_webui_knowledge_file_id_cross_user_read_t1005`](../resources/examples/collection/observed_open_webui_knowledge_file_id_cross_user_read_t1005.yml) | A chat request asks the knowledge tools for another user's file. |
| AML.T0085.000 Data from AI Services: RAG Databases | [`observed_open_webui_milvus_collection_name_injection_t1190`](../resources/examples/initial_access/observed_open_webui_milvus_collection_name_injection_t1190.yml) | A retrieval query carries a quote in the collection name, which can reach collections of other users. |
| AML.T0029 Denial of AI Service | [`observed_vllm_structured_outputs_regex_redos_t1499`](../resources/examples/impact/observed_vllm_structured_outputs_regex_redos_t1499.yml) | A request gives the model server a regular expression that is very slow to evaluate. |
| AML.T0029 Denial of AI Service | [`observed_vllm_audio_decompression_bomb_t1499`](../resources/examples/impact/observed_vllm_audio_decompression_bomb_t1499.yml) | An audio upload just under the size limit, which can expand to far more memory when decoded. |
| AML.T0029 Denial of AI Service | [`observed_vllm_audio_upload_pre_limit_memory_exhaustion_t1499`](../resources/examples/impact/observed_vllm_audio_upload_pre_limit_memory_exhaustion_t1499.yml) | An audio upload over the size limit, which the server reads into memory before it checks. |
| AML.T0029 Denial of AI Service | [`observed_open_webui_skill_mention_regex_redos_t1499`](../resources/examples/impact/observed_open_webui_skill_mention_regex_redos_t1499.yml) | A chat message with an unclosed skill mention stalls the server. |
| AML.T0029 Denial of AI Service | [`observed_open_webui_knowledge_search_catastrophic_backtrack_dos_t1499`](../resources/examples/impact/observed_open_webui_knowledge_search_catastrophic_backtrack_dos_t1499.yml) | A knowledge search with a pattern that is very slow to evaluate stalls the server. |

## How we chose

- The detection itself has to show the behavior. A rule for an AI product is not listed only because of the product.
- ATLAS techniques that repeat an ATT&CK technique are left out. For example, AML.T0049 is the ATLAS form of T1190, and the rules already carry the ATT&CK tag.
- Rules for malware that uses a model are left out. They do not detect an attack on an AI system.

A listed rule can match an attempt that failed. Each rule file names its false positives and gaps.

## Why the rules have no ATLAS tag

pySigma accepts a fixed list of tag namespaces, and `atlas` is not in it. A tag would make the rules fail that check, so the mapping is kept here.
