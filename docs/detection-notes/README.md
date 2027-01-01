# Detection notes

Prose write-ups for rules where the reasoning behind the detection logic —
why the signal is specific, what the false-positive trap looks like, what the
coverage gaps are — does not fit in a Sigma rule's `description:` field. Not
every rule has one; these exist for cases worth explaining at length,
usually a novel or actively-exploited technique.

The table at the top of each note gives the id, level and techniques of its
rules. `scripts/detection_note_rules.py` writes it from the rule files and
checks the levels and technique numbers in the text. If a rule file is renamed,
run the script: it finds the rule by its id.

| Note | Rule |
|---|---|
| [Rules that matched recorded attack events](recorded-attack-events-2026-12-26.md) | [`persistence/template_entra_audit_service_principal_credential_t1098_001.yml`](../../resources/examples/persistence/template_entra_audit_service_principal_credential_t1098_001.yml) and the other rules in the note's table |
| [Docker socket abuse, an SSH worm and a new site administrator](container-socket-ssh-worm-and-site-admin-2026-12-26.md) | [`discovery/observed_docker_socket_container_discovery_t1613.yml`](../../resources/examples/discovery/observed_docker_socket_container_discovery_t1613.yml)<br>[`privilege_escalation/observed_docker_socket_privileged_container_t1611.yml`](../../resources/examples/privilege_escalation/observed_docker_socket_privileged_container_t1611.yml)<br>[`lateral_movement/observed_raspberry_pi_ssh_worm_t1021_004.yml`](../../resources/examples/lateral_movement/observed_raspberry_pi_ssh_worm_t1021_004.yml)<br>[`privilege_escalation/observed_cloud_extortion_site_collection_admin_added_t1098_003.yml`](../../resources/examples/privilege_escalation/observed_cloud_extortion_site_collection_admin_added_t1098_003.yml) |
| [Detecting how Eclipse spreads through a remote service](eclipse-remote-service-name-detection-2026-12-26.md) | [`execution/observed_eclipse_remote_service_creation_t1569_002.yml`](../../resources/examples/execution/observed_eclipse_remote_service_creation_t1569_002.yml) |
| [Detecting the Gogs Rebase RCE (CVE-2026-52806)](gogs-rebase-rce-detection-2026-06-01.md) | [`execution/observed_gogs_rebase_rce_t1059_004.yml`](../../resources/examples/execution/observed_gogs_rebase_rce_t1059_004.yml) |
