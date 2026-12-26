<!--
Companion detection note for four rules:
- resources/examples/discovery/observed_docker_socket_container_discovery_t1613.yml
- resources/examples/privilege_escalation/observed_docker_socket_privileged_container_t1611.yml
- resources/examples/lateral_movement/observed_raspberry_pi_ssh_worm_t1021_004.yml
- resources/examples/privilege_escalation/observed_cloud_extortion_site_collection_admin_added_t1098_003.yml
-->

# Docker socket abuse, an SSH worm and a new site administrator

Each rule follows one action from a public report.

| Technique | Signal | Source |
|---|---|---|
| T1613 | `curl` reads the container or image list from the Docker socket | [Sysdig](https://sysdig.com/blog/agentic-threat-actor-hits-the-orchestration-plane-ai-agent-driven-container-escape) |
| T1611 | `curl` asks the Docker socket for a privileged container | the same Sysdig report |
| T1021.004 | `sshpass` started with the worm's password | [SANS ISC diary 32708](https://isc.sans.edu/diary/32708) |
| T1098.003 | A site collection administrator is added | [Unit 42](https://unit42.paloaltonetworks.com/identity-extortion-cloud-lateral-movement/), operation name from [Microsoft](https://learn.microsoft.com/en-us/purview/audit-log-activities) |

## Known limitations

- None of the four was measured on clean logs, and we found no recorded event of these actions. The sample events are written from the reports.
- The Docker rules see `curl` only. Another client, or a request body read from a file, is missed.
- Sysdig also describes shell checks such as `test -S`. The shell runs those itself, so process logs do not show them.
- The SANS diary names `sshpass` and the password but does not print the command. A password passed in a file or an environment variable is missed.
- Unit 42 describes the new administrator but does not print the audit event. The rule matches every site, not only OneDrive, because we had no recorded event to confirm the field that holds the site address.
