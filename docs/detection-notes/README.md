# Detection notes

Prose write-ups for rules where the reasoning behind the detection logic —
why the signal is specific, what the false-positive trap looks like, what the
coverage gaps are — does not fit in a Sigma rule's `description:` field. Not
every rule has one; these exist for cases worth explaining at length,
usually a novel or actively-exploited technique.

Each note names the rule it accompanies and the merged PR that shipped it, so
the note and the YAML cannot silently drift apart.

| Note | Rule |
|---|---|
| [Rules that matched recorded attack events](recorded-attack-events-2026-12-26.md) | [`persistence/template_entra_audit_service_principal_credential_t1098_001.yml`](../../resources/examples/persistence/template_entra_audit_service_principal_credential_t1098_001.yml) and the other rules in the note's table |
| [Detecting how Eclipse spreads through a remote service](eclipse-remote-service-name-detection-2026-12-26.md) | [`execution/observed_eclipse_remote_service_creation_t1569_002.yml`](../../resources/examples/execution/observed_eclipse_remote_service_creation_t1569_002.yml) |
| [Detecting the Gogs Rebase RCE Before a Patch Exists](gogs-rebase-rce-detection-2026-06-01.md) | [`execution/observed_gogs_rebase_rce_t1059.yml`](../../resources/examples/execution/observed_gogs_rebase_rce_t1059.yml) |
