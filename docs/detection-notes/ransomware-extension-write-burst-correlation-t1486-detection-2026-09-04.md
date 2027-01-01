# One Process Writing Many Files with a Ransomware Extension (T1486)

<!-- NOTE-RULES -->
| Rule | Id | Level | Techniques |
|---|---|---|---|
| [template_t1486_data_encrypted_for_impact_ransomware_extension_marker](../../resources/examples/impact/template_t1486_data_encrypted_for_impact_ransomware_extension_marker.yml) | `50910b77-4319-5543-ba9e-71c82dd60560` | medium | T1486 |
<!-- /NOTE-RULES -->

The rule alerts when one program writes more than 20 files in five minutes with one of eight extensions that ransomware is known to add. By then encryption is running. It does not point to an actor.

## What it looks for

- **Event:** a file write (`file_event`, Windows) whose `TargetFilename` ends in `.encrypted`, `.locked`, `.enc`, `.crypto`, `.lockbit`, `.alphv`, `.akira` or `.clop`.
- **Left out:** the `.enc` files that the Tcl language keeps in its `encoding` folder.
- **Alert:** more than 20 such writes by the same `Image` on one `Computer` within 5 minutes. The level is `medium`.

## What it misses

- Any other extension. Many families use a random one for each victim.
- Encryption slower than the threshold, or spread over several programs or computers, because the count is per `Computer` and `Image`.

## Ordinary use that matches

Backup, archive and encryption software that writes `.enc` files in bulk. In the clean Windows recordings this project uses, the rule matched once in 6,410,875 events from seven machines, counted on 2027-01-01 (see [rule-evidence.json](../rule-evidence.json)).

## What to do with a hit

1. Look at the program and the files at once. If you do not know the program, isolate the host first and identify the family later.
2. Add the extensions of newer families that matter to you.
3. Do not use this as the only ransomware alert. It fires after the damage has started.

## Where the rule came from

Until 2026-09-30 this was seven files, one for each of seven named groups, with the same detection. They became one rule without group tags.

---

*Detection content from WinstonRedGuard (WRG-11). MITRE ATT&CK: [T1486](https://attack.mitre.org/techniques/T1486/).*
