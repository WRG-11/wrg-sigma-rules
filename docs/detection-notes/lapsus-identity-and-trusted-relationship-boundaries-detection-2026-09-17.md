<!--
Companion detection note covering two LAPSUS$-labelled Sigma rules. The cited
Microsoft report documents the actor's identity-centric access tradecraft, but
does NOT establish either rule's log selection or correlation threshold. These remain test-tier review hypotheses, not actor
attribution on a hit.
- resources/examples/credential_access/observed_lapsus_t1621.yml
- resources/examples/initial_access/template_t1199_trusted_relationship_third_party_contractor_pivot.yml
Primary source: https://www.microsoft.com/en-us/security/blog/2022/03/22/dev-0537-criminal-actor-targeting-organizations-for-data-exfiltration-and-destruction/
No exploit or PoC involved; defensive documentation only.
-->

# LAPSUS$ Identity and Trusted-Relationship Rules: Evidentiary Boundaries

> **Changed on 2027-01-01.** These rules are generic patterns. They lost the `observed_` prefix and the
> tags and reports of threat actors; their detection is the same. Where this note names an actor for
> one of them, it tells why the rule was written, not what a hit proves. The `status` in the rule file
> is the current one.
>
> - `template_t1199_trusted_relationship_third_party_contractor_pivot`

Microsoft tracks DEV-0537 as LAPSUS$ and reports identity-centred activity:
credential and MFA-approval acquisition, compromised credentials used against
VPN, RDP, VDI and identity providers, and access obtained through employees,
suppliers or business partners. That is useful actor and technique context. It
is not evidence that an individual Windows Security event identifies LAPSUS$.

## What the rules actually detect

`observed_lapsus_t1621.yml` matches Entra ID sign-in events whose MFA request failed
(`ResultType` 500121) and alerts when one account has five within ten minutes.
MITRE records that LAPSUS$ spammed users with MFA prompts (T1621); the result code
and description follow the SigmaHQ rule "Multifactor Authentication Interrupted".
The five-in-ten-minutes threshold is a starting value, not one taken from the
source. An earlier T1556 version counted permission changes on objects named
"MFA", which a prompt burst does not produce.

**`template_t1199_trusted_relationship_third_party_contractor_pivot.yml`** matches a successful Kerberos Windows logon
(4624, type 3 or 10) except one by a computer account with a source address. This is a generic
remote-logon heuristic. The source documents supplier and partner access as one
possible route, but it does not show that the resulting sign-in is Kerberos,
appears as this Windows event, or can be distinguished from ordinary employee
and vendor access. Its level is `low`: add your partner accounts or addresses
before alerting on it.

## What the source supports — and what it does not

The source supports treating repeated MFA prompts, account-recovery
activity and third-party access as investigation context when other evidence
already points to this actor. It does not supply a Windows capture, field
mapping, baseline, threshold rationale or an actor-specific indicator for
either rule. MITRE ATT&CK technique labels provide taxonomy, not telemetry
proof.

Accordingly, neither rule should be used for attribution. A hit means only
that the local environment saw the generic condition described above. Treat
both rules as starting points until a source-backed telemetry manifestation and a
real-environment tuning result exist.

## Triage guidance

1. For MFA prompt bursts, identify the initiating identity, approval
   record, help-desk ticket and normal administration workflow before treating
   the event as suspicious.
2. For remote logons, compare the account, source, device posture and expected
   vendor-access path against local identity-provider and VPN/VDI logs; a
   Windows 4624 alone cannot establish a trusted-relationship intrusion.
3. Escalate only when independent context corroborates compromise. Do not add
   the actor name to an incident solely because one of these rules matched.

---

*Detection content from WinstonRedGuard (WRG-11). Sources: [Microsoft Threat
Intelligence: DEV-0537 criminal actor targeting organizations for data
exfiltration and destruction](https://www.microsoft.com/en-us/security/blog/2022/03/22/dev-0537-criminal-actor-targeting-organizations-for-data-exfiltration-and-destruction/),
[MITRE ATT&CK: LAPSUS$](https://attack.mitre.org/groups/G1004/), [MITRE ATT&CK:
T1621](https://attack.mitre.org/techniques/T1621/) and [MITRE ATT&CK:
T1199](https://attack.mitre.org/techniques/T1199/).*
