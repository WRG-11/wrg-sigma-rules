# Tortoiseshell / TA456: Two Specific Rules and Six Generic Ones for Fake Personas and Phishing

<!-- NOTE-RULES -->
| Rule | Id | Level | Techniques |
|---|---|---|---|
| [observed_iran_nexus_tortoiseshell_t1583_001](../../resources/examples/resource_development/observed_iran_nexus_tortoiseshell_t1583_001.yml) | `fcaa790d-ca3a-5f9a-be10-b0a1cca743ea` | medium | T1583.001 |
| [observed_ta456_lempo_run_key_t1547_001](../../resources/examples/persistence/observed_ta456_lempo_run_key_t1547_001.yml) | `0076280b-41d9-48e1-9151-9c2bf0410820` | high | T1547.001 |
| [template_t1566_002_spearphishing_link_proxy_side_suspicious_link](../../resources/examples/initial_access/template_t1566_002_spearphishing_link_proxy_side_suspicious_link.yml) | `47c1be88-2c30-54b6-93ed-61dd7049a167` | medium | T1566.002 |
| [template_t1204_001_user_execution_malicious_link_click_follow_through](../../resources/examples/execution/template_t1204_001_user_execution_malicious_link_click_follow_through.yml) | `116db48d-ac21-5299-9738-6847a0b1ded1` | medium | T1204.001 |
| [template_t1585_persona_generation_tooling_on_host](../../resources/examples/resource_development/template_t1585_persona_generation_tooling_on_host.yml) | `601b9767-137e-52c0-9886-88600e27383c` | medium | T1585 |
| [template_t1585_001_social_media_signup_burst](../../resources/examples/resource_development/template_t1585_001_social_media_signup_burst.yml) | `21d315aa-6cff-5644-b4e7-f48c7b03ff46` | medium | T1585.001 |
| [template_t1585_001_social_media_profile_edit_burst](../../resources/examples/resource_development/template_t1585_001_social_media_profile_edit_burst.yml) | `0406f2bb-4bd0-5d83-84a0-f5f3ef9c989e` | medium | T1585.001 |
| [template_t1136_windows_account_creation_burst](../../resources/examples/persistence/template_t1136_windows_account_creation_burst.yml) | `feb5d2c9-944a-518f-ac82-03392c1f7769` | medium | T1136 |
<!-- /NOTE-RULES -->

Two of these eight rules look for something the reports on this Iran-linked group name: a list of domains and the start-up entry of the LEMPO malware. The other six are generic. A hit on one of those six does not point to this group.

## What the reports say

Facebook acted against the group in July 2021 and published 187 of its domains. Proofpoint reported in the same month how the group, which it calls TA456, used a fake social media persona to gain the trust of a worker at an aerospace defence contractor and then sent the LEMPO malware. Both describe invented people who stay consistent across several platforms. Neither says how the pictures or texts were made.

## The two specific rules

**Published domain (T1583.001, `medium`).** A proxy request whose `cs-host` is one of the 187 domains or a subdomain of one. Many imitate mail services, news sites, link shorteners and job sites. The list is from 2021: a domain may have lapsed and belong to somebody else now, and newer domains are not in it.

**LEMPO Run key (T1547.001, `high`).** A Run value named `Schedule` whose data contains `\AppData\Perflog\Schedule.vbs`, as Proofpoint describes it. The rule knows one file name and one folder, and has not been tried on a recorded infection.

## The six generic rules

All six are `medium`.

| Rule | Event | Alert |
|---|---|---|
| Phishing mail (T1566.002) | mail log: an account-warning subject, such as `verify your account`, `password expir`, `urgent action required` or `reset your password`, with a link that contains `/verify/`, `/reset/`, `/secure/`, `/confirm/`, `/update-info/` or `/auth/login?next=` | each mail, except from six known senders such as DocuSign and SendGrid |
| Link click (T1204.001) | proxy log: the referrer is webmail or a messaging site, and the host name contains a word such as `verify`, `login` or `account` before a dot or hyphen | each request, except to seven collaboration sites such as SharePoint and Zoom |
| Persona tools (T1585) | a script host or Python or Node.js process that names `thispersondoesnotexist`, `faker`, `persona_factory`, `fake-name-generator`, `stylegan` or `generated-photos` | each process |
| Sign-ups (T1585.001) | proxy log: a sign-up path on X, Facebook, Instagram, LinkedIn or TikTok | 6 in 30 minutes for one site |
| Profile edits (T1585.001) | proxy log with request bodies: a profile edit on LinkedIn, X, Facebook, GitHub or Medium that sets a title such as `CEO`, `journalist` or `analyst` | 6 in 30 minutes for one site |
| New Windows accounts (T1136) | Windows Security event 4720 | more than 5 in an hour for one `SubjectUserName` |

## What they miss, and what matches by accident

- **Sign-ups and profile edits** are counted per site (`cs-host`), not per user or computer. Six people in a large company who each open a sign-up page raise the alert. Both rules only see what happens behind your own proxy; a group that builds its personas elsewhere leaves nothing in your logs.
- **New Windows accounts** are accounts on your machines, not social media accounts. Onboarding and automation pass the threshold. Exclude the accounts that do it by exact name.
- **Persona tools** also match a developer who uses the `faker` library for test data.
- **Phishing mail and link click** depend on their lists of known senders and sites. Add the services your organisation uses.
- **Link click** and **profile edits** need a proxy that decrypts HTTPS.

In the clean Windows recordings this project uses, the LEMPO, persona tool and account rules did not match (6,410,875 events from seven machines, counted on 2027-01-01). The recordings hold no proxy or mail log, so the other five are not measured. See [rule-evidence.json](../rule-evidence.json). The thresholds are starting values, not taken from the reports.

## What to do

1. Deploy the two specific rules first. Search stored proxy logs for the domains.
2. Warn staff in defence and aerospace work about unknown recruiters who build a friendship fast and then ask them to open a file or link.
3. Use the six generic rules as support for an investigation. One hit alone says little.

---

*Detection content from WinstonRedGuard (WRG-11).*

References:

- [Meta: Taking Action Against Hackers in Iran (2021-07)](https://about.fb.com/news/2021/07/taking-action-against-hackers-in-iran/)
- [Proofpoint: I Knew You Were Trouble: TA456 Targets Defense Contractor with Alluring Social Media Persona](https://www.proofpoint.com/us/blog/threat-insight/i-knew-you-were-trouble-ta456-targets-defense-contractor-alluring-social-media)
