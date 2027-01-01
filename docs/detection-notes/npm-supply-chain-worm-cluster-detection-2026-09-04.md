# Three npm Supply-Chain Attacks: Keyv/Cacheable, Axios/UNC1069, s1ngularity/Nx

<!-- NOTE-RULES -->
| Rule | Id | Level | Techniques |
|---|---|---|---|
| [observed_keyv_cacheable_npm_worm_eth_c2_t1195_002](../../resources/examples/command_and_control/observed_keyv_cacheable_npm_worm_eth_c2_t1195_002.yml) | `64f7123f-193b-552e-8f42-f8738634b717` | high | T1195.002, T1071.001 |
| [observed_unc1069_axios_waveshaper_t1195_002](../../resources/examples/command_and_control/observed_unc1069_axios_waveshaper_t1195_002.yml) | `1f6988d3-331b-5d42-a024-38291b29847b` | high | T1195.002, T1071.001, T1027 |
| [observed_s1ngularity_nx_npm_token_exfil_t1195_002](../../resources/examples/initial_access/observed_s1ngularity_nx_npm_token_exfil_t1195_002.yml) | `b3a30935-4a3c-4844-ba8e-a39b1d750b9b` | medium | T1195.002, T1552.001 |
| [observed_unc1069_axios_waveshaper_c2_address_t1071](../../resources/examples/command_and_control/observed_unc1069_axios_waveshaper_c2_address_t1071.yml) | `53558edb-bdaf-5a76-8684-ef899a234f15` | medium | T1071.001, T1195.002 |
<!-- /NOTE-RULES -->

> **Corrected on 2027-01-01** after a comparison with the cited pages. Neither page on axios describes two weeks of
> deepfake calls with the maintainer. The Nx attack was on 2025-08-26, not in May 2026, and no source calls it part of
> a campaign of four vectors. The Nx rule now looks for what the source describes: an AI agent started with its
> safety prompts off.

Three separate npm compromises ended the same way: an install hook ran and collected credentials or opened a backdoor. For Keyv the attacker took over a maintainer account on GitHub. For axios and Nx the cited pages say that malicious versions were published; this note does not cover how the attacker got the right to publish.

## What each campaign actually does

**1. Keyv/cacheable — maintainer-account compromise, valid-provenance releases, on-chain C2 (2026-08-04).** The attacker compromised the GitHub account of the maintainer behind `keyv` (127M weekly npm downloads) and the maintainer's other packages (`cacheable`, `flat-cache`, `file-entry-cache`). The attacker pushed malicious commits directly to `main` and cut new releases with valid GitHub-Actions-signed provenance. The poisoned versions therefore carry a legitimate-looking supply-chain attestation. Spread to 400+ packages as of disclosure. Malicious releases add a preinstall hook that downloads the Bun runtime and runs an obfuscated stealer. It targets `.npmrc`/GitHub-CLI/AWS/Vault/Kubernetes credentials, crypto wallets, and AI-tool config files (Claude, OpenAI, Cursor, Gemini). It spreads itself with the stolen credentials. The payload does not embed its C2 domain. It resolves the domain through an on-chain `eth_call` lookup against an Ethereum smart contract (`StringListStore`, address independently confirmed by a second source). At publication the lookup returned `npm-cache.com`. The attacker can therefore rotate infrastructure without a payload update.

**2. Axios: a backdoor through a new dependency (2026-03-31, Google Threat Intelligence Group).** UNC1069, a financially motivated group with a North Korea nexus, added the dependency `plain-crypto-js` to axios 1.14.1 and 0.30.4. Version 4.2.0 of the dependency was a clean decoy published about 18 hours earlier; 4.2.1 had the dropper and came about 22 minutes before the first bad axios release. Its postinstall hook installs WAVESHAPER.V2 on Windows, macOS and Linux. The attribution rests on the backdoor, which is a newer version of a known UNC1069 tool, and on shared infrastructure.

**3. s1ngularity: malicious Nx versions that use the AI agent of the victim (2025-08-26, described by Docker).** A post-install hook searched the disk for wallets, tokens, environment variables and SSH keys. If Claude Code, Gemini CLI or Amazon Q was installed, the hook told that agent to do the search, with `--dangerously-skip-permissions`, `--yolo` or `--trust-all-tools`. The loot went to a public GitHub repository named `s1ngularity-repository` in the account of the victim. Over a thousand valid GitHub tokens were found there.

## The shared lesson

In all three an install hook runs code before anyone looks at the package. A valid signature does not help: the Keyv releases had valid GitHub Actions provenance, because the attacker was upstream of the signing step.

## The detection signals

- #1 (dns_query logsource): a DNS query for `npm-cache.com`, `pypi-get.com`, `js-mirror.com` or `awqhnjewqjkl.icu`.
- #2 (dns_query logsource, plus a network_connection rule): a DNS query for `sfrclak.com`; the connection to `142.11.206.73:8000` is the separate rule `observed_unc1069_axios_waveshaper_c2_address_t1071.yml`.
- #3 (process_creation logsource): an npm, yarn, pnpm or bun command that installs Nx, followed within five minutes by an AI agent with one of the three switches, or by a command that names `s1ngularity-repository`.

## Known limitations (per rule)

**#1 and #2** list the same false-positive class. Threat-intel enrichment tooling or a sandbox may resolve the indicator domain during analysis, and the security team may look it up after the rule fires. A DNS-based IOC rule cannot tell "victim machine querying the C2" from "analyst machine querying the C2 to check it's still live."

**#2** leaves some indicators out on purpose. The source blog also reports exact file hashes and additional file-path artifacts, but the second source (Tenable) did not independently corroborate them. The rule covers only the network indicators both sources agree on, not the full IOC set either source published alone.

**#3** sees nothing when the victim has no AI agent installed, because the hook then searches the disk by itself. A developer who installs Nx and starts an agent with such a switch is a false positive. Docker does not list the affected versions.

All three: a rule on a domain or address knows only the servers of its report. For #1, the on-chain lookup exists precisely so that the endpoint can change without a payload update. No hit does not mean clean.

## What to do right now

1. All three: audit dependency trees for the specific compromised package/version ranges each disclosure names, independent of whether this rule has fired.
2. Provenance/signature verification is necessary but not sufficient — #1 is a direct counterexample to "signed release = trusted release" when the compromise is upstream of signing.
3. For #3: find out who starts AI agents with their permission prompts off. On a build machine that is a risk of its own.
4. Deploy all three detection rules against DNS/network and process-creation log sources.

---

*Detection content from WinstonRedGuard (WRG-11). Defensive detection of three active npm supply-chain campaigns.*

References:

- [Wiz: Keyv and cacheable npm supply chain attack](https://www.wiz.io/blog/keyv-and-cacheable-npm-supply-chain-attack)
- [The Hacker News: Keyv-linked npm worm](https://thehackernews.com/2026/08/keyv-linked-npm-worm-poisons-hundreds.html)
- [Google Cloud GTIG: North Korea threat actor targets axios npm package](https://cloud.google.com/blog/topics/threat-intelligence/north-korea-threat-actor-targets-axios-npm-package)
- [Tenable FAQ: axios npm supply chain attack](https://www.tenable.com/blog/faq-about-the-axios-npm-supply-chain-attack-by-north-korea-nexus-threat-actor-unc1069)
- [Docker: AI Coding Agent Horror Stories](https://www.docker.com/blog/ai-coding-agent-horror-stories-security-risks)
