<!--
Companion detection note covering TWO sibling Sigma rules -- a DIFFERENT shape than every other note
in this corpus: these are not vendor-disclosed vulnerabilities, they are static blockchain-address
sanctions matches sourced directly from OFAC:
- resources/examples/impact/observed_sigma_rule_lazarus.yml
- resources/examples/impact/observed_sigma_rule_lockbit_btc.yml
Sources: OFAC "Recent Actions" pages of 2022-04-14 (Lazarus Group) and 2024-02-20 (two LockBit
affiliates), and Treasury press release JY2114 about the second one.
No exploit/PoC involved -- these are compliance/sanctions detections, not vulnerability detections.
-->

# Detecting Interactions with OFAC-Sanctioned Wallets: Lazarus and LockBit

> **Corrected on 2027-01-01.** Both rules were compared with the OFAC pages.
>
> - The LockBit rule looked for `bc1qjnt7vjqyzpyjs6ne5xfu44p4uy4xyl0vudr4dp`. OFAC does not list that address
>   and its checksum is wrong, so no wallet can have it and the rule could not match. It now looks for the ten
>   addresses in the OFAC entry.
> - The Lazarus address was right, but this note and the rule tied it to the mixer Blender.io and to 2022-05-06.
>   OFAC lists it for the Lazarus Group itself, since 2022-04-14.

Two of this corpus's simplest rules by construction, and worth noting as a distinct category from everything else in this repo: they don't detect a vulnerability or an attack technique at all — they detect a wallet transacting with an address the US Treasury has formally sanctioned. The entire detection logic is an address-equality match; the value of the rule is entirely in the address itself being correct and current, not in any clever detection engineering.

## What each rule flags

**1. `0x098b716b8aaf21512996dc57eb0615e2383e2f96` (Ethereum): Lazarus Group.** OFAC added this address to its existing entry for the Lazarus Group on 2022-04-14 (program DPRK3). More addresses followed on 2022-05-06; the rule does not have them.

**2. Nine Bitcoin addresses and one Ethereum address: two LockBit affiliates.** OFAC listed two people on 2024-02-20 (program CYBER2). Eight of the Bitcoin addresses and the Ethereum address belong to one entry, the ninth Bitcoin address to the other. Treasury describes both people as LockBit affiliates.

## Why this is a different kind of rule than the rest of this corpus

Every other rule in this corpus detects a TECHNIQUE — a process-creation pattern, a network indicator, an application-log signature — that generalizes to any deployment matching the described conditions. These two rules detect a SPECIFIC, STATIC FACT: these exact addresses were sanctioned on this exact date for this exact reason. There's no "false positive due to a coincidental pattern match" risk the way a regex-based process-creation rule has — either the counterparty address in the observed transaction IS this literal string, or it isn't. The tradeoff is the opposite kind of fragility: the rule's entire value has a shelf life tied to whether the address stays sanctioned, stays associated with this actor, and stays in active use by anyone the rule's operator would transact with.

## Known limitations (per rule)

**Both** rules' `falsepositives` sections are honest about a real class of legitimate hits, not a hedge: blockchain-analytics and research platforms interact with sanctioned addresses PRECISELY BECAUSE they trace them, and exchange compliance workflows handle seized/frozen funds under legal process. A hit on either rule from a known compliance or research platform's own wallet infrastructure is expected behavior, not an incident.

**Both** rules are fixed address lists with no update mechanism — a sanctioned address that gets added to a broader Treasury list update, or a NEW Lazarus/LockBit-associated address disclosed later, requires a separate rule or a maintained address-list feed; the rule only knows the addresses written in it. The Lazarus rule has the first of at least eight addresses in the OFAC entry.

## What to do with a hit

1. Verify the transaction is not originating from a known compliance/blockchain-analytics/exchange-seizure workflow (the documented false-positive class) before escalating.
2. If genuinely unexpected: this is a sanctions-exposure event, not just a security incident — treat it with the regulatory/legal urgency that implies (OFAC sanctions violations carry strict-liability civil penalty exposure independent of intent), not only an IR playbook.
3. Cross-reference the counterparty address against OFAC's SDN list directly (not just this static rule) if evaluating whether the sanction is still current — Treasury designations can be updated or, rarely, delisted.
4. Consider whether this deployment needs an address-list-driven detection layer (rather than one rule per address) if OFAC-sanctioned-crypto-wallet coverage is meant to be comprehensive rather than these two specific historical designations.

---

*Detection content from WinstonRedGuard (WRG-11). Sanctions/compliance detection, not vulnerability detection. References: [OFAC, 2022-04-14 (Lazarus Group)](https://ofac.treasury.gov/recent-actions/20220414), [OFAC, 2024-02-20 (LockBit affiliates)](https://ofac.treasury.gov/recent-actions/20240220), [Treasury press release JY2114](https://home.treasury.gov/news/press-releases/jy2114).*
