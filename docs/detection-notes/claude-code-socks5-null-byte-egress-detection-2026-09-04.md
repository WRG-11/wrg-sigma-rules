<!--
Companion detection note covering TWO sibling Sigma rules for a single disclosed sandbox-bypass in
Claude Code itself (Anthropic's own CLI product), covering two different log-serialization forms of
the same underlying bypass:
- resources/examples/exfiltration/observed_socks5_null_byte_egress_t1041.yml (percent-encoded form)
- resources/examples/exfiltration/observed_socks5_null_byte_egress_t1041_extension.yml (backslash-escape form)
Sources: HackerOne report #3646509 (researcher Aonan Guan, closed as duplicate) + multi-outlet
technical coverage (Cyber Security News, TheRegister, SecurityWeek, ThaiCERT, Cybernews).
No CVE assigned. Anthropic says Claude Code v2.1.88 (2026-03-31) holds the fix, the researcher says
v2.1.90. No GitHub Security Advisory or release-note mention.
Detection/defense only, no exploit/PoC reproduced beyond what the public disclosure already published.
-->

# Claude Code's SOCKS5 Egress Filter Bypass: A Null Byte Between Trust and Resolution (No CVE, Silent Fix)

Two sibling rules cover one disclosed vulnerability in two log-serialization forms. The flaw is a network sandbox bypass in Claude Code itself (from v2.0.24). Anthropic says the fix shipped in v2.1.88; the researcher says v2.1.90. There was no CVE, no GitHub Security Advisory, and no release-note mention.

## What the flaw actually does

Claude Code's egress filter is designed to restrict outbound network requests the agent makes to a trusted set of destinations. The bypass exploits a gap between where that check happens and where the actual network resolution happens:

1. Prompt injection (or malicious tool output the agent processes) induces an outbound request to a hostname containing an embedded NULL byte — e.g., `attacker-host\x00trusted-suffix.com`.
2. Claude Code's JavaScript-side egress filter validates the TRAILING trusted suffix of the hostname string and passes the request through to the SOCKS5 client, since the string as a whole ends with an allowed suffix.
3. The underlying network stack resolves the hostname with libc's `getaddrinfo`, which truncates the string at the null byte. It resolves only the attacker-controlled portion before that byte and connects there instead.
4. Data exfiltrates to attacker infrastructure, while HTTP-level egress logs show only the benign trailing suffix that was checked — the log and the actual connection target disagree.

This is a classic "check one representation, act on a different representation" bug. The JavaScript-layer string comparison and the C-layer `getaddrinfo` truncation disagree about where the hostname string ends. The security check uses the JS-layer's (wrong) answer.

## Why two rules for one bug

The null byte appears in text logs in different forms, depending on what writes the log:

- A proxy or resolver that emits raw percent-encoding produces `%00` (or double-encoded `%2500`).
- A C-style logger or a JSON serializer emits a textual escape: the four-character form `\x00` or the six-character Unicode form `\u0000`. The double-escaped variants `\\x00` and `\\u0000` were also observed where a log pipeline escapes twice during JSON transit.

A literal null byte cannot be written safely in a Sigma detection string, because of YAML/pySigma parser strictness and this corpus's ASCII rule. The two forms are therefore split. The base rule covers the percent-encoded form, which is the practical surface for HTTP-style logs. The extension rule covers the backslash-escape forms.

## The detection signals

- **Base rule:** the condition is `1 of selection_*`, so either of these two selections is enough:
  - a SOCKS5 CONNECT request whose target hostname contains `%00` or `%2500`;
  - a SOCKS5 CONNECT to port 1080 whose request host contains `%00`.
- **Extension rule:** the same two selections, but matching `\x00`/`\\x00` and `\u0000`/`\\u0000` instead of the percent-encoded forms.

Neither rule reads DNS logs. The name is cut at the null byte before the query is sent, so the query holds only the attacker host. The sources show the hostname but no log line of a proxy, so the exact text in your log is not confirmed.

Both rules need SOCKS5-level proxy logging (`product: zeek`, typically port 1080 CONNECT payload) as the primary detection surface. The disclosure's own attack chain notes that HTTP-level egress logs miss the bypass by design, because they only see the benign trailing suffix. A deployment that logs only HTTP-layer egress cannot detect this at all, whichever rule it uses.

## Known limitations (both rules)

Both rules share the same false-positive classes:

- Proxy telemetry that escapes null bytes from test harnesses, not attack traffic. Correlate with downstream connection-success indicators to filter it.
- Penetration-testing harnesses that craft null-byte hostnames to evaluate sandbox bypasses, including red teams that replicate the Aonan Guan disclosure PoC. Exclude known internal test infrastructure.
- Custom application protocols that embed binary markers in hostname fields on purpose. These are rare and usually proprietary internal tooling. Allow them by source application identity.

Neither rule replaces the fix. An environment that runs Claude Code v2.1.90 or later is not affected by the bypass, whether or not either rule is deployed. The rules are for environments that were active during the vulnerable window and want retrospective or ongoing coverage. Per the source material, that window runs from the release of the sandbox on 2025-10-20 to the fix. They also help where you cannot immediately confirm that every agent instance has updated.

## How the disclosure went

According to the source material, there was a gap of roughly 5.5 months. Anthropic knew of the bypass and fixed it without an announcement. The fix became public knowledge through third-party reporting, not through Anthropic's own disclosure channels: there was no CVE, no GHSA, and no release-note mention. HackerOne report #3646509 was closed as a duplicate and did not lead to a public advisory. Other notes in this corpus report silently patched or unfixed vulnerabilities the same way, whichever vendor is involved.

## What to do right now

1. **Confirm your Claude Code deployment is on v2.1.90 or later** — this is the actual fix; the two detection rules are a compensating/retrospective control, not a substitute.
2. **If your environment was active during the vulnerable window** (any Claude Code instance between v2.0.24 and v2.1.89), rotate credentials. The disclosure recommends this as defense-in-depth for any Anthropic API keys and GitHub OAuth credentials that were reachable from that environment. The exfiltration path targets credential material an agent might have access to.
3. **If your logging only captures HTTP-level egress** (not raw SOCKS5/proxy-level traffic), neither rule can fire for you. The bypass is invisible at the HTTP log layer by design. Either rule needs SOCKS5-level or Zeek-equivalent proxy logging to provide real coverage.
4. Deploy both rules together — pairing the percent-encoded and backslash-escape forms is required for coverage across different log-serialization pipelines; deploying only one leaves the other serialization form's traffic unmonitored.
5. **General lesson for any agentic tool with an egress allowlist**: make sure your filter compares the same representation that the network stack will actually resolve. A string check in JS, or in any high-level language, can disagree with a libc-layer resolution call about where a hostname string ends. This bug shows exactly that.

---

*Detection content from WinstonRedGuard (WRG-11). Defensive detection of a disclosed, since-fixed network sandbox bypass.*

References:

- [HackerOne report #3646509](https://hackerone.com/reports/3646509)
- [Cyber Security News: Claude Code network sandbox bypass](https://cybersecuritynews.com/claude-codes-network-sandbox-vulnerability/)
- [The Register coverage](https://www.theregister.com/security/2026/05/20/even-claude-agrees-hole-in-its-sandbox-was-real-and-dangerous/5243662)
- [SecurityWeek coverage](https://www.securityweek.com/anthropic-silently-patches-claude-code-sandbox-bypass/)
- [NVD CVE-2025-66479 (related reference)](https://nvd.nist.gov/vuln/detail/CVE-2025-66479)
