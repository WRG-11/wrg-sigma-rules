# Detecting Four More Open WebUI Bugs: Incomplete Fixes and Split Enforcement (CVSS 5.3-7.7)

<!-- NOTE-RULES -->
| Rule | Id | Level | Techniques |
|---|---|---|---|
| [observed_open_webui_milvus_collection_name_injection_t1190](../../resources/examples/initial_access/observed_open_webui_milvus_collection_name_injection_t1190.yml) | `fc142bf8-d437-424b-8ca6-bdea71f52959` | medium | T1190 |
| [observed_open_webui_signin_timing_account_enumeration_t1087](../../resources/examples/discovery/observed_open_webui_signin_timing_account_enumeration_t1087.yml) | `39cb81ff-e77b-461e-a182-7b09f4bb18f0` | low | T1087 |
| [observed_open_webui_terminal_proxy_9x_encoding_traversal_bypass_t1190](../../resources/examples/initial_access/observed_open_webui_terminal_proxy_9x_encoding_traversal_bypass_t1190.yml) | `1f2e3d4c-5b6a-4978-8c9d-0a1b2c3d4e51` | high | T1190 |
| [observed_open_webui_realtime_revoked_jwt_accepted_t1550_001](../../resources/examples/lateral_movement/observed_open_webui_realtime_revoked_jwt_accepted_t1550_001.yml) | `4c5d6e7f-8091-4a23-bc3d-4e5f60718293` | low | T1550.001 |
<!-- /NOTE-RULES -->

Four Open WebUI vulnerabilities without one shared mechanism. Three of the four have the same shape: a PRIOR fix or a DIFFERENT surface got a control right, and this bug is where that control didn't reach.

## What each flaw actually does

**1. An ACL fix that doesn't cover one backend's multitenancy mode (CVE-2026-54019, CVSS 6.5).** Open WebUI added collection-level ACL checks for its vector-store backend — but the check is bypassable when Milvus multitenancy mode is specifically enabled: the ACL layer lets unknown, non-knowledge-base collection names through as legacy/ephemeral collections, and in multitenancy mode that user-controlled name becomes a `resource_id` interpolated DIRECTLY into a Milvus query expression with no escaping. This is explicitly an incomplete fix for an earlier CVE (CVE-2026-44560) — the prior patch closed one path, not this multitenancy-specific one.

**2. A performance property becomes a side channel (CVE-2026-59218, CVSS 5.3).** Signin looks up a submitted email and only runs bcrypt verification when a matching record EXISTS. Bcrypt is deliberately slow — that's the point of using it — so registered-account attempts take measurably longer than attempts against a never-registered email, letting an unauthenticated caller enumerate valid accounts purely from response latency, no password guessing needed.

**3. An 8-round decode cap against a 9-round-encoded payload, again (CVE-2026-59221, CVSS 7.7).** This is itself an incomplete fix for an EARLIER traversal bug (GHSA-r2wg-2mcr-66rv) in the same function. `_sanitize_proxy_path()` decodes a path parameter for up to 8 `unquote()` rounds before checking for traversal — a path encoded 9 times still carries one layer of percent-encoding after 8 rounds, so the check runs against literal `%2E%2E%2F` text and passes; the upstream terminal server then decodes it itself and reconstructs the traversal.

**4. HTTP enforces revocation, realtime doesn't (CVE-2026-59219, CVSS 7.1).** HTTP auth correctly rejects a JWT recorded as revoked in Redis (sign-out or OIDC back-channel logout). Socket.IO connect/join paths and the terminal WebSocket first-message auth validate the token with `decode_token()` only — signature and expiry, never the Redis revocation keys. A token revoked by the exact action meant to kill it keeps authenticating new realtime connections.

## The shared lesson (for #1, #3, #4)

Three of these four are the same lesson from a different angle than the other Open WebUI notes here: it's not enough to fix a vulnerability once — verify the fix covers every CONFIGURATION VARIANT (#1: multitenancy mode specifically), every ENCODING DEPTH an attacker can push to (#3: round 9 when the cap is 8), and every SURFACE that needs the same check (#4: realtime paths alongside HTTP). An incomplete fix that closes the common case looks identical to a complete fix until someone checks the uncommon one.

## The detection signals

- #1 (webserver logsource): a POST to `/api/v1/retrieval/query/collection` or `/query/doc` whose body names a collection containing a single quote. The names travel in the JSON body, and the injection needs the quote to leave the Milvus string.
- #2 (authentication logsource): sign-in attempts from one source with more than 20 different e-mail addresses in 10 minutes, a stand-in by volume, since Sigma cannot natively express a latency-comparison condition.
- #3 (webserver logsource): a terminal-proxy request path holding a dot or slash percent-encoded nine or more times (`%` followed by eight or more `25`).
- #4 (application logsource): a sign-out followed by a realtime connection of the same user (`user_id`) within one hour. A user who signs out and in again matches too. Tying one revoked `jti` to a later connection needs application logs that most systems do not keep.

## Known limitations (per rule)

#1 only applies to deployments on Milvus with multitenancy mode enabled, and needs request bodies in the log.

**#2** is a coarse volume-based proxy, not a direct timing measurement — Sigma has no native way to express "response B took longer than response A," so this rule flags request pattern, not the actual side channel. A credential-stuffing DEFENSE tool or bulk-validation feature can also produce this pattern.

#3 needs the request path as received: a proxy that decodes or normalises it before logging hides the payload.

**#4** ties the two events to one user, not to one token (`jti`) — application-level `jti` correlation would be a stronger signal where available. Also inapplicable to deployments with no Redis configured, since per-token revocation isn't supported there at all.

All four: on a deployment upgraded past its fix (#1: 0.9.6+, #2 and #4: 0.10.0+, #3: 0.10.0+), a matching event reflects rejected/inert behavior.

## What to do right now

1. **Upgrade**: #1 to 0.9.6+; #2, #3, #4 to 0.10.0+.
2. When you fix a security bug, explicitly test every configuration variant (#1), every parameter-depth boundary near your chosen limit (#3), and every alternate surface reaching the same protected resource (#4) — not just the originally-reported case.
3. Deploy the four detection rules above against the log sources each requires.

---

*Detection content from WinstonRedGuard (WRG-11). Defensive detection of four vendor-disclosed, now-patched vulnerabilities. References: [open-webui/open-webui GHSA-p5cp-r7rg-qpxc](https://github.com/open-webui/open-webui/security/advisories/GHSA-p5cp-r7rg-qpxc), [GHSA-7rw5-9f7q-xj36](https://github.com/open-webui/open-webui/security/advisories/GHSA-7rw5-9f7q-xj36), [GHSA-frvj-c5qp-xj4w](https://github.com/open-webui/open-webui/security/advisories/GHSA-frvj-c5qp-xj4w), [GHSA-855v-hq7w-jmjw](https://github.com/open-webui/open-webui/security/advisories/GHSA-855v-hq7w-jmjw).*
