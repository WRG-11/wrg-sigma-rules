# Detecting the Flowise CSVAgent sandbox-escape RCE (CVE-2026-69264)

<!-- NOTE-RULES -->
| Rule | Id | Level | Techniques |
|---|---|---|---|
| [observed_flowise_csvagent_datauri_pyodide_bridge_rce_t1059_006](../../resources/examples/execution/observed_flowise_csvagent_datauri_pyodide_bridge_rce_t1059_006.yml) | `cd144b51-3611-40fa-9274-c425155bf1a1` | high | T1059.006 |
<!-- /NOTE-RULES -->

Flowise's `CSVAgent` node interpolates an attacker-controlled fragment of a data URI directly into a Python source template, and that template runs inside Pyodide with the default `js` bridge enabled. The bridge is the whole problem: an attacker who can escape the Python string literal gets a `js.eval` call that reaches Node's `globalThis`, and from there dynamic `import('child_process')` is one line away from a shell on the Flowise host. The vendor rates it 9.4 Critical (CVSS 4.0). It is fixed in Flowise 3.1.3.

## What the flaw actually does

`CSVAgent.run()` takes the `csvFile` field's data URI, splits it on `,`, and pops the third segment straight into a Python bootstrap string:

```ts
base64_string = "${base64String}"
```

Neither of the two validators that guard this code path (`validatePythonCodeForDataFrame`, `validateCustomReadCSVFunction`) is ever applied to that bootstrap template — they check other things. So a segment shaped like `";\nimport js\nawait js.eval("...")\n#` closes the string literal early, imports the bridge module, and calls into Node's `fs` or `child_process` modules through Pyodide's WASM boundary. The vendor's advisory includes a full working PoC (verified end-to-end against `flowise@3.1.2` on Node 20.20.2) that writes a proof file to the host filesystem this way.

The part that makes this reachable by anyone, not just an insider: the trigger route `POST /api/v1/prediction/:id` is whitelisted from authentication whenever the chatflow has no `apikeyid` set — which is the default for a newly created chatflow. So the attack is two steps: one authenticated user plants the malicious `csvFile` once (any account with `chatflows:create`, which in most OSS deployments is every registered user), and every subsequent prediction request against that chatflow — from anyone, unauthenticated — re-triggers the RCE.

## The detection signal

The corpus rule (`execution/observed_flowise_csvagent_datauri_pyodide_bridge_rce_t1059_006.yml`) looks for the exact string shape the exploit needs to survive Flowise's own Python string interpolation: a logged request, such as the one that saves the chatflow, containing `csvFile`, together with both `";` (the string-literal terminator) and `import js` (the bridge import). All three must be in the same message. The rule does not check their order or whether they stand next to each other.

That specificity is deliberate. `";` alone is common in ordinary text; `import js` alone could appear in unrelated Python snippets a user pastes. The characters `"`, `;` and space are not in the base64 alphabet, so the content of a valid upload cannot contain either string.

## Known limitation: this needs a log source most environments do not have

This is the rule's most important caveat, and it is not hidden: **it requires application-level logging of request bodies** (a `Message` field carrying the request payload). The crafted `csvFile` is stored with the chatflow, so the request that saves it carries the payload and the later prediction requests do not. Most infrastructure logging — access logs, reverse-proxy logs, standard Node/Express logs — captures the route and status code, not the JSON body. Flowise writes the request body only with `DEBUG=true`, whatever `LOG_LEVEL` says (read in 3.0.13). Without that, or a gateway that logs the requests that save a chatflow, the rule stays silent.

If you run Flowise and want this detection live, the actionable step is upstream of the Sigma rule: turn on body logging for the requests that save a chatflow, and check that one of them shows up in your log.

## What to do right now

Upgrade to Flowise 3.1.3 or later. If you cannot do that yet:

1. **Set `apikeyid` on every chatflow that uses a `CSVAgent` node.** It forces `validateFlowAPIKey` to require auth on `/api/v1/prediction/:id`, which closes the unauthenticated re-trigger path even though the underlying template-injection bug remains.
2. **Restrict `chatflows:create` / `agentflows:create` permissions** to trusted users — the plant step needs one of these.
3. **Strip `csvFile` from any `nodeOverrides` allow-list** on affected chatflows so the malicious value cannot be supplied at prediction time.
4. **Turn on application-level request-body logging** for the requests that save a chatflow if you want the Sigma rule above to have anything to match (see "Known limitation").

---

*Detection content from WinstonRedGuard (WRG-11). Defensive detection of a vendor-disclosed, now-patched vulnerability. Reference: [FlowiseAI/Flowise Security Advisory GHSA-4j8x-x6v7-w9rq](https://github.com/FlowiseAI/Flowise/security/advisories/GHSA-4j8x-x6v7-w9rq).*
