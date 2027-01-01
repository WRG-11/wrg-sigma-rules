# Logs and field names for AI application rules

Many rules in this repository read the log of one application, or a part of a web request that no
server logs by default. A collector does not know these fields. This page says which log to turn on
and how its fields map to the rules. The table in the
[README](../README.md#which-log-each-rule-needs) lists every log source, and the `definition` line
in a rule has the last word for that rule.

## Field names in the rules

| Field | Found in rules for | What to put there |
|---|---|---|
| `Message` | Applications and databases | The whole log line, unless this page names other fields |
| `cs-body` | `webserver` | The request body |
| `cs(Name)` | `webserver` | The request header `Name`. For `Authorization`, only whether it was sent |
| `cs-uri-stem` | `webserver`, `proxy` | The path without the query |
| `cs-uri`, `c-uri` | `webserver`, `proxy` | The whole address, query included |
| `cs-host` | `webserver`, `proxy` | The `Host` header. Two rules for a `webserver` need the port in it |
| `cs-user-agent`, `c-useragent` | `webserver`, `proxy` | The user agent; Sigma uses a different name in each category |
| `cs-bytes` | `webserver` | The size of the request, not of the response |
| `QueryText`, `ServerReadOnlyMode` | `mcp_db_server` | The SQL text and the read-only setting, from a logging proxy |
| `detector`, `evidence` | `wrg_ai_fingerprint` | The output of a code review scanner, not a server log |

Some `webserver` rules give a second pattern with `\x22` in place of a quote. nginx writes a quote
that way unless the format says `escape=json`. You do not have to choose: the rule reads both.

## Open WebUI

### Turn on the audit log

Set these for the Open WebUI process and restart it:

```bash
AUDIT_LOG_LEVEL=REQUEST
AUDIT_EXCLUDED_PATHS=/none
MAX_BODY_LOG_SIZE=65536
```

- `AUDIT_LOG_LEVEL` is `NONE` by default. `METADATA` leaves out the body that most rules read.
- `AUDIT_EXCLUDED_PATHS` is `/chats,/chat,/folders` by default, so chat requests and folder deletes are
  missing. `/none` matches no address. **Do not leave the value empty:** v0.9.5 then skips almost every
  request. In a local trial it logged 4 of 61
  requests, and 46 with `/none`.
- `MAX_BODY_LOG_SIZE` is 2048 bytes by default. A long chat pushes the part a rule reads past that.
- Requests that only read are left out. `ENABLE_AUDIT_GET_REQUESTS=true` adds them, and many lines. The
  sign-out is such a request in v0.9.5.
- A request with neither an `Authorization` header nor a `token` cookie is left out. Sign-in and sign-up
  are always written.

The log is `audit.log` in the data directory, with one JSON object per line. `AUDIT_LOGS_FILE_PATH`
moves it.

**This log holds chat text, names and email addresses.** Open WebUI masks passwords in it, and from
v0.13.1 also fields named like a secret, token or key. It does not mask what a user types into a
chat. Restrict who can read the file, keep it for a short time, and tell your users.

### How the fields map

| The rule reads | The audit log has |
|---|---|
| `Message` | `request_uri` or `request_object` |
| `cs-uri`, `cs-uri-stem`, `cs-uri-query` | `request_uri`, the whole address |
| `cs-body` | `request_object`, the body as text |
| `cs-method` | `verb` |
| `sc-status` | `response_status_code` |
| `cs-user-agent` | `user_agent` |
| `src_ip`, `c-ip` | `source_ip` |
| `user_id` | `user.id` |

`response_status_code` is empty unless `AUDIT_LOG_LEVEL` is `REQUEST_RESPONSE`. That level also writes the
answers, and an answer can hold a sign-in token.

[`open-webui-audit-log.yml`](../resources/pipelines/open-webui-audit-log.yml) does this mapping. It is
a pySigma processing pipeline, and `convert_rule` knows it as `open-webui`.

### Convert a rule

With the MCP server, ask for the pipeline by name: `config={"pipeline": "open-webui"}`. The same call
from a clone, after `pip install -r requirements.txt`:

```bash
python - <<'PY'
from pathlib import Path
from tools.convert_rule import convert_rule_body

rule = Path("rules/impact/observed_open_webui_automation_recurrence_dos_t1499.yml").read_text(encoding="utf-8")
for target in ("splunk", "elastic"):
    print(convert_rule_body(rule, target=target, config={"pipeline": "open-webui"})["query"])
PY
```

```text
(request_uri="*automation*" OR request_object="*automation*") (request_uri IN ("*FREQ=MINUTELY*", "*FREQ=HOURLY*") OR request_object IN ("*FREQ=MINUTELY*", "*FREQ=HOURLY*"))
(request_uri:*automation* OR request_object:*automation*) AND ((request_uri:(*FREQ\=MINUTELY* OR *FREQ\=HOURLY*)) OR (request_object:(*FREQ\=MINUTELY* OR *FREQ\=HOURLY*)))
```

If you use [sigma-cli](https://github.com/SigmaHQ/sigma-cli) with the Splunk plugin, it reads the same file:

```bash
sigma convert -t splunk -p resources/pipelines/open-webui-audit-log.yml \
  rules/impact/observed_open_webui_automation_recurrence_dos_t1499.yml
```

Before you deploy the query:

- Add your index or source type. The query names none.
- In Elasticsearch, give `request_uri` and `request_object` the
  [`wildcard` type](https://www.elastic.co/docs/reference/elasticsearch/mapping-reference/keyword).
  The patterns start and end with `*`, which an analyzed `text` field does not match reliably.
- The mapping was checked against the audit log of a local Open WebUI v0.9.5. It was not run in a SIEM.

### What the audit log cannot show

- **WebSocket connections.** The terminal rule
  (`observed_open_webui_terminal_identity_spoofing_unsigned_forward_t1548`) reads the standard output
  instead. Start Open WebUI with `AUDIT_UVICORN_LOGGER_NAMES=uvicorn.access,uvicorn.error`; without it
  v0.9.5 writes no WebSocket line. Put the whole line in `Message` and convert that rule without the
  pipeline.
- **Request headers.** `observed_open_webui_cross_origin_postmessage_prompt_injection_t1059` needs a
  reverse proxy log. The pipeline refuses it.
- **The address in a sign-in request**, from v0.12.0 on. The sign-in rule needs it as `email`; before
  that version it is inside `request_object`.
- **Tool calls.** The knowledge search rule needs records that Open WebUI does not write.
- **Who opened a realtime connection.** The sign-out rule needs the user in both records. The audit log
  names the user who signs out, but the WebSocket line has only an address.

Four rules are written for a web server log that records bodies, and the audit log can serve them
too: calendar events, Milvus collection names, NAT64 addresses and knowledge uploads.

The address in `request_uri` is decoded once: `%2e%2e%2f` in the request is `../` in the log.

## Flowise

### Turn on the request log

Set these for the Flowise process and restart it:

```bash
DEBUG=true
LOG_LEVEL=debug
LOG_SANITIZE_HEADER_FIELDS=authorization,x-api-key,x-auth-token,cookie
LOG_SANITIZE_BODY_FIELDS=password,pwd,pass,secret,token,apikey,api_key,credential,credentials
```

- `DEBUG=true` adds the body, the query and the headers. Without it every rule that reads a body is blind,
  whatever `LOG_LEVEL` says.
- `LOG_LEVEL=debug` adds requests that only read. By default the log has no `GET` request at all.
- **Without the two `LOG_SANITIZE` lines this log holds passwords and session cookies in plain text.**
  With them, Flowise 3.0.13 masks only the fields at the top of the body. The password a user sets at
  registration is one level deeper and stays readable. The same lines go to the standard output. Restrict
  who can read both.

The log is `server-requests.log.jsonl` in the directory `LOG_PATH` names, with one JSON object per line.
Put the whole line in `Message`.

### What the request log cannot show

- **A saved flow that holds both an `@` and a dot.** Flowise replaces text around the `@` with stars, and
  a flow is one long text. In a local trial, an npm package name such as `@scope/server` and one dot
  hid the whole flow.
- **Whether the request was allowed.** The line is written before the sign-in check and has no status.
- **Outgoing connections.** `observed_flowise_ipv4_mapped_ipv6_ssrf_bypass_t1190` needs network
  connection records from the host.

## Web servers and reverse proxies

64 rule files read a web server log; the README table has three of them, for Flyto2, in other rows. What
each log format lets them find:

| Log format | Rules that can match |
|---|---|
| The `combined` format | 37 |
| Plus headers, host and request size | 43 |
| Plus the request body | 64 |

Seven of them look for a request **without** an `Authorization` header. If the field is missing from
your log, every request looks that way. Do not load these rules until the field is there.

### nginx: headers first

This format adds no body and no secret. It records that an `Authorization` header was sent, not its
value, and keeps one known scanner cookie instead of all cookies:

```nginx
map $request_uri $sigma_path { "~^(?<p>[^?]*)" $p; }
map $http_authorization $sigma_auth { "" "-"; default "sent"; }
map $http_cookie $sigma_cookie { default "-"; "~client_id=nuclei-scanner" "client_id=nuclei-scanner"; }

log_format sigma escape=json
  '{"time":"$time_iso8601","c-ip":"$remote_addr","cs-method":"$request_method",'
  '"cs-host":"$http_host","cs-uri":"$request_uri","cs-uri-stem":"$sigma_path",'
  '"cs-uri-query":"$args","sc-status":"$status","cs-bytes":$request_length,'
  '"cs-user-agent":"$http_user_agent","cs(Authorization)":"$sigma_auth",'
  '"cs-cookie":"$sigma_cookie","cs(x-request-from)":"$http_x_request_from",'
  '"cs(Sec-Fetch-Site)":"$http_sec_fetch_site","cs(Sec-Fetch-Mode)":"$http_sec_fetch_mode",'
  '"cs(MCP-Protocol-Version)":"$http_mcp_protocol_version"}';

access_log /var/log/nginx/sigma.json sigma;
```

Use `$request_uri`, not `$uri`: nginx resolves `../` in `$uri`, and the path traversal rule looks for
it. Use `$http_host`, not `$host`, which drops the port. nginx 1.31.6 answers 400 to a path that climbs
above the root, such as `/a/../../etc/hosts`, and leaves `$request_uri` empty. Only `$request` shows that path.

### nginx: the body, only where a rule needs it

The body holds passwords, keys, chat text and uploaded files. Do not log it for the whole site. Copy
the format above as `sigma_body`, add `"cs-body":"$request_body"` at the end, and use it only for the
paths of the applications you run:

```nginx
location /mcp {
  client_body_buffer_size 64k;
  access_log /var/log/nginx/sigma-body.json sigma_body;
  proxy_pass http://127.0.0.1:8000;
}
```

- `$request_body` has a value only in a location that passes the request on, and only while the body
  fits in memory. A larger one is logged as empty, so an attacker can pad a request to hide it.
- Leave out the sign-in, password and key pages of every application.
- Give the file its own permissions and a short retention, and do not send it where the access log
  goes by habit.

An application log that masks secrets is the safer source when there is one. For Open WebUI, use the
audit log above instead of the proxy.

### Apache

- Headers work as in nginx: `%{Host}i`, `%{x-request-from}i` and so on in `LogFormat`. For
  `Authorization`, set a variable with `SetEnvIf Authorization "." sigma_auth=sent` and log
  `%{sigma_auth}e`. Apache writes `-` when it is not set, which the rules read as "not sent".
- The size of the request is `%I`, which needs `mod_logio`.
- `LogFormat` has no directive for the body. ModSecurity can record it in part `C` of its audit log
  with `SecRequestBodyAccess On`. `mod_dumpio` also can, but its manual limits it to debugging.

## What was checked

| Subject | How |
|---|---|
| Open WebUI settings and fields | Read in the source of v0.9.5, v0.12.0, v0.13.1 and v0.14.3; run in v0.9.5 |
| The WebSocket line | Written by Open WebUI v0.9.5, with and without the setting above |
| Flowise settings and fields | Read in the source of 3.0.13 and run in that version |
| The nginx formats | Run in nginx 1.31.6 with synthetic requests |
| The Apache settings | Read in the manual, not run |
| The field mapping | `tests/test_open_webui_pipeline.py`, with synthetic audit records |

The two applications ran on one computer without internet access. Every request was sent by the author,
with harmless text in place of an attack. No line comes from a real attack.

Sources: Open WebUI [settings](https://docs.openwebui.com/reference/env-configuration),
[audit middleware](https://github.com/open-webui/open-webui/blob/v0.14.3/backend/open_webui/utils/audit.py)
and [log format](https://github.com/open-webui/open-webui/blob/v0.14.3/backend/open_webui/utils/logger.py);
Flowise [logger](https://github.com/FlowiseAI/Flowise/blob/flowise%403.0.13/packages/server/src/utils/logger.ts);
nginx [log module](https://nginx.org/en/docs/http/ngx_http_log_module.html) and
[variables](https://nginx.org/en/docs/http/ngx_http_core_module.html#var_request_body);
Apache [mod_log_config](https://httpd.apache.org/docs/2.4/mod/mod_log_config.html),
[mod_setenvif](https://httpd.apache.org/docs/2.4/mod/mod_setenvif.html),
[mod_logio](https://httpd.apache.org/docs/2.4/mod/mod_logio.html) and
[mod_dumpio](https://httpd.apache.org/docs/2.4/mod/mod_dumpio.html);
ModSecurity [reference manual](https://github.com/owasp-modsecurity/ModSecurity/wiki/Reference-Manual-%28v2.x%29);
Sigma [field names](https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-appendix-taxonomy.md).
