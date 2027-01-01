# Detecting commands that a broken-into AI application server starts

<!-- NOTE-RULES -->
| Rule | Id | Level | Techniques |
|---|---|---|---|
| [observed_ai_app_server_shell_recon_or_download_t1059_004](../../resources/examples/execution/observed_ai_app_server_shell_recon_or_download_t1059_004.yml) | `2d6c8e17-b5f3-4a08-9d72-64e0a1b9f35c` | medium | T1059.004 |
<!-- /NOTE-RULES -->

The rule finds commands that attackers run through Langflow, LiteLLM, n8n, Flowise, Node-RED or Open WebUI on Linux. It reads process start events with the command line of the parent process.

## What it looks for

| Command | Servers | Where it was seen |
|---|---|---|
| `python -c` with `urlretrieve(` | all six | Wiz: a miner download on LiteLLM |
| A name under `oast.fun`, `.live`, `.me`, `.online`, `.pro` or `.site` | all six | Wiz: `ping` to `oast.fun`. The other five are in the Interactsh documentation |
| `base64 -d` into `sh`, `bash` or `dash` | all six | Wiz: Node-RED. The form without spaces, `{base64,-d}\|{bash,-i}`, is our addition |
| A program directly in a `.claude` folder | all six | Wiz: a miner named `unicorn` on Langflow |
| `id`, `whoami`, `curl`, `wget`, `/etc/passwd` | Langflow, LiteLLM, n8n | Sysdig, and the n8n and LiteLLM advisories |

Wiz saw each of the first four on one or some of these servers. The rule looks for them on all six.

## How the servers appear in a process list

- **Flowise:** `node /usr/local/bin/flowise start`, read from a running 3.0.13 container.
- **Open WebUI:** `python3 -m uvicorn open_webui.main:app`, from the start script of the v0.9.5 image.
- **Node-RED:** it starts as `node .../node-red/red.js` and then renames its process to `node-red`, from its source code. The `--title` option gives it another name, and the rule then misses it.

## Ordinary use

- Node-RED has a ping node, so `ping` alone is not a sign. The rule needs the callback domain.
- A Node-RED or Flowise flow can run `curl` for a good reason, so the last row of the table leaves them out.
- An n8n Execute Command node that runs `curl` does match. List its command lines and filter them.
- Claude Code can be installed in `.claude/local/`. The rule does not match programs there.

The sample file has 47 ordinary or unrelated events that must not match. They are written by hand. The number of false alerts on a real server is not measured.

## What the rule does not cover

- A miner started by the Python code, or from a shell that the attacker already has. Its parent is no longer the server.
- A DNS query without a command, and files written to a `.claude` folder. Other log sources record those.
- The same action written another way, for example Python code that downloads with `urlopen`.
- Code that stays inside the server process.

Source: [Wiz -- AI infrastructure honeypot](https://www.wiz.io/blog/ai-infrastructure-honeypot).
