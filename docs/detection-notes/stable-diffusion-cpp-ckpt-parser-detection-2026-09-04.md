<!--
Companion detection note for one Sigma rule covering three parser defects in the same
project (leejet/stable-diffusion.cpp):
- resources/examples/execution/observed_stable_diffusion_cpp_ckpt_model_load_t1059.yml
Advisory sources: GHSA-v37x-jwp7-mcvc / GHSA-2c29-5hxg-fv9g, both fetched via
`gh api repos/leejet/stable-diffusion.cpp/security-advisories/<id>`.
Detection/defense only, no exploit/PoC reproduced beyond what the vendor advisories already published.
-->

# Detecting stable-diffusion.cpp .ckpt Parser Bugs (CVSS 5.5-7.8)

Two memory-corruption bugs and one out-of-bounds read (CVE-2026-47748) in the same
pickle `.ckpt` parser, fixed in the same commit. One rule covers all three.

## What each flaw actually does

**1. GLOBAL opcode: a missing newline becomes a length of -1 (CVE-2026-47750, CVSS 7.8).** The parser searches for newline-delimited fields when processing the `GLOBAL` opcode, with no validation that the expected newline is actually present. A crafted `.ckpt` file that omits it causes the field-length computation to produce `-1` — used directly as a `memcpy` copy length, immediate heap corruption.

**2. SHORT_BINUNICODE: an unsigned read of signed storage (CVE-2026-47749, CVSS 7.8).** The `SHORT_BINUNICODE` opcode's length field is read as if unsigned, but the underlying storage permits a negative signed value, which a crafted file supplies. The negative value, interpreted as a huge unsigned length, reaches `memcpy` directly — same heap-corruption outcome as #1, different opcode, different byte pattern.

Both live in `src/model.cpp`'s pickle parser and were disclosed together, fixed together, in commit `0a7ae07f948eff4611968a65a22bd7c7031ad74f` (`master-584-0a7ae07`).

## The detection signal

**process_creation logsource:** `sd`, `sd-cli` or `sd-server` started with a `.ckpt`
path on its command line. All three defects are reached by loading a crafted file,
and which opcode handler is reached is decided by bytes inside it, which a process
log cannot see. Three earlier rules looked for this in file-creation events, which
record a file being written, not a model being loaded.

## Known limitations

The rule cannot tell a crafted `.ckpt` file from a trusted one. It does not see a
model loaded through the server's HTTP API or through the library linked into
another program. The advisory's recommended mitigation, `.safetensors` instead of
`.ckpt`, is stronger than the rule.

## What to do right now

1. **Upgrade past `master-584-0a7ae07`** — all three are fixed in the same commit.
2. **Prefer `.safetensors` over `.ckpt`** wherever your workflow allows it — this is the advisory's own recommended workaround and eliminates the entire pickle-parsing attack surface these two bugs (and any future ones in the same parser) share, rather than patching one opcode handler at a time.
3. If you must load untrusted `.ckpt` files pre-upgrade, do so in an isolated/sandboxed process — the advisory notes code-execution potential depending on heap layout, not merely a crash.
4. Deploy the rule against process-creation telemetry on any host running stable-diffusion.cpp.

---

*Detection content from WinstonRedGuard (WRG-11). Defensive detection of three vendor-disclosed, now-patched vulnerabilities. References: [leejet/stable-diffusion.cpp GHSA-v37x-jwp7-mcvc](https://github.com/leejet/stable-diffusion.cpp/security/advisories/GHSA-v37x-jwp7-mcvc), [GHSA-2c29-5hxg-fv9g](https://github.com/leejet/stable-diffusion.cpp/security/advisories/GHSA-2c29-5hxg-fv9g).*
