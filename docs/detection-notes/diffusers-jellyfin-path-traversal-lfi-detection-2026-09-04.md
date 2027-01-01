<!--
Companion detection note covering TWO unrelated CVE-sourced Sigma rules, both a path/argument-
injection primitive leading to unauthorized file read on a media/ML-adjacent tool:
- resources/examples/collection/observed_diffusers_weight_map_path_traversal_t1005.yml
- resources/examples/initial_access/observed_jellyfin_ffmpeg_arg_injection_lfi_t1190.yml
Advisory sources: HuggingFace Diffusers fix commit cee298c + PR #14182 (CVE-2026-65920, VulnCheck
advisory) / Jellyfin GHSA-jh22-fw8w-2v9x (CVE-2026-35033, SentinelOne vulnerability database).
Detection/defense only, no exploit/PoC reproduced beyond what the vendor sources already published.
-->

# Two File-Read Primitives Through Unvalidated Paths: Diffusers Checkpoint Traversal and Jellyfin FFmpeg Argument Injection

Two unrelated CVEs, each demonstrating a distinct way an unvalidated string reaches a file-read operation — one through a supply-chain-delivered model artifact, one through an unauthenticated HTTP streaming endpoint.

## What each flaw actually does

**1. A checkpoint file's own index tells the loader what to open — with no validation (CVE-2026-65920, HuggingFace Diffusers ≤0.39.0).** Diffusers loads sharded model checkpoints through a `weight_map` index (`diffusion_pytorch_model.safetensors.index.json`) whose values are shard filenames. It takes them verbatim (`sorted(set(index["weight_map"].values()))`) and joins them to the model directory without validation. A malicious model repository ships an index whose `weight_map` values carry `../` segments or an absolute path (e.g. `{"w": "../secret/SECRET.safetensors"}`); on load, Diffusers opens that path directly, reading a file outside the model directory. This is a read primitive delivered through the supply chain: the attacker-controlled input is the model artifact itself, not a network request. That is why the CVE's CVSS vector carries `UI:P`: user interaction is required, because someone has to load the malicious model. The fix (commit `cee298c`) rejects any shard entry where `os.path.basename(shard_filename) != shard_filename`.

**2. Query parameters concatenated straight into an FFmpeg command line, unauthenticated (CVE-2026-35033, Jellyfin <10.11.7).** Jellyfin's `/Videos/{itemId}/stream` endpoint takes codec/level parameters (`VideoCodec`, `AudioCodec`, `Profile`, `SubtitleCodec`, `Level`) from user input and concatenates them directly into the FFmpeg command line with no validation. An attacker injects a value like `h264 -vf drawtext=textfile=/etc/passwd:...` — the embedded space breaks argument parsing, adding an FFmpeg `-vf drawtext` video filter whose `textfile=` source points at a sensitive server file. FFmpeg renders the file's contents as TEXT into the output video stream, leaking it to the requester. The endpoint carries no `[Authorize]` attribute, so it is unauthenticated. An attacker still needs a valid (pseudo-random) item GUID to reach it. The fix (v10.11.7) gates each parameter behind a strict validation regex (`^[a-zA-Z0-9\-\._,|]{0,40}$` for codec names) that can never contain a space, `=`, or `/`.

## The shared lesson

Both flaws are the same mistake in a different guise. A value with a very narrow legitimate shape (a bare filename; a codec name) was trusted to keep that shape and never checked. An attacker then supplied a value with extra structure (a path separator; a space plus a flag) that the code did not anticipate. Neither vulnerability is a classic "missing auth check" — #1 requires a user to load a malicious artifact, #2 requires only an unauthenticated HTTP request but is gated by needing a valid item GUID. Both detection rules therefore look at the shape of the value that reaches a sensitive sink, not at a network-layer signature. One looks for a `.safetensors` read containing `../`. The other looks for an `ffmpeg`-family process whose command line carries both `drawtext` and `textfile=`.

## The detection signals

- #1 (file_access logsource, requires object-access auditing; see limitation below): a `.safetensors`-suffixed `FileName` whose path also contains a `../` or `..\` traversal marker.
- #2 (process_creation logsource): an `ffmpeg`/`ffmpeg.exe`-suffixed image whose command line contains both `drawtext` and `textfile=`. Jellyfin's own transcoding pipeline never legitimately emits this filter combination (confirmed absent from `EncodingHelper.cs`). Jellyfin uses `subtitles`/overlay filters for subtitle burn-in, and Skia, not FFmpeg drawtext, for image text. The combination is therefore high-fidelity for this specific injection.

## Known limitations (per rule)

**#1** needs telemetry that most hosts lack, and the rule's own description says so. The attack shows up as a file read, but the dominant Windows file-telemetry source (Sysmon EventID 11, FileCreate) records writes. This rule uses `category: file_access`, which Sigma takes on Windows from the ETW provider Microsoft-Windows-Kernel-File. Windows EventID 4663 (object-access auditing, OFF by default, requires a SACL on the target path) and Linux auditd file watches also record reads, but their path field has to be mapped to `FileName`. On a host without that telemetry, the rule cannot fire at all. It will look clean because nothing is being collected, which is not the same as clean. A second, independent limitation: many sensors and filesystem APIs normalize a path before it reaches the log. They collapse `model/../secret/x` to `secret/x` and erase the traversal marker, and the rule then misses the traversal. For that case the rule's own description recommends the absolute-path variant: a `.safetensors` read from outside the HuggingFace cache root. That variant needs a deployment-specific allow-path and is deliberately not modeled here. The main benign producer of this pattern is a training or conversion script that references checkpoints by relative path from a working directory. An example is a notebook that opens `../checkpoints/model.safetensors`. Scope by process image or exclude known project roots before deploying.

**#2** cannot tell this from a legitimate video-production, broadcast or watermarking pipeline that uses FFmpeg's `drawtext` filter with a `textfile=` source on purpose. That is uncommon on a dedicated Jellyfin media-server host, which does not use drawtext for its own transcoding. It is plausible on a shared host that runs other FFmpeg-based tooling; scope by host role or parent-process filter if needed. Administrator-run diagnostic FFmpeg commands with the same filters against non-sensitive files are also a plausible source of noise. To prioritize, compare the actual `textfile=` path with sensitive targets (`/etc/`, `/proc/`, `/root/`, or a `..` traversal).

## What to do right now

1. **Upgrade**: #1 to Diffusers 0.39.1+ (per fix commit `cee298c`); #2 to Jellyfin 10.11.7+.
2. **#1's general lesson**: look for your own code that trusts a "just a filename" value from an externally supplied index or manifest. This applies to any sharded or chunked-artifact loader with an index an attacker can influence, not just to Diffusers. Check `os.path.basename(value) == value` (or equivalent) before joining the value to a directory, exactly as the fix does.
3. **#2's general lesson**: an endpoint may concatenate user-supplied parameters into a command line for a subprocess, FFmpeg or otherwise. Every parameter that reaches that command line then needs an allowlist-shaped validation regex, not just the ones that look dangerous. Codec, format and profile parameters look innocuous until you consider argument injection.
4. Deploy both detection rules against the log sources each requires. #1 needs object-access auditing (SACL/auditd), which most environments do not have on by default. Verify this before you read the rule's silence as a clean signal.

---

*Detection content from WinstonRedGuard (WRG-11). Defensive detection of two vendor-disclosed, now-patched vulnerabilities.*

References:

- [huggingface/diffusers fix commit cee298c](https://github.com/huggingface/diffusers/commit/cee298c1f37c439a9a408396b8283a921238a1c6)
- [diffusers PR #14182](https://github.com/huggingface/diffusers/pull/14182)
- [VulnCheck: Diffusers path traversal advisory](https://www.vulncheck.com/advisories/diffusers-path-traversal-via-weight-map-arbitrary-file-read)
- [Jellyfin GHSA-jh22-fw8w-2v9x](https://github.com/jellyfin/jellyfin/security/advisories/GHSA-jh22-fw8w-2v9x)
- [SentinelOne: CVE-2026-35033](https://www.sentinelone.com/vulnerability-database/cve-2026-35033/)
