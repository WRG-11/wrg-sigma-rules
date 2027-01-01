# Pattern 3 -- Living-off-the-land binary abuse

MITRE coverage: T1218.005 (Mshta), T1218.010 (Regsvr32), T1218.011
(Rundll32), T1105 (Ingress Tool Transfer), T1140 (Deobfuscate/Decode Files or
Information).

Detection type: `process_creation`.

## What it detects

A program that ships with Windows, started with arguments that make it download,
decode or run someone else's code. The program itself is genuine, so its name
alone says nothing. The arguments are the signal.

## Canonical detection shape

```yaml
logsource:
  category: process_creation
  product: windows
detection:
  selection_certutil:
    Image|endswith: '\certutil.exe'
    CommandLine|contains:
    - 'urlcache'
    - 'decode'
  selection_mshta:
    Image|endswith: '\mshta.exe'
    CommandLine|contains:
    - 'http://'
    - 'https://'
    - 'javascript:'
    - 'vbscript:'
  selection_regsvr32:
    Image|endswith: '\regsvr32.exe'
    CommandLine|contains: 'scrobj.dll'
  selection_rundll32:
    Image|endswith: '\rundll32.exe'
    CommandLine|contains: 'javascript:'
  condition: 1 of selection_*
```

## Why it works

Each selection ties one program to its own arguments:

- `certutil -urlcache` can download a file, and `certutil -decode` turns Base64
  back into one.
- `mshta` runs a page from the web, or script text given on the command line.
- `regsvr32` with `scrobj.dll` runs a scriptlet, which can come from the web.
- `rundll32 javascript:` runs script text.

The [LOLBAS project](https://lolbas-project.github.io/) lists these commands and
many more.

## What it misses

- A renamed copy. Sysmon event 1 also has `OriginalFileName`, which keeps the
  name from the file's version data.
- `rundll32` with an ordinary DLL. That needs the folder of the DLL: see the
  T1218.011 rule below.
- `msbuild.exe` and `installutil.exe`. If you add them, do not limit the rule to
  `System32` and `SysWOW64`: they are under `C:\Windows\Microsoft.NET\`.

## False positives

- Administrators use `certutil` with certificates and revocation lists, and some
  scripts use it to decode a file.
- Internal tools written as HTML applications, opened with `mshta` from a web
  server.

Leave out the exact parent and command of the known job.

## Reference rules from corpus

- [`stealth/template_t1218_011_rundll32_user_writable_dll.yml`](https://github.com/WRG-11/wrg-sigma-rules/blob/main/resources/examples/stealth/template_t1218_011_rundll32_user_writable_dll.yml)
- [`credential_access/template_t1187_webdav_forced_authentication.yml`](https://github.com/WRG-11/wrg-sigma-rules/blob/main/resources/examples/credential_access/template_t1187_webdav_forced_authentication.yml)
- [`initial_access/observed_iis_nemesiis_worker_certutil_download_t1190.yml`](https://github.com/WRG-11/wrg-sigma-rules/blob/main/resources/examples/initial_access/observed_iis_nemesiis_worker_certutil_download_t1190.yml)

## Specialisations

- InstallUtil (T1218.004): `installutil.exe` with `/U` and `/logfile=`.
- MSBuild (T1127.001): `msbuild.exe` with a project file in a folder that a user
  can write to. On a developer computer this is ordinary work.
- A copy that only borrows the name of a system program (T1036.005) is a
  different question: see
  [`stealth/template_t1036_005_masquerading_match_legitimate_name_anomalous_path.yml`](https://github.com/WRG-11/wrg-sigma-rules/blob/main/resources/examples/stealth/template_t1036_005_masquerading_match_legitimate_name_anomalous_path.yml).

## Severity guidance

Start at `medium`. Use `high` for an argument that ordinary use does not need,
such as `rundll32 javascript:`, or when a web server or an Office program
started the process. A rule on the program name alone is `low` at most.
