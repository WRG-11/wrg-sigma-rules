# Pattern 1 -- Command-line encoded payload

MITRE coverage: T1027.010 (Command Obfuscation), T1059.001 (PowerShell),
T1059.004 (Unix Shell).

Detection type: `process_creation`, one rule for Windows and one for Linux.

## What it detects

A command interpreter that gets its script as encoded text on the command line.
Attackers encode a script so that a search for its words finds nothing.

## Canonical detection shape

A Sigma rule has exactly one `logsource`, so each system below is its own rule.
The documents are separated by `---`.

```yaml
# PowerShell with an encoded command, or a long Base64 value
logsource:
  category: process_creation
  product: windows
detection:
  selection_powershell:
    Image|endswith:
    - '\powershell.exe'
    - '\pwsh.exe'
  selection_encoded_switch:
    CommandLine|contains:
    - ' -e '
    - ' -ec '
    - ' -enc '
    - ' -encodedcommand '
  selection_long_base64:
    CommandLine|re: '[A-Za-z0-9+/]{200,}={0,2}'
  condition: selection_powershell and (selection_encoded_switch or selection_long_base64)
---
# A Linux shell that decodes Base64 in its command
logsource:
  category: process_creation
  product: linux
detection:
  selection_shell:
    Image|endswith:
    - '/bash'
    - '/sh'
  selection_decode:
    CommandLine|contains:
    - 'base64 -d'
    - 'base64 --decode'
  condition: all of selection_*
```

## Why it works

- The switch that gives PowerShell an encoded script is visible on the command
  line.
- The long-value check finds a script that is decoded inside the command, for
  example with `FromBase64String`. 200 characters hold 150 bytes. A GUID in
  Base64 is 24 characters, so it does not match.

## What it misses

- Other spellings. PowerShell accepts every beginning of `-encodedcommand`, such
  as `-enco`, and also `/` in place of `-`. The T1059.001 rule below lists them.
- A renamed copy of the interpreter.
- A script that a shell reads from a file or from standard input. Then the
  encoded text is not on the command line.

## False positives

- Deployment tools such as Configuration Manager and Intune start PowerShell with
  `-EncodedCommand`. Leave out the exact parent path and command form you use.
- Scheduled jobs that encode their command to keep the quotes intact.
- Install scripts on Linux that unpack a Base64 block.

## Reference rules from corpus

- [`stealth/template_t1027_obfuscated_files_or_information_encoded_payload.yml`](https://github.com/WRG-11/wrg-sigma-rules/blob/main/resources/examples/stealth/template_t1027_obfuscated_files_or_information_encoded_payload.yml)
- [`execution/template_t1059_001_powershell_encoded_command_execution.yml`](https://github.com/WRG-11/wrg-sigma-rules/blob/main/resources/examples/execution/template_t1059_001_powershell_encoded_command_execution.yml)
- [`execution/template_t1059_006_python_scripting_interpreter_spawned_by_shell.yml`](https://github.com/WRG-11/wrg-sigma-rules/blob/main/resources/examples/execution/template_t1059_006_python_scripting_interpreter_spawned_by_shell.yml)

## Specialisations

- Python (T1059.006): look for ` -c `, `base64` and `exec(` together on the
  command line of `python.exe`.

## Severity guidance

Start at `medium`: deployment tools and scheduled jobs pass encoded commands
too. Use `high` when the rule also requires one of these:

- an Office program or a web server started the process;
- the decoded text downloads or runs more code.
