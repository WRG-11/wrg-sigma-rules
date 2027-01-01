# Pattern 5 -- Cross-platform supply chain compromise

MITRE coverage: T1195.001 (Compromise Software Dependencies and Development
Tools), T1059.004 (Unix Shell).

Detection type: `process_creation`, one rule for Windows and one for Linux.

## What it detects

A package that starts a download or script program while it is being installed.
The shapes look at Node.js, because its packages can run a script during
`npm install`.

## Canonical detection shape

A Sigma rule has exactly one `logsource`, so each system below is its own rule.
The documents are separated by `---`.

```yaml
# Node.js or a package script starts a download or script program on Windows
logsource:
  category: process_creation
  product: windows
detection:
  selection_node_parent:
    ParentImage|endswith:
    - '\node.exe'
    - '\bun.exe'
  selection_package_script:
    ParentCommandLine|contains: ' /d /s /c '
  selection_child:
    Image|endswith:
    - '\certutil.exe'
    - '\bitsadmin.exe'
    - '\curl.exe'
    - '\powershell.exe'
    - '\wscript.exe'
    - '\mshta.exe'
  condition: (selection_node_parent or selection_package_script) and selection_child
---
# Node.js pipes a download into a shell on Linux
logsource:
  category: process_creation
  product: linux
detection:
  selection_fetch:
    ParentImage|endswith: '/node'
    CommandLine|contains:
    - 'curl '
    - 'wget '
  selection_pipe:
    CommandLine|contains:
    - '| sh'
    - '|sh'
    - '| bash'
    - '|bash'
  condition: all of selection_*
```

## Why it works

- On Windows npm starts a package script through `cmd.exe /d /s /c`. What the
  script starts is then a child of that `cmd.exe`, so the rule checks both
  parents.
- A download that goes straight into a shell shows both halves on one command
  line.

## What it misses

- The words `postinstall` and `preinstall`. They are in `package.json`. A rule
  that looks for them on the command line can miss the script.
- Code that downloads with Node.js itself and starts no other program.
- Other package managers. For Python or Rust, take the parent process from a
  recorded install on your own computer first.

## False positives

- Packages that fetch a ready-made program for your system, often with `curl`.
- Build tools that start PowerShell from Node.js.
- Build servers, where this is ordinary work. The shape is more useful on
  developer computers and production servers.

## Reference rules from corpus

- [`initial_access/template_t1195_002_compromise_software_supply_chain_ci_package_manager_lolbin_spawn.yml`](https://github.com/WRG-11/wrg-sigma-rules/blob/main/resources/examples/initial_access/template_t1195_002_compromise_software_supply_chain_ci_package_manager_lolbin_spawn.yml)
- [`execution/observed_node_process_pipes_download_to_shell_t1059_004.yml`](https://github.com/WRG-11/wrg-sigma-rules/blob/main/resources/examples/execution/observed_node_process_pipes_download_to_shell_t1059_004.yml)
- [`initial_access/observed_nx_console_t1195_002.yml`](https://github.com/WRG-11/wrg-sigma-rules/blob/main/resources/examples/initial_access/observed_nx_console_t1195_002.yml)

## Specialisations

- A known bad package: match the file, address or command from the report. That
  says more than the general shape.
- A changed GitHub Action: look in the workflow file and the job log. A job on a
  GitHub-hosted runner leaves nothing in the process log of your own computers.

## Severity guidance

Start at `medium`: ordinary packages do this too. Use `high` when the rule holds
a command, file or address that a report ties to one attack.
