# Pattern 5 -- Cross-platform supply chain compromise

**MITRE coverage**: T1195 (Supply Chain Compromise), T1195.001
(Compromise Software Dependencies), T1195.002 (Compromise Software
Supply Chain), T1583 (Acquire Infrastructure), T1583.006 (Web Services).

Detection type: `image_load` and `process_creation`. The technique is
cross-platform; the two shapes below are written for Windows telemetry.

## What it detects

Adversary compromise of trusted software distribution channels:
NPM postinstall script execution, GitHub Action workflow injection,
Python package install-time code execution, container image layer
tampering, IDE/editor extension malicious updates, and SaaS-vendor
breaches that pivot to customer infrastructure.

## Canonical detection shape

A Sigma rule has exactly one `logsource`, so each log source below is its own
rule. The documents are separated by `---`.

```yaml
# Unsigned code loaded from a download or staging folder -- Sysmon ImageLoad
# (event 7, off by default)
logsource:
  category: image_load
  product: windows
detection:
  selection_unsigned_load:
    ImageLoaded|contains:
    - '\AppData\Local\Temp\'
    - '\Downloads\'
    - '\Installers\'
    ImageLoaded|endswith:
    - '.exe'
    - '.dll'
  filter_signed:
    Signed: 'true'
  condition: selection_unsigned_load and not filter_signed
---
# Install-time scripts run by a package manager
logsource:
  category: process_creation
  product: windows
detection:
  selection_pkg_install_script:
    ParentImage|endswith:
    - '\npm.exe'
    - '\node.exe'
    - '\pip.exe'
    - '\python.exe'
    - '\gem'
    - '\cargo.exe'
    CommandLine|contains:
    - 'postinstall'
    - 'preinstall'
    - 'install.js'
    - 'setup.py'
  condition: selection_pkg_install_script
```

## Why it works

- Unsigned load selection catches unsigned executables and libraries
  loaded from temp, downloads and installers paths. The `Signed` filter
  excludes signed ones. Process-creation events carry no signature field,
  which is why this shape reads image loads.
- Package install script selection catches NPM / pip / gem /
  cargo install-time scripts -- the most common supply chain attack
  vector circa 2022-2026. The `ParentImage` filter ensures the rule
  fires only on script execution under package manager parents, not
  on developer-written scripts that happen to share names.
- No registry filter: process events carry no destination host, so
  limiting the rule to unexpected registries needs a proxy log and a
  correlation; the shapes above do not attempt it.

## False positives

- **Legitimate package installs**: every `npm install` triggers
  install scripts for some dependencies, so the script shape is noisy
  on its own -- scope it to specific user contexts (build server vs
  developer workstation).
- **CI/CD pipelines**: build agents run package installs continuously.
  Whitelist by parent process being a known CI runner (`gha-runner`,
  `gitlab-runner`, etc.).
- **Container image bootstraps**: Dockerfile RUN instructions may
  match install-script patterns. Filter by hostname pattern being a
  build-isolated host.

## Reference rules from corpus

- [`initial_access/template_t1195_supply_chain_compromise_untrusted_installer_execution.yml`](https://github.com/WRG-11/wrg-sigma-rules/blob/main/resources/examples/initial_access/template_t1195_supply_chain_compromise_untrusted_installer_execution.yml)
- [`resource_development/template_t1583_001_acquire_infrastructure_domains_lookalike_domain.yml`](https://github.com/WRG-11/wrg-sigma-rules/blob/main/resources/examples/resource_development/template_t1583_001_acquire_infrastructure_domains_lookalike_domain.yml)
- [`resource_development/template_t1585_001_establish_accounts_social_media_signup_hosts.yml`](https://github.com/WRG-11/wrg-sigma-rules/blob/main/resources/examples/resource_development/template_t1585_001_establish_accounts_social_media_signup_hosts.yml)

## Specialisations

- **NPM postinstall-only (T1195.001 sub-variant)**: pivot to
  `selection_pkg_install_script` with `npm.exe` parent + `postinstall`
  / `prepublish` script hooks. Combine with newly-published-package
  filter (package age `<7 days`).
- **GitHub Actions workflow injection (T1195.002 sub-variant)**:
  pivot to `gha-runner` process + reference to third-party Action
  with a moved tag (`@v1` rewritten to point at a malicious commit
  SHA).
- **Pip + dependency confusion**: pivot to `pip install` with private
  package name resolving against public PyPI (organisation
  namespace-takeover variant).
- **VSCode extension supply chain**: pivot to
  VSCode extension install path + post-install scripted command
  execution.
- **IoT/printer firmware supply chain**: pivot to printer-vendor
  firmware download + post-install configuration mutation.

## Severity guidance

Supply chain compromise is typically **high** to **critical** --
the blast radius extends to every downstream consumer of the
compromised dependency. Lower to **medium** for single-package
install-script signals without secondary corroboration (network or
file-event signal).
