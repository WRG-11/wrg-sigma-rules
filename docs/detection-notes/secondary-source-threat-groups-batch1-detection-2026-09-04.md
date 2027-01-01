# CRPx0's sys32data Folder, Mixer Sites, Shadow Copy Deletion and Web Page Writes

<!-- NOTE-RULES -->
| Rule | Id | Level | Techniques |
|---|---|---|---|
| [observed_crpxo_t1059_005](../../resources/examples/execution/observed_crpxo_t1059_005.yml) | `204dd9b9-9e82-5185-b6a3-6ad1deebd834` | high | T1059.005, T1059.006 |
| [template_t1657_financial_theft_extortion_crypto_mixer_payout](../../resources/examples/impact/template_t1657_financial_theft_extortion_crypto_mixer_payout.yml) | `ed72a309-7043-5291-96af-9c4dd5c61345` | low | T1657 |
| [template_t1490_inhibit_system_recovery_vssadmin_shadow_copy_delete](../../resources/examples/impact/template_t1490_inhibit_system_recovery_vssadmin_shadow_copy_delete.yml) | `977c50e2-39a8-5ea9-bc63-693dd6bc7f9d` | medium | T1490 |
| [template_t1491_defacement_web_root_content_modification](../../resources/examples/impact/template_t1491_defacement_web_root_content_modification.yml) | `7dd6c56e-020e-5cca-9473-fc8572ee2582` | low | T1491 |
<!-- /NOTE-RULES -->

One of these four rules, CRPx0, looks for something a vendor report describes. The other three are generic: a hit shows that the behaviour happened, not who did it.

## What each rule looks for

**1. CRPx0: a script started from the `sys32data` folder (T1059.005 and T1059.006, `high`).** Aryaka describes the chain: a ZIP file with an OnlyFans lure holds a shortcut, the shortcut creates `%APPDATA%\sys32data`, saves `loader.vbs` there and runs it with `wscript`. Later Python stages use the same folder. The rule matches `wscript.exe`, `python.exe` or `pythonw.exe` with `\sys32data\` on the command line.

**2. Connection to a mixer, exchange or wallet site (T1657, `low`).** The rule matches a Windows network connection whose `DestinationHostname` contains one of 14 names, for example `tornado.cash`, `chipmixer.com`, `changenow.io` or `mymonero.com`. Some of these are ordinary exchanges and wallets.

**3. Shadow copies or backups deleted, or System Restore turned off (T1490, `medium`).** The rule matches `vssadmin.exe`, `wmic.exe` or `wbadmin.exe` with `delete shadows`, `shadowcopy delete` or `delete catalog`. It also matches `reg.exe add` on a `\SystemRestore` key that sets `DisableSR` or `DisableConfig` to 1.

**4. Web page file written by something other than the web server (T1491, `low`).** The rule matches a file ending in `.html`, `.htm`, `.aspx`, `.asp`, `.jsp` or `.php` written under `\wwwroot\`, `\htdocs\`, `\public_html\`, `/var/www/` or `/usr/share/nginx/html/`. Writes by IIS, Apache and nginx are left out. On Windows, Apache and nginx are known by file name only, so a program that someone names `httpd.exe` is missed.

## Ordinary use that matches

Counts are from the clean Windows recordings this project uses: 6,410,875 events from seven machines, counted on 2027-01-01 (see [rule-evidence.json](../rule-evidence.json)).

- **1:** nothing known, and no match in the recordings. The rule has not been tried on a recorded infection, and a build with another folder name is missed.
- **2:** research, compliance work and private use of a wallet. Not measured: the recordings never fill `DestinationHostname`.
- **3:** backup software and disk clean-up scripts. No match in the recordings.
- **4:** deployments, updates and plugin installs. 101 matches in the recordings; 100 of them came from one XAMPP installation.

## What to do with a hit

1. **CRPx0:** look at the files in `sys32data` and at the start-up entries of that user. Aryaka describes a Run value named `WindowsHealthMonitor` and a `System32.vbs` file in the Startup folder.
2. **Mixer site:** ask whether the user does research or compliance work, then look at which program made the connection.
3. **Shadow copies:** check whether a backup job ran. If not, look for mass file writes on the same host right away.
4. **Web page:** compare the file and the time with your deployments.

## Where the generic rules came from

They were written after reports about Coinbase Cartel (2), Dire Wolf and Stormous (3) and a claimed website hack posted on X (4). None of those sources shows a detail that only that group uses, so the rules carry no group tag.

---

*Detection content from WinstonRedGuard (WRG-11). References: [Aryaka: crpx0 ransomware](https://www.aryaka.com/blog/crpx0-ransomware-multi-stage-attack/), [Bitdefender: Coinbase Cartel](https://businessinsights.bitdefender.com/coinbase-cartel-ransomware-group-extortion-tactics), [CSOonline: Dire Wolf](https://www.csoonline.com/article/4042182/singapore-issues-critical-alert-on-dire-wolf-ransomware-targeting-global-tech-and-manufacturing-firms.html), [X: DarkWebInformer](https://x.com/DarkWebInformer/status/2053566951088103805).*
