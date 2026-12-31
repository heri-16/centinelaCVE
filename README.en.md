# CentinelaCVE

[Español](README.md) · **English**

A defensive, open-source desktop application to look up vulnerabilities (CVEs) on your own computer.
It works offline with a local database, has no telemetry and does not need root.

![Dashboard with the inventory summary and what to fix first](docs/capturas/panel.png)

- **Checks** whether a specific version is vulnerable, using your distribution's advisories and not just the number.
- **Watches** the packages on this computer and on those you import, and alerts you to each new flaw.
- **Sorts** what is urgent: first what is already being exploited (KEV), then likelihood (EPSS), then severity (CVSS).
- **Shows** the source and date every time. If data is missing, it says so instead of assuming something is safe.

Version 1.3.0. Interface in Spanish and English. Runs on Linux and on Windows 10 or later, 64-bit (x86-64).

## Install

The packages include everything they need; you do not have to install .NET.

**Ubuntu, Debian, Kali and derivatives:** open the `.deb` file with your desktop's installer. CentinelaCVE appears in the applications menu.

**Other distributions:** use the AppImage. In the file's properties, allow it to run as a program and double-click it. Keep it in a fixed place if you are going to enable alerts with the window closed.

**Switch to English:** the application starts in Spanish. Open «Ajustes» (the last menu item), choose English under «Idioma / Language», press «Guardar cambios», then close and reopen the application.

The first time, press “Sync now” on the Dashboard. It downloads about 750 MB, takes several minutes and uses around 1 GB.

**Windows:** open `CentinelaCVE-…-windows-x64-setup.exe`. It installs for your user only, without administrator rights. If you would rather not install anything, unzip the `.zip` somewhere permanent and open `CentinelaCVE.exe`.
The files are not signed, so SmartScreen may warn you. Check their hash against `SHA256SUMS` first, then choose “More info” > “Run anyway”.

On Linux, and on Windows if you use the `.zip`, before uninstalling untick “Keep alerting with the window closed” in Settings to remove the periodic task as well; the Windows uninstaller removes it by itself. Your data stays in `~/.local/share/CentinelaCVE` or `%LOCALAPPDATA%\CentinelaCVE`; delete that folder if you do not want it.

## Screenshots

| | |
|---|---|
| ![Result of a check](docs/capturas/soy-vulnerable.png) Am I vulnerable? | ![Page of a CVE](docs/capturas/detalle.png) CVE details |
| ![List of computers](docs/capturas/inventario.png) Inventory | ![Alerts and headlines](docs/capturas/alertas.png) Alerts and news |
| ![Search results](docs/capturas/buscador.png) Search | ![Dashboard in the dark theme](docs/capturas/panel-oscuro.png) Dark theme |

The screenshots show the Spanish interface. The vulnerability data is real; the companies and computers are made up.

## Am I vulnerable?

Enter where the package is installed, its name and its version. The result is one of three:

- **VULNERABLE**: the version is older than the fixed one, or the distribution confirms the flaw and there is no fix yet.
- **NOT AFFECTED**: the source says so, or the version already includes the fix.
- **NOT ENOUGH DATA**: information is missing. It does not mean it is safe.

Versions are compared with the rules of each ecosystem (dpkg, rpm, semver, PEP 440) and with the distribution's own advisories, which often fix a flaw without changing the original version number.

Platforms: Ubuntu 20.04 to 26.04 LTS, Debian 12 and 13, Kali, RHEL 8 to 10, PyPI, npm, Maven, NuGet, Go, crates.io, Packagist and RubyGems. Only the data for the ones you choose is downloaded.

Known limits:

- On Windows, programs are looked up by name in the CVE List. A match can warn about a flaw but never declares a program safe, and many do not match. Updates of Windows itself (KB) are not checked: use Windows Update for that.
- Kali does not publish its own advisories. Those of Debian forky are used, and only for packages that Kali does not modify.
- Ubuntu and Red Hat do not publish everything in their bulk data. “Look up online” requests the page of one CVE and sends only its number.

## Inventory

“Scan this computer” reads the system and the installed packages (dpkg or rpm; on Windows, the list of installed apps) and compares them with the local database. It does not need root and sends no data.
You can also add computers by hand or import:

- **SBOM**: CycloneDX, in JSON or XML.
- **CSV** separated by commas or semicolons. The columns `host` and `package` are required:

```
company,host,system,package,version
North Workshop,srv-app-01,Ubuntu 22.04,openssh-server,1:8.9p1-3ubuntu0.10
North Workshop,srv-app-01,Maven,org.apache.logging.log4j:log4j-core,2.17.1
```

A package with “no published advisories” does not appear in its distribution's data. That does not prove it is safe.

## Alerts

Each sync reads this computer's packages again, if you already scanned it, and alerts you to each new flaw only once. It alerts you again if the flaw becomes actively exploited (KEV).
The first full check of a computer creates no alerts: it is the starting point.

In Settings you choose:

- **Frequency** and minimum severity. The first download is always started by hand.
- **Keep alerting with the window closed**: registers a systemd timer for your user, without root, or a task in the Windows Task Scheduler. Unticking it removes it.
- **Telegram and email**: off by default. They send only the CVE and its severity, unless you allow computers, packages and versions to be included. Email requires an encrypted connection.
- **NVD key**: optional. NVD is queried only when you press its button in the details of a CVE, and it does not change any verdict.

The token, the password and the keys are stored in the system keyring (Secret Service, or Windows Credential Manager). If there is no keyring, they are not stored.

## News

Headlines from the RSS or Atom feeds you choose, next to the alerts. INCIBE-CERT and CISA are on by default; Ubuntu, Debian and Kali can be enabled with a checkbox, and you can add other `https://` addresses.
Only the headline, the date and the link are stored, and the link opens in your browser. News does not change any verdict or create alerts.

## Assistant

Optional and off by default. It interprets a question written in your own words and explains the result. **The verdict always comes from the engine**: if the AI explanation contradicts it, the explanation is discarded; if the AI fails, the verdict is still shown.

| Provider | What leaves your computer |
|---|---|
| **Ollama** | Nothing. Only addresses on this computer are accepted. Ollama is installed separately |
| **Claude**, with your own key | What you write, the verdict and the public CVE data go to Anthropic, which charges each question to your account |

The inventory is never included. With Claude Opus and Sonnet, if the chosen model declines a question, Anthropic may answer it with another of its models. Claude Opus 5.6, the default model, requires Anthropic to retain the data for 30 days.

## Development

Requires the .NET 10 SDK.

```
dotnet run --project src/CentinelaCVE.Desktop
dotnet test
packaging/build.sh
packaging/build-windows.sh
```

Read [CONTRIBUTING.md](CONTRIBUTING.md) before proposing a change and [SECURITY.md](SECURITY.md) to report a security flaw (both in Spanish).

## Data and attributions

| Source | Terms |
|---|---|
| [CVE List V5](https://github.com/CVEProject/cvelistV5) | CVE Program terms of use. CVE® is a trademark of The MITRE Corporation |
| [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | CC0 1.0. Its use does not imply endorsement by CISA |
| [EPSS](https://www.first.org/epss/) | Free to use with attribution to FIRST |
| [Exploit-DB](https://www.exploit-db.com/) | Index under GPL-2.0. No exploits are downloaded |
| [Ubuntu advisories](https://ubuntu.com/security/cves) | CC BY-SA 4.0, Canonical |
| [Debian Security Tracker](https://security-tracker.debian.org/) | Public data of the Debian project |
| [Red Hat Security Data](https://access.redhat.com/security/data) | CC BY 4.0, Red Hat |
| [OSV.dev](https://osv.dev/) and [GitHub Advisories](https://github.com/advisories) | CC BY 4.0. Each database included in OSV keeps its own licence |
| [NVD](https://nvd.nist.gov/) | Public domain. This product uses the NVD API but is not endorsed or certified by the NVD |
| News: [INCIBE-CERT](https://www.incibe.es/incibe-cert), [CISA](https://www.cisa.gov/), Ubuntu, Debian and Kali | Only headlines and links to the original publication, which keeps its rights |

The application gets the data from its origin and does not redistribute it.

## License

[GPL-3.0](LICENSE) or later. The included components use compatible licences (MIT, Apache-2.0, ICU and OFL); the packages carry the text of all of them in `THIRD-PARTY-NOTICES.txt`.
