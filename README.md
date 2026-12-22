# 🛡️ forticis

![Python 3.8+](https://img.shields.io/badge/python-3.8%2B-3776AB?logo=python&logoColor=white)
![FortiOS 7.0.x](https://img.shields.io/badge/FortiOS-7.0.x-EE3124?logo=fortinet&logoColor=white)
![License: MIT](https://img.shields.io/badge/license-MIT-green)

Audits a FortiGate configuration backup against checks based on the CIS FortiGate Benchmark (59 controls) and shows
the configuration lines behind every verdict. Uses only the Python standard library and runs offline.

📋 [Changelog](CHANGELOG.md)

## ✨ Features

| | Feature | What you get |
|---|---|---|
| 🔍 | **Evidence** | Config line numbers per finding, with the lines that drive the verdict highlighted |
| 👁️ | **Show / hide** | Collapse evidence, hide passed or individual findings, mask IP addresses on screen |
| 🔒 | **Redaction** | Passwords, keys, `ENC` values and SNMP community names are not copied into reports |
| 🔎 | **Search and filter** | By text, status, risk or domain |
| 📊 | **Reports** | Interactive HTML (light/dark, printable), CSV and TXT |
| 🖥️ | **Two interfaces** | Desktop app and command line |

## 🚀 Quick start

**🖥️ Desktop app** (needs Tk; on Debian/Ubuntu `apt install python3-tk`):

```bash
python3 cis_gui.py
```

**⌨️ Command line:**

```bash
bash cis_check.sh <config-file>
```

```bash
python3 cis_engine.py <config-file> [results-file] [--out-dir DIR] [--redact-network]
```

🧪 Try it with `samples/sample_fortigate.conf`. Each run writes HTML, CSV and TXT reports to `reports/`.

## 🚦 Reading results

| Status | Meaning |
|---|---|
| ✅ **Pass** | The configuration meets the check |
| ❌ **Fail** | The configuration does not meet the check |
| ✋ **Manual** | The backup alone cannot decide, or the control needs review |

- **Score** is Pass / (Pass + Fail).
- ⚠️ FortiOS backups usually omit default values. When a setting is absent the evidence says so; confirm with
  `show full-configuration`, or audit a full-configuration export.
- Hiding a finding is a view preference and does not change the score.

## 🔒 Before sharing a report

`--redact-network` also removes IPv4 addresses. Hostnames, object names and comments remain, and sensitive values
under unusual setting names could too, so review a report before sharing it.

## 🧪 Tests

```bash
python3 -m unittest discover tests
```

## 📝 Contributing

Add every user-visible change to the **Unreleased** section of [CHANGELOG.md](CHANGELOG.md) in the same pull request.

## 📄 License

[MIT](LICENSE)
