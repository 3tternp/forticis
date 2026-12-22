# 📋 Changelog

User-visible changes to this project. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
Entries before 2.0 were reconstructed from the git history and are brief.

## [Unreleased]

### ✨ Added
- This changelog.
- Icons, badges, feature and status tables in the README.

## [2.0] - 2026-12-22

[Pull request #1](https://github.com/3tternp/forticis/pull/1). Verdicts differ from earlier reports.

### ✨ Added
- Evidence for every finding: config line numbers with the deciding lines highlighted.
- Interactive HTML report: search, filters, hide findings or evidence, mask IPs, light/dark theme.
- CSV export and business impact per finding.
- Redaction of secrets, and `--redact-network` to remove IPv4 addresses.
- Sample configuration and unit tests.

### 🔄 Changed
- All checks now run in one Python engine; `cis_check.sh` is a wrapper.
- New desktop interface.
- Partial policy coverage and a factory SSL VPN certificate now show as Manual.

### 🐛 Fixed
- Some settings passed even when absent from a non-empty config block.
- `http` at the end of an `allowaccess` line was missed.
- Admin trusted hosts passed when only some admins had them.
- Standalone HA and idle timeouts over 10 minutes passed.
- Windows line endings stopped the script running on Linux.

## Earlier history

- **2025-11-07**: Updated the audit script and desktop app.
- **2025-09-01**: Revised the audit script and desktop app.
- **2025-08-04**: Replaced the original script and wrapper with `cis_check.sh` and `cis_gui.py`.
- **2025-08-01**: Renamed the audit script to `fortigate_cis_audit.sh`.
- **2025-07-10**: First version of the audit script.
