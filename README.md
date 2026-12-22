# forticis

Audits a FortiGate configuration backup against checks based on the CIS FortiGate Benchmark (59 controls, FortiOS 7.0.x)
and shows the configuration lines behind every verdict. Python 3.8+ standard library only; runs offline.

## Usage

Desktop app (needs Tk; on Debian/Ubuntu `apt install python3-tk`):

    python3 cis_gui.py

Command line:

    bash cis_check.sh <config-file>
    python3 cis_engine.py <config-file> [results-file] [--out-dir DIR] [--redact-network]

Try it with `samples/sample_fortigate.conf`. Each run writes HTML, CSV and TXT reports to `reports/`.

## Reports

- **Evidence** per finding: config line numbers, with the lines that drive the verdict highlighted.
- **Show / hide**: collapse or hide evidence, hide passed findings, hide individual findings (the HTML report
  remembers them in your browser; this is a view preference and does not change the score), mask IP addresses.
- Search, filter by status, risk or domain, light/dark theme, print to PDF.
- **Redaction**: passwords, keys, `ENC` values and SNMP community names are never copied into reports.
  `--redact-network` also removes IPv4 addresses. Hostnames, object names and comments remain, and other
  sensitive values under unusual setting names could too, so review a report before sharing it.

## Reading results

- `Manual` means the backup alone cannot decide the control.
- FortiOS backups usually omit default values. When a setting is absent the evidence says so; confirm with
  `show full-configuration`, or audit a full-configuration export.
- Score is Pass / (Pass + Fail).

## Tests

    python3 -m unittest discover tests
