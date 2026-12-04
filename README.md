# OpenVAS remediation tracker

Compare two Greenbone/OpenVAS CSV exports and produce a remediation queue ranked by CVSS and asset criticality. The tool runs offline with Python 3.10 or later and uses the standard library.

## Run the example

From this directory:

```sh
python3 tracker.py examples/baseline.csv examples/followup.csv --assets examples/assets.csv --format html > review.html
python3 -m unittest -v
```

Open `review.html` in a browser. Omit `--format html` for JSON with the underlying host, port, protocol, test ID, scores and status for each finding.

## Read the results

The bundled CSVs contain synthetic findings, documentation IP addresses and illustrative test IDs. The [sample HTML report](examples/review.html) is generated from these files.

| Example finding | Status | Analyst decision |
| --- | --- | --- |
| Outdated web component on the high-criticality host | Persistent, P1 | Prioritize the update. The same test reported CVSS 7.5 in both exports. |
| Service configuration drift on port 8443 | New, P3 | Review the service configuration and assign a remediation owner. |
| Certificate configuration on port 443 | Absent on follow-up | Check host reachability, test coverage and change evidence before closing. |

## Use your own reports

Supply two comma-separated UTF-8 exports covering the same hosts and tests, with the older report first. Required columns are `IP`, `Port`, `Port Protocol`, `NVT OID`, `NVT Name` and `CVSS`. Extra columns are ignored. Use numeric CVSS values from 0 through 10. Filter out unscored informational records before import. A header-only file represents an empty report. Both port fields can be blank for host-level findings.

List asset importance in a separate CSV with `IP,Criticality` headers and one row per host. Use `high`, `medium` or `low`. An unlisted host appears as `unknown`.

Each finding is matched by IP, port, protocol and test OID. Duplicate rows within one export use the highest score. A changed IP or port can therefore appear as a disappearance and a new finding. Check that export filters, scan scope and host identity are comparable before interpreting changes.

## Queue policy

P1 includes any current score of 9 or higher, or a score of at least 7 on a high-criticality asset. P2 includes the remaining scores of at least 7, plus scores of at least 4 on high-criticality assets. Other current findings enter P3. Within each queue, higher current scores appear first. These thresholds are an example local policy. Absences appear separately for verification.

The tests cover duplicate findings, score boundaries, malformed scores, port changes, unknown assets, empty inputs and HTML escaping. The demo compares synthetic exports and makes no assertion about patching a live system.
