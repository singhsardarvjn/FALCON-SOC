# Falcon SOC

Local, defensive security tool that works on **real** data. It never attacks anything.

* **Log detection:** Linux auth/syslog, web access logs (Apache/Nginx), AWS CloudTrail, Windows/SIEM exports
  (CSV/JSON/JSONL, `.gz`) checked by 42 rules mapped to MITRE ATT&CK.
* **Cloud posture:** optional read-only scan of *your own* AWS account (public S3, no MFA, open security groups,
  public databases, CloudTrail/GuardDuty gaps...), with the resource owner taken from tags.
* **Host config:** audits an `sshd_config` file.
* **Dashboard:** runs in the browser on localhost; report, JSON, CSV and a tamper-evident audit log per run.

Use it only on logs and accounts you own or are authorized to assess.

---------------------------------------------------------------------------------------------------
## A. Run it in VS Code (Windows, macOS or Linux)

**1. Install (once)**
* Python 3.9 or newer. Windows: python.org installer, tick **"Add python.exe to PATH"**. Ubuntu/Debian: `sudo apt install python3`.
* VS Code with the **Python** extension.
* Optional, only for the AWS scan: `pip install boto3`

**2. Open the project**
* Extract `falcon-soc.zip`. In VS Code: **File > Open Folder...** and pick the `falcon-soc` folder.
* Open the terminal: **Terminal > New Terminal**.

**3. Check everything works** (Windows: use `py -3` or `python`; Linux/macOS: `python3`)
```
python -m unittest discover -s tests
python falcon.py validate-rules
```
Expect `OK` and `42/42 rules OK`.

**4. Start the dashboard**
```
python falcon.py demo       # sample data + dashboard (try this first)
python falcon.py serve      # your own data
```
The terminal prints a URL like `http://localhost:8000/?token=...`. Your browser opens it. **Use the full URL
with the token.** Stop with **Ctrl+C**. (Port busy? `python falcon.py serve --port 8080`)

**5. Analyze your logs**
* In the dashboard: drag files into **New analysis** and click **Analyze**, or from the terminal:
```
python falcon.py analyze C:\logs\auth.log C:\logs\access.log --year 2026
python falcon.py analyze C:\logs\ --fail-on high
```
* VS Code **Run and Debug** (Ctrl+Shift+D) has ready-made launch entries, and **Terminal > Run Task > Run all tests**.

---------------------------------------------------------------------------------------------------
## B. Using it with VMware

Pick the case that matches you.

### Case 1: run Falcon INSIDE a Linux/Windows VM and use the browser inside the VM (simplest)
Install Python in the VM, copy the `falcon-soc` folder in (drag and drop, shared folder, or `scp`), then
`python3 falcon.py serve` and open the printed `http://localhost:8000/?token=...` in the VM's browser.

### Case 2: Falcon in the VM, browser on your HOST computer
1. Make sure the VM network is **Host-only** or **NAT** (VMware: VM > Settings > Network Adapter). Bridged also works on a trusted LAN.
2. In the VM:
   ```
   python3 falcon.py serve --host 0.0.0.0 --no-browser
   ```
3. The terminal prints a second URL: `From another computer ... http://<VM-IP>:8000/?token=...`.
   Open **that** URL in the browser on your host.
4. If the page does not load, open the port in the VM's firewall:
   Ubuntu `sudo ufw allow 8000/tcp`   |   Windows VM: allow Python through Windows Defender Firewall (private network).
5. When done, press **Ctrl+C**. While running, anyone who can reach the VM and has the token can read the results.

### Case 3: Falcon on your host, analyze logs FROM your VMs
* **Linux VM:** copy the log out, for example inside the VM:
  `sudo cp /var/log/auth.log /tmp/auth.log && sudo chown $USER /tmp/auth.log` then move it to the host
  (drag and drop, shared folder, or `scp user@VM-IP:/tmp/auth.log .`). Then
  `python falcon.py analyze auth.log --year 2026`. Web logs: `/var/log/nginx/access.log` or `/var/log/apache2/access.log`.
* **Windows VM** (PowerShell, run as Administrator):
  ```
  Get-WinEvent -LogName Security -MaxEvents 20000 |
    Select-Object TimeCreated, @{n='EventId';e={$_.Id}}, MachineName, Message |
    Export-Csv C:\security.csv -NoTypeInformation
  ```
  Repeat with `-LogName System` for service installs (7045). Copy the CSV to the host and analyze it. Falcon reads
  the time, event id, source IP and account name from these exports. (Process command lines need event 4688 with
  "Include command line" enabled in Windows audit policy.)
* **AWS:** create a read-only IAM user with `docs/aws-readonly-policy.json`, run `aws configure --profile falcon`,
  then `python falcon.py analyze --aws --profile falcon --regions us-east-1`.

---------------------------------------------------------------------------------------------------
## Commands
```
python falcon.py demo | serve | analyze PATH... | validate-rules | list-rules | runs | verify RUN_ID
python falcon.py analyze logs/ --year 2026 --name "Web01 incident" --fail-on high
python falcon.py analyze data.json --map user=actor.name --map src_ip=client.ip --map ts=when
python falcon.py analyze --aws --profile myprofile
```
Results: `data/runs/<run id>/` (`report.html`, `report.json`, `alerts.csv`, `audit.jsonl`). Uploaded files are deleted
after analysis; only hashes and findings are kept. Add your own rules: `docs/ADDING_RULES.md`.
Sign the audit log: set `FALCON_AUDIT_KEY=<secret>` before running.

## Troubleshooting
| Problem | Fix |
|---|---|
| `python` not found (Windows) | use `py -3`, or reinstall Python with "Add to PATH" |
| "401 missing or wrong access token" | open the full URL printed in the terminal (it contains `?token=`), not just localhost:8000 |
| "403 host not allowed" | you opened it by a different name/IP; use the URL printed by `serve --host 0.0.0.0`, or add `--allow-host NAME:8000` |
| Port already in use | `python falcon.py serve --port 8080` |
| "boto3 is not installed" | `pip install boto3` (only needed for the AWS scan) |
| Syslog dates look wrong | pass `--year 2026` (syslog lines have no year); times are treated as UTC |
| "no lines could be parsed" | wrong format; for custom JSON/CSV use `--map` to name your columns |
| Some AWS checks "could not run" | the credentials lack read permissions; attach `docs/aws-readonly-policy.json` |

## Limits (please read)
* It analyzes files you give it. It is **not** a live SIEM, agent, or EDR and does not collect or stream logs.
* The 42 rules are a starter set. A technique not listed in the ATT&CK tab is **not covered**. "No detections" does not prove safety.
* Some rules (discovery bursts, root usage, 404 bursts) can fire on legitimate tools; tune or disable them.
* Events are held in memory (default cap 300,000 per run, `--max-events`). Split very large logs.
* The AWS scan covers a focused set of high-value checks, not a full benchmark; checks that fail are listed as
  "could not run", never treated as clean.
* The audit chain detects accidental or casual edits. Without `FALCON_AUDIT_KEY` and an external copy of the final
  hash, someone with full write access could rebuild it.
* By default the dashboard listens on this computer only and needs a random token.

## Tests
`python -m unittest discover -s tests -v`   (34 tests)
