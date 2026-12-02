"""Standalone HTML report and CSV export. Everything from logs is escaped (logs are attacker-controlled)."""
import csv
import io
from html import escape


def _csv_safe(value):
    text = "" if value is None else str(value)
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text


def alerts_csv(report):
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow(["kind", "severity", "id", "title", "attack_id", "tactic", "hits", "first_seen", "last_seen",
                     "top_users", "top_ips", "remediation"])
    for f in report["detections"]:
        writer.writerow([_csv_safe(x) for x in (
            "detection", f["severity"], f["rule_id"], f["title"], f["attack"]["id"], f["attack"]["tactic"],
            f["hits"], f["first_seen"], f["last_seen"],
            "; ".join(f"{v} ({c})" for v, c in f["entities"]["user"]),
            "; ".join(f"{v} ({c})" for v, c in f["entities"]["src_ip"]), f["remediation"])])
    for p in report["posture"]["findings"]:
        writer.writerow([_csv_safe(x) for x in (
            "posture", p["severity"], p["id"], f"{p['title']} [{p['resource']}]", p.get("attack", ""), "",
            "", "", "", p.get("owner", ""), p.get("region", ""), p["remediation"])])
    return buffer.getvalue()


def render_html(report):
    h = lambda v: escape("" if v is None else str(v))
    s = report["summary"]

    def sev(severity):
        return f'<span class="sev {h(severity)}">{h(severity)}</span>'

    detections = "".join(
        f"<tr><td>{sev(f['severity'])}</td><td><b>{h(f['title'])}</b><br><small>{h(f['rule_id'])} · "
        f"{h(f['attack']['id'])} {h(f['attack']['name'])} ({h(f['attack']['tactic'])})</small></td>"
        f"<td>{f['hits']}</td><td>{h(f['first_seen'])}<br>{h(f['last_seen'])}</td>"
        f"<td>{h(', '.join(v for v, _ in f['entities']['src_ip']))}<br>{h(', '.join(v for v, _ in f['entities']['user']))}</td>"
        f"<td>{h(f['remediation'])}</td></tr>" for f in report["detections"]
    ) or '<tr><td colspan="6">No detection rule fired on the supplied logs.</td></tr>'
    posture = "".join(
        f"<tr><td>{sev(p['severity'])}</td><td><b>{h(p['title'])}</b><br><small>{h(p['source'])}</small></td>"
        f"<td>{h(p['resource'])}<br><small>{h(p.get('region', ''))}</small></td><td>{h(p.get('owner', ''))}</td>"
        f"<td>{h(p['detail'])}<br>{h(p['remediation'])}</td></tr>" for p in report["posture"]["findings"]
    ) or '<tr><td colspan="5">No posture findings (or no posture scan was run).</td></tr>'
    matrix = "".join(
        f"<tr class=\"{h(t['status'])}\"><td>{h(t['tactic'])}</td><td>{h(t['id'])} · {h(t['name'])}</td>"
        f"<td>{'Observed in logs' if t['status'] == 'detected' else 'Rule coverage only'}</td><td>{t['hits']}</td></tr>"
        for t in report["attack"])
    inputs = "".join(
        f"<tr><td>{h(i['file'])}</td><td>{h(i['format'])}</td><td>{i['parsed']}/{i['lines']}</td>"
        f"<td><code>{h(i['sha256'])}</code></td></tr>" for i in report["inputs"])
    warnings = "".join(f"<li>{h(w)}</li>" for w in report["warnings"])
    skipped = ""
    aws = report["posture"].get("aws")
    if aws and aws.get("skipped"):
        skipped = "<h2>AWS checks that could not run</h2><ul>" + "".join(
            f"<li>{h(x['check'])}: {h(x['reason'])}</li>" for x in aws["skipped"]) + "</ul>"
    fix_first = "".join(
        f"<li>{sev(a['severity'])} <b>{h(a['title'])}</b><br><small>{h(a['action'])}</small></li>"
        for a in report.get("actions", [])) or "<li>Nothing to fix from this data.</li>"
    by = s["detections_by_severity"]
    return f"""<!doctype html>
<html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Falcon SOC report {h(report['run_id'][:8])}</title>
<style>
body{{max-width:1100px;margin:32px auto;padding:0 20px;color:#14213a;font:15px/1.5 system-ui,sans-serif}}
h1,h2{{line-height:1.2}}h2{{margin-top:28px;color:#0f5b55}}table{{width:100%;border-collapse:collapse}}
th,td{{text-align:left;vertical-align:top;border-bottom:1px solid #d6dfe8;padding:7px}}code{{overflow-wrap:anywhere;font-size:12px}}
.sev{{display:inline-block;padding:1px 8px;border-radius:9px;font-size:12px;font-weight:700;color:#fff;background:#6b7a90}}
.critical{{background:#b3122c}}.high{{background:#d9480f}}.medium{{background:#b7791f}}.low{{background:#2b6cb0}}
tr.detected td:nth-child(3){{background:#fde2e4}}tr.covered td:nth-child(3){{background:#eef2f6}}
.note{{border-left:4px solid #0f766e;background:#ebf8f6;padding:8px 14px}}small{{color:#52627a}}
@media print{{body{{margin:0}}tr{{break-inside:avoid}}}}
</style><body>
<h1>Falcon SOC detection report</h1>
<p class="note"><b>{h(report['name'])}</b> · run <code>{h(report['run_id'])}</code> · {h(report['created_at'])} · Falcon SOC {h(report['version'])}<br>
Events analysed: <b>{s['events']}</b> ({h(s['time_range']['first'])} → {h(s['time_range']['last'])}) ·
Detections: critical {by['critical']}, high {by['high']}, medium {by['medium']}, low {by['low']} ·
Rules fired: {s['detection_rules_fired']}/{s['rules_loaded']} · ATT&amp;CK techniques observed: {s['techniques_observed']}/{s['techniques_covered']} · Posture findings: {s['posture_findings']}</p>
{('<h2>Warnings</h2><ul>' + warnings + '</ul>') if warnings else ''}
<h2>Fix first</h2>
<ol>{fix_first}</ol>
<h2>Detections</h2>
<table><thead><tr><th>Severity</th><th>Detection</th><th>Hits</th><th>First / last seen</th><th>Top IPs / users</th><th>What to do</th></tr></thead><tbody>{detections}</tbody></table>
<h2>Posture findings</h2>
<table><thead><tr><th>Severity</th><th>Finding</th><th>Resource</th><th>Owner</th><th>Detail and fix</th></tr></thead><tbody>{posture}</tbody></table>
{skipped}
<h2>ATT&amp;CK techniques</h2>
<p><small>"Observed in logs" means a rule fired on this data. "Rule coverage only" means a rule exists but nothing matched. Techniques without a rule are not listed and are not covered.</small></p>
<table><thead><tr><th>Tactic</th><th>Technique</th><th>Status</th><th>Hits</th></tr></thead><tbody>{matrix}</tbody></table>
<h2>Evidence</h2>
<table><thead><tr><th>File</th><th>Format</th><th>Parsed/lines</th><th>SHA-256</th></tr></thead><tbody>{inputs}</tbody></table>
<p><small>Verify integrity with: python falcon.py verify {h(report['run_id'])}. Findings come from the supplied logs only; absence of a detection is not proof of absence of an attack.</small></p>
</body></html>"""
