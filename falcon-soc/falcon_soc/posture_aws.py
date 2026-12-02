"""Read-only AWS posture scan. Makes only List/Get/Describe API calls and never changes anything.

Needs the optional ``boto3`` package and credentials you are authorized to use
(see docs/aws-readonly-policy.json). Any check that is denied or fails is recorded in
``skipped`` instead of being silently dropped, so you can tell "clean" from "not checked".
"""
import csv
import hashlib
import io
import time
from datetime import datetime, timezone

SENSITIVE_PORTS = {21: "FTP", 22: "SSH", 23: "Telnet", 445: "SMB", 1433: "MSSQL", 2375: "Docker API",
                   3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL", 5900: "VNC", 6379: "Redis",
                   9200: "Elasticsearch", 11211: "Memcached", 27017: "MongoDB"}
OWNER_KEYS = ("owner", "team", "application-owner", "contact", "costcenter")
WORLD = ("0.0.0.0/0", "::/0")


def make_session(profile=None):
    try:
        import boto3
    except ImportError as exc:
        raise RuntimeError("boto3 is not installed. Run: pip install boto3") from exc
    return boto3.Session(profile_name=profile) if profile else boto3.Session()


def _code(exc):
    response = getattr(exc, "response", None)
    return (response or {}).get("Error", {}).get("Code", "") if isinstance(response, dict) else ""


def owner_from_tags(tags):
    if isinstance(tags, dict):
        pairs = tags.items()
    else:
        pairs = [(t.get("Key", ""), t.get("Value", "")) for t in (tags or [])]
    lowered = {str(k).lower(): v for k, v in pairs}
    for key in OWNER_KEYS:
        if lowered.get(key):
            return str(lowered[key])
    return "Unassigned"


class Scanner:
    def __init__(self, session, regions=None, sleep=time.sleep, now=None):
        self.session, self.regions, self.sleep = session, regions, sleep
        self.now = now or datetime.now(timezone.utc)
        self.findings, self.skipped, self.checked = [], [], []
        self.account = ""

    # ---- helpers
    def client(self, name, region=None):
        return self.session.client(name, region_name=region) if region else self.session.client(name)

    def guard(self, label, fn):
        try:
            return fn()
        except Exception as exc:  # noqa: BLE001 - report, never crash the whole scan
            self.skipped.append({"check": label, "reason": _code(exc) or type(exc).__name__})
            return None

    def add(self, severity, title, resource, region, detail, fix, owner="Unassigned", attack=""):
        key = f"{title}|{resource}|{region}".encode()
        self.findings.append({"id": "AWS-" + hashlib.sha1(key).hexdigest()[:8], "source": "aws",
                              "severity": severity, "title": title, "resource": resource, "region": region,
                              "detail": detail, "remediation": fix, "owner": owner, "attack": attack})

    def paginate(self, client, op, key, **kwargs):
        if client.can_paginate(op):
            for page in client.get_paginator(op).paginate(**kwargs):
                yield from page.get(key, [])
        else:
            yield from getattr(client, op)(**kwargs).get(key, [])

    # ---- checks
    def check_identity(self):
        self.account = self.client("sts").get_caller_identity().get("Account", "")

    def check_s3(self):
        s3 = self.client("s3")
        for bucket in s3.list_buckets().get("Buckets", []):
            name = bucket["Name"]

            def one(name=name):
                try:
                    pab = s3.get_public_access_block(Bucket=name)["PublicAccessBlockConfiguration"]
                    blocked = all(pab.get(k) for k in ("BlockPublicAcls", "IgnorePublicAcls",
                                                       "BlockPublicPolicy", "RestrictPublicBuckets"))
                except Exception as exc:
                    if _code(exc) != "NoSuchPublicAccessBlockConfiguration":
                        raise
                    blocked = False
                try:
                    public_policy = s3.get_bucket_policy_status(Bucket=name)["PolicyStatus"]["IsPublic"]
                except Exception as exc:
                    if _code(exc) != "NoSuchBucketPolicy":
                        raise
                    public_policy = False
                grants = s3.get_bucket_acl(Bucket=name).get("Grants", [])
                public_acl = any(str((g.get("Grantee") or {}).get("URI", "")).endswith(("/AllUsers", "/AuthenticatedUsers"))
                                 for g in grants if isinstance(g, dict))
                try:
                    tags = s3.get_bucket_tagging(Bucket=name).get("TagSet", [])
                except Exception as exc:
                    if _code(exc) != "NoSuchTagSet":
                        raise
                    tags = []
                owner = owner_from_tags(tags)
                if public_policy or public_acl:
                    how = "bucket policy" if public_policy else "ACL"
                    self.add("critical" if not blocked else "high", "S3 bucket is publicly accessible", name, "global",
                             f"Public access is granted through the {how}.",
                             "Confirm the bucket is meant to be public. If not, enable all four Block Public Access settings and remove the public grant.",
                             owner, "T1530")
                elif not blocked:
                    self.add("medium", "S3 Block Public Access is not fully enabled", name, "global",
                             "Not all four Block Public Access settings are on, so a future policy or ACL could expose data.",
                             "Enable all four Block Public Access settings on the bucket (or the whole account).", owner, "T1530")
            self.guard(f"s3:{name}", one)

    def check_iam(self):
        iam = self.client("iam")
        summary = self.guard("iam:account-summary", lambda: iam.get_account_summary()["SummaryMap"]) or {}
        if summary and not summary.get("AccountMFAEnabled"):
            self.add("critical", "Root account has no MFA", "root", "global", "AccountMFAEnabled is 0.",
                     "Enable a hardware or virtual MFA device on the root user.", "Cloud/Security", "T1078.004")
        if summary.get("AccountAccessKeysPresent"):
            self.add("high", "Root account has access keys", "root", "global", "Root access keys exist.",
                     "Delete root access keys and use IAM roles instead.", "Cloud/Security", "T1078.004")

        def credential_report():
            for _ in range(10):
                if iam.generate_credential_report().get("State") == "COMPLETE":
                    break
                self.sleep(1)
            return list(csv.DictReader(io.StringIO(iam.get_credential_report()["Content"].decode("utf-8"))))
        rows = self.guard("iam:credential-report", credential_report) or []
        for row in rows:
            user = row.get("user", "")
            if user == "<root_account>":
                continue
            if row.get("password_enabled") == "true" and row.get("mfa_active") != "true":
                self.add("high", "IAM user with console password has no MFA", user, "global",
                         "Console access is enabled without MFA.", "Enroll the user in MFA or remove the console password.",
                         "Unassigned", "T1078.004")
            for n in ("1", "2"):
                if row.get(f"access_key_{n}_active") == "true":
                    rotated = row.get(f"access_key_{n}_last_rotated", "")
                    try:
                        age = (self.now - datetime.fromisoformat(rotated.replace("Z", "+00:00"))).days
                    except ValueError:
                        continue
                    if age > 90:
                        self.add("medium", "IAM access key older than 90 days", f"{user}/key{n}", "global",
                                 f"Active key last rotated {age} days ago.", "Rotate or delete the key; prefer roles.",
                                 "Unassigned", "T1078.004")

        def policies():
            for policy in self.paginate(iam, "list_policies", "Policies", Scope="Local", OnlyAttached=True):
                doc = iam.get_policy_version(PolicyArn=policy["Arn"], VersionId=policy["DefaultVersionId"])[
                    "PolicyVersion"]["Document"]
                statements = doc.get("Statement", [])
                for st in statements if isinstance(statements, list) else [statements]:
                    if not isinstance(st, dict):
                        continue
                    raw_act, raw_res = st.get("Action"), st.get("Resource")
                    actions = [raw_act] if isinstance(raw_act, str) else (list(raw_act) if isinstance(raw_act, list) else [])
                    resources = [raw_res] if isinstance(raw_res, str) else (list(raw_res) if isinstance(raw_res, list) else [])
                    if st.get("Effect") == "Allow" and ("*" in actions or "*:*" in actions) and "*" in resources:
                        self.add("high", "Attached customer-managed policy grants full admin", policy["PolicyName"],
                                 "global", 'A statement allows Action "*" on Resource "*".',
                                 "Replace with least-privilege actions and resources.", "Unassigned", "T1098.003")
                        break
        self.guard("iam:policies", policies)

        def admin_users():
            arn = "arn:aws:iam::aws:policy/AdministratorAccess"
            users = iam.list_entities_for_policy(PolicyArn=arn, EntityFilter="User").get("PolicyUsers", [])
            for user in users:
                self.add("medium", "IAM user has AdministratorAccess attached directly", user["UserName"], "global",
                         "Direct admin attachment to a user.", "Move admin rights to a role that is assumed with MFA.",
                         "Unassigned", "T1098.003")
        self.guard("iam:admin-users", admin_users)

        def password_policy():
            try:
                pol = iam.get_account_password_policy()["PasswordPolicy"]
            except Exception as exc:
                if _code(exc) != "NoSuchEntity":
                    raise
                self.add("medium", "No IAM account password policy", "account", "global",
                         "Default policy allows weak passwords.", "Set a password policy (14+ characters, rotation as required).",
                         "Cloud/Security", "T1110")
                return
            if pol.get("MinimumPasswordLength", 0) < 14:
                self.add("low", "IAM password policy minimum length below 14", "account", "global",
                         f"Minimum length is {pol.get('MinimumPasswordLength')}.", "Raise the minimum length to 14.",
                         "Cloud/Security", "T1110")
        self.guard("iam:password-policy", password_policy)

    def region_list(self):
        if self.regions:
            return list(self.regions)
        found = self.guard("ec2:regions", lambda: [r["RegionName"] for r in
                                                   self.client("ec2").describe_regions()["Regions"]])
        return found or [getattr(self.session, "region_name", None) or "us-east-1"]

    def check_security_groups(self, region):
        ec2 = self.client("ec2", region)
        for sg in self.paginate(ec2, "describe_security_groups", "SecurityGroups"):
            owner = owner_from_tags(sg.get("Tags"))
            label = f"{sg.get('GroupId', '')} ({sg.get('GroupName', '')})"
            for perm in sg.get("IpPermissions", []):
                cidrs = [r.get("CidrIp") for r in perm.get("IpRanges", [])] + \
                        [r.get("CidrIpv6") for r in perm.get("Ipv6Ranges", [])]
                if not any(c in WORLD for c in cidrs):
                    continue
                proto, low, high = perm.get("IpProtocol"), perm.get("FromPort"), perm.get("ToPort")
                if proto == "-1" or (low in (0, None) and high in (65535, None)):
                    self.add("critical", "Security group allows all traffic from the internet", label, region,
                             "An ingress rule allows every port from 0.0.0.0/0 or ::/0 (it may be unattached).",
                             "Remove the rule and allow only required ports from known ranges.", owner, "T1190")
                    continue
                for port, name in SENSITIVE_PORTS.items():
                    if low is not None and low <= port <= high:
                        self.add("high", f"{name} (port {port}) open to the internet", label, region,
                                 f"Ingress from {', '.join(c for c in cidrs if c in WORLD)} on ports {low}-{high}.",
                                 "Restrict the source to VPN/office ranges or use SSM/bastion access.", owner, "T1190")

    def check_rds(self, region):
        rds = self.client("rds", region)
        for db in self.paginate(rds, "describe_db_instances", "DBInstances"):
            name = db.get("DBInstanceIdentifier", "")
            owner = owner_from_tags(db.get("TagList"))
            if db.get("PubliclyAccessible"):
                self.add("high", "RDS instance is publicly accessible", name, region,
                         "PubliclyAccessible is true.", "Disable public access and connect through private subnets.",
                         owner, "T1190")
            if db.get("StorageEncrypted") is False:
                self.add("medium", "RDS storage is not encrypted", name, region, "StorageEncrypted is false.",
                         "Create an encrypted snapshot copy and restore from it.", owner, "T1530")

    def check_cloudtrail(self):
        ct = self.client("cloudtrail")
        trails = ct.describe_trails(includeShadowTrails=False).get("trailList", [])
        if not trails:
            self.add("high", "No CloudTrail trail configured", "account", "global",
                     "Without CloudTrail there is no API audit record.", "Create a multi-region trail to a protected bucket.",
                     "Cloud/Security", "T1562.008")
            return
        if not any(t.get("IsMultiRegionTrail") for t in trails):
            self.add("medium", "No multi-region CloudTrail trail", "account", "global",
                     "Activity in other regions is not logged.", "Make at least one trail multi-region.",
                     "Cloud/Security", "T1562.008")
        for trail in trails:
            status = ct.get_trail_status(Name=trail.get("TrailARN") or trail["Name"])
            if not status.get("IsLogging"):
                self.add("high", "CloudTrail trail is not logging", trail["Name"], "global", "IsLogging is false.",
                         "Start logging on the trail.", "Cloud/Security", "T1562.008")
            if not trail.get("LogFileValidationEnabled"):
                self.add("low", "CloudTrail log file validation disabled", trail["Name"], "global",
                         "Log tampering would not be detectable.", "Enable log file validation.", "Cloud/Security", "T1562.008")

    def check_guardduty(self, region):
        if not self.client("guardduty", region).list_detectors().get("DetectorIds"):
            self.add("medium", "GuardDuty is not enabled", "account", region, "No detector exists in this region.",
                     "Enable GuardDuty.", "Cloud/Security", "T1562.001")

    def run(self, progress=None):
        say = progress or (lambda _m: None)
        say("Checking caller identity")
        self.guard("sts:identity", self.check_identity)
        for label, fn in (("S3", self.check_s3), ("IAM", self.check_iam), ("CloudTrail", self.check_cloudtrail)):
            say(f"Checking {label}")
            self.guard(label.lower(), fn)
            self.checked.append(label)
        for region in self.region_list():
            say(f"Checking region {region}")
            for label, fn in (("ec2-security-groups", self.check_security_groups), ("rds", self.check_rds),
                              ("guardduty", self.check_guardduty)):
                self.guard(f"{label}:{region}", lambda fn=fn, region=region: fn(region))
            self.checked.append(f"region:{region}")
        self.findings.sort(key=lambda f: ("critical high medium low info".split().index(f["severity"]), f["title"]))
        return {"account": self.account, "findings": self.findings, "skipped": self.skipped, "checked": self.checked}


def scan_aws(session, regions=None, progress=None, **kwargs):
    return Scanner(session, regions, **kwargs).run(progress)
