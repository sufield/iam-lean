#!/usr/bin/env python3
"""
aws_minimal_collector.py  —  SAMPLE collector. NOT part of the stave binary.

Turns a live AWS account into a Stave observation snapshot (obs.v0.1) using only
boto3 + read-only API calls. No Steampipe, no extra infrastructure.

Collection is intentionally OUTSIDE Stave: the core stays air-gapped, deterministic,
and credential-free, and only ever reads the snapshot this script emits. Copy it,
extend it, own it — adding an asset type is one map_* function.

    pip install boto3
    python3 aws_minimal_collector.py --region us-east-1 --out ./observations
    ./stave lint --observations ./observations      # confirm shape FIRST
    ./stave apply    --observations ./observations --format json

Read-only. Uses your existing AWS credentials (env / profile / role). Point it at a
vulnerable-lab account or your own.

IMPORTANT — the `properties` paths below are ILLUSTRATIVE. Confirm the exact paths your
catalog expects with:  ./stave contract show <asset_type>   (or `stave forge paths`)
and adjust the map_* functions. `stave lint` is your safety net for the envelope.
"""
import argparse, csv, io, json, os, sys, time, datetime
try:
    import boto3
    from botocore.exceptions import ClientError
except ImportError:
    sys.exit("pip install boto3")


def asset(asset_id, asset_type, properties):
    return {"id": asset_id, "type": asset_type,
            "vendor": "aws", "properties": properties}


def map_password_policy(sess, account_id):
    iam = sess.client("iam")
    try:
        p = iam.get_account_password_policy()["PasswordPolicy"]
    except ClientError:
        return []
    return [asset(
        f"arn:aws:iam::{account_id}:account-password-policy",
        "aws_iam_password_policy",
        {"identity": {
            "kind": "password_policy",
            "password_policy": {
                "max_password_age": p.get("MaxPasswordAge", 0),
                "minimum_length": p.get("MinimumPasswordLength"),
                "reuse_prevention_count": p.get("PasswordReusePrevention", 0),
                "require_symbols": p.get("RequireSymbols", False),
                "require_numbers": p.get("RequireNumbers", False),
                "require_uppercase": p.get("RequireUppercaseCharacters", False),
                "require_lowercase": p.get("RequireLowercaseCharacters", False),
            }
        }})]


ALL_USERS = "http://acs.amazonaws.com/groups/global/AllUsers"
AUTH_USERS = "http://acs.amazonaws.com/groups/global/AuthenticatedUsers"
READ_ACTIONS = {"s3:getobject", "s3:getobjectversion", "s3:*", "*"}
LIST_ACTIONS = {"s3:listbucket", "s3:listbucketversions", "s3:*", "*"}
WRITE_ACTIONS = {"s3:putobject", "s3:deleteobject", "s3:*", "*"}


def _public_policy_actions(policy_json):
    """Lower-cased actions that Allow statements grant to Principal "*"
    without a Condition (a condition may scope the grant; not public)."""
    actions = set()
    for st in json.loads(policy_json).get("Statement", []):
        princ = st.get("Principal", {})
        anyone = princ == "*" or (isinstance(princ, dict) and princ.get("AWS") in ("*", ["*"]))
        if st.get("Effect") == "Allow" and anyone and not st.get("Condition"):
            acts = st.get("Action", [])
            actions.update(a.lower() for a in ([acts] if isinstance(acts, str) else acts))
    return actions


def map_s3(sess, account_id):
    s3 = sess.client("s3")
    out = []
    for b in s3.list_buckets().get("Buckets", []):
        name = b["Name"]
        try:
            rules = s3.get_bucket_encryption(Bucket=name)["ServerSideEncryptionConfiguration"]["Rules"]
            algorithm = rules[0]["ApplyServerSideEncryptionByDefault"]["SSEAlgorithm"]
            enc = True
        except (ClientError, KeyError, IndexError):
            enc, algorithm = False, None
        try:
            pab = s3.get_public_access_block(Bucket=name)["PublicAccessBlockConfiguration"]
        except ClientError:
            pab = {}  # no bucket-level block configured
        block_acls = pab.get("BlockPublicAcls", False)
        ignore_acls = pab.get("IgnorePublicAcls", False)
        block_policy = pab.get("BlockPublicPolicy", False)
        restrict = pab.get("RestrictPublicBuckets", False)
        try:
            ver = s3.get_bucket_versioning(Bucket=name).get("Status") == "Enabled"
        except ClientError:
            ver = False
        try:
            log = "LoggingEnabled" in s3.get_bucket_logging(Bucket=name)
        except ClientError:
            log = False
        # Bucket policy: in-transit enforcement and what it grants to anyone.
        in_transit, pol_actions = False, set()
        # Any Allow with Action "*"/"s3:*", for any principal. None (left
        # out, so Stave reports indeterminate) when the policy can't be read.
        wildcard_action = False
        try:
            pol = s3.get_bucket_policy(Bucket=name)["Policy"]
            stmts = json.loads(pol).get("Statement", [])
            for st in [stmts] if isinstance(stmts, dict) else stmts:
                cond = st.get("Condition", {}).get("Bool", {})
                if st.get("Effect") == "Deny" and cond.get("aws:SecureTransport") == "false":
                    in_transit = True
                acts = st.get("Action", [])
                acts = [acts] if isinstance(acts, str) else acts
                if st.get("Effect") == "Allow" and any(a == "*" or a.lower() == "s3:*" for a in acts):
                    wildcard_action = True
            pol_actions = _public_policy_actions(pol)
        except ClientError as e:
            if e.response.get("Error", {}).get("Code") != "NoSuchBucketPolicy":
                wildcard_action = None
        except ValueError:
            wildcard_action = None
        # Bucket ACL: grants to all users (anonymous) or any AWS account.
        acl_all, acl_auth = set(), set()
        try:
            for g in s3.get_bucket_acl(Bucket=name).get("Grants", []):
                uri = g.get("Grantee", {}).get("URI")
                if uri == ALL_USERS:
                    acl_all.add(g["Permission"])
                elif uri == AUTH_USERS:
                    acl_auth.add(g["Permission"])
        except ClientError:
            pass
        # Bucket ACL READ lets anyone list the bucket; WRITE lets them write.
        acl_list = bool(acl_all & {"READ", "FULL_CONTROL"})
        acl_write = bool(acl_all & {"WRITE", "FULL_CONTROL"})
        pol_read = bool(pol_actions & READ_ACTIONS)
        pol_list = bool(pol_actions & LIST_ACTIONS)
        pol_write = bool(pol_actions & WRITE_ACTIONS)
        # Effective access as AWS applies it: IgnorePublicAcls voids ACL
        # grants, RestrictPublicBuckets voids public policy grants.
        acls_count, policy_counts = not ignore_acls, not restrict
        public_read = pol_read and policy_counts
        public_list = (acl_list and acls_count) or (pol_list and policy_counts)
        public_write = (acl_write and acls_count) or (pol_write and policy_counts)
        fully_blocked = all((block_acls, ignore_acls, block_policy, restrict))
        storage = {
            "kind": "bucket",
            "name": name,
            "versioning": {"enabled": ver},
            "logging": {"enabled": log},
            "encryption": {"in_transit_enforced": in_transit, "at_rest_enabled": enc},
            "controls": {
                "public_access_block": {
                    "block_public_acls": block_acls,
                    "ignore_public_acls": ignore_acls,
                    "block_public_policy": block_policy,
                    "restrict_public_buckets": restrict,
                },
                "public_access_fully_blocked": fully_blocked,
            },
            # read_via_identity / list_via_identity need IAM analysis across
            # every principal; they are left out (indeterminate), not guessed.
            "access": {
                "public_read": public_read,
                "public_list": public_list,
                "public_write": public_write,
                "acl_public_read": acl_list,
                "read_via_resource": pol_read,
                "latent_public_list": (acl_list or pol_list) and not public_list,
                "authenticated_read": bool(acl_auth & {"READ", "FULL_CONTROL"}),
                "authenticated_write": bool(acl_auth & {"WRITE", "FULL_CONTROL"}),
            },
        }
        if algorithm:
            storage["encryption"]["algorithm"] = algorithm
        if wildcard_action is not None:
            storage["access"]["policy_grants_wildcard_action"] = wildcard_action
        out.append(asset(f"arn:aws:s3:::{name}", "aws_s3_bucket", {"storage": storage}))
    return out


HIGH_RISK_PORTS = {22, 3389, 1433, 3306, 5432, 27017, 25}
WORLD = {"0.0.0.0/0", "::/0"}


def map_security_groups(sess, account_id):
    ec2 = sess.client("ec2")
    out = []
    for sg in ec2.describe_security_groups().get("SecurityGroups", []):
        has_open = False          # any rule from 0.0.0.0/0 or ::/0
        open_non_http = False     # ... on a port other than 80/443
        has_broad_cidr = False    # any source wider than a single host
        has_port_range = False
        high_risk = False         # a high-risk port open to the world
        icmp = False
        for rule in sg.get("IpPermissions", []):
            proto = rule.get("IpProtocol")
            fp, tp = rule.get("FromPort"), rule.get("ToPort")
            all_ports = proto == "-1" or fp is None or (fp, tp) == (0, 65535)
            ports = range(0, 65536) if all_ports else range(fp, tp + 1)
            sources = [r.get("CidrIp", "") for r in rule.get("IpRanges", [])] + \
                      [r.get("CidrIpv6", "") for r in rule.get("Ipv6Ranges", [])]
            if fp is not None and tp is not None and fp != tp:
                has_port_range = True
            for cidr in sources:
                world = cidr in WORLD
                if not world and not cidr.endswith(("/32", "/128")):
                    has_broad_cidr = True
                if not world:
                    continue
                has_open = True
                if proto in ("icmp", "icmpv6"):
                    icmp = True
                if any(p not in (80, 443) for p in (ports if not all_ports else (0,))):
                    open_non_http = True
                if any(p in ports for p in HIGH_RISK_PORTS):
                    high_risk = True
        out.append(asset(
            f"arn:aws:ec2:{sess.region_name}:{account_id}:security-group/{sg['GroupId']}",
            "aws_ec2_security_group",
            {"network": {
                "kind": "security_group",
                "security_group": {
                    "has_broad_cidr": has_broad_cidr or has_open,
                    "high_risk_ports_exposed": high_risk,
                    "icmp_all_types_from_internet": icmp,
                    "has_broad_port_range": has_port_range,
                    "is_unused": False,
                }
            }, "compute": {
                "kind": "security_group",
                "inbound_rules": {
                    # Both are about the internet (0.0.0.0/0, ::/0), as the
                    # controls define them: SSH from 10.0.0.0/8 is not open.
                    "broad_cidr_non_http": open_non_http,
                    "high_risk_ports_unrestricted": high_risk,
                }
            }}))
    return out


def map_iam_roles(sess, account_id):
    iam = sess.client("iam")
    out = []
    for role in iam.list_roles().get("Roles", []):
        name = role["RoleName"]
        has_inline = len(iam.list_role_policies(RoleName=name).get("PolicyNames", [])) > 0
        trust = role.get("AssumeRolePolicyDocument", {})
        has_wildcard_trust = False
        for st in trust.get("Statement", []):
            p = st.get("Principal", {})
            if p == "*" or (isinstance(p, dict) and p.get("AWS") == "*"):
                has_wildcard_trust = True
        actions = set()
        for pol_name in iam.list_role_policies(RoleName=name).get("PolicyNames", []):
            doc = iam.get_role_policy(RoleName=name, PolicyName=pol_name)["PolicyDocument"]
            actions |= _collect_actions_from_statements(doc.get("Statement", []))
        actions |= _collect_attached_policy_actions(
            iam, iam.list_attached_role_policies(RoleName=name).get("AttachedPolicies", []))
        escalation, has_admin = _compute_escalation(actions)
        out.append(asset(
            role["Arn"], "aws_iam_role",
            {"identity": {
                "kind": "role",
                "policies": {
                    "has_inline_policies": has_inline,
                    "has_admin_access": has_admin,
                },
                "trust_policy": {"has_wildcard_principal": has_wildcard_trust},
                "escalation": escalation,
            }}))
    return out


ESCALATION_ACTIONS = {
    "attach_user_policy_self": {"iam:AttachUserPolicy"},
    "attach_role_policy": {"iam:AttachRolePolicy"},
    "attach_group_policy": {"iam:AttachGroupPolicy"},
    "put_user_policy_self": {"iam:PutUserPolicy"},
    "put_role_policy": {"iam:PutRolePolicy"},
    "put_group_policy": {"iam:PutGroupPolicy"},
    "add_user_to_group": {"iam:AddUserToGroup"},
    "create_policy_version": {"iam:CreatePolicyVersion"},
    "set_default_policy_version": {"iam:SetDefaultPolicyVersion"},
    "create_access_key": {"iam:CreateAccessKey"},
    "create_login_profile": {"iam:CreateLoginProfile"},
    "update_login_profile": {"iam:UpdateLoginProfile"},
    "assume_role": {"sts:AssumeRole"},
}

COMPOUND_ESCALATION_ACTIONS = {
    "passrole_createfunction": {
        "required": [{"iam:PassRole"}, {"lambda:CreateFunction"}],
        "invocation": {"lambda:InvokeFunction", "lambda:CreateFunctionUrlConfig"},
    },
}


def _collect_actions_from_statements(statements):
    """Extract Allow actions from a list of policy statements."""
    actions = set()
    for st in statements:
        if st.get("Effect") != "Allow":
            continue
        acts = st.get("Action", [])
        if isinstance(acts, str):
            acts = [acts]
        actions.update(acts)
    return actions


def _collect_attached_policy_actions(iam, attached_policies):
    """Extract Allow actions from attached managed policies."""
    actions = set()
    for att in attached_policies:
        try:
            arn = att["PolicyArn"]
            ver = iam.get_policy(PolicyArn=arn)["Policy"]["DefaultVersionId"]
            doc = iam.get_policy_version(PolicyArn=arn, VersionId=ver)["PolicyVersion"]["Document"]
            actions |= _collect_actions_from_statements(doc.get("Statement", []))
        except ClientError:
            pass
    return actions


def _compute_escalation(actions):
    """Compute escalation booleans from a set of IAM actions."""
    def _has_action(required):
        if "*" in actions:
            return True
        for act in required:
            if act in actions:
                return True
            svc = act.split(":")[0] + ":*"
            if svc in actions:
                return True
        return False

    escalation = {}
    for key, required_actions in ESCALATION_ACTIONS.items():
        escalation[key] = {"present": _has_action(required_actions)}

    for key, spec in COMPOUND_ESCALATION_ACTIONS.items():
        all_required = all(_has_action(grp) for grp in spec["required"])
        has_invoke = _has_action(spec["invocation"])
        escalation[key] = {"present": all_required and has_invoke}

    has_admin = "*" in actions or "iam:*" in actions
    return escalation, has_admin


def _policy_grants(iam, user_name):
    """Transcribe policy shape as flat escalation booleans."""
    actions = set()
    for pol_name in iam.list_user_policies(UserName=user_name).get("PolicyNames", []):
        doc = iam.get_user_policy(UserName=user_name, PolicyName=pol_name)["PolicyDocument"]
        actions |= _collect_actions_from_statements(doc.get("Statement", []))
    actions |= _collect_attached_policy_actions(
        iam, iam.list_attached_user_policies(UserName=user_name).get("AttachedPolicies", []))
    for grp in iam.list_groups_for_user(UserName=user_name).get("Groups", []):
        gname = grp["GroupName"]
        for pol_name in iam.list_group_policies(GroupName=gname).get("PolicyNames", []):
            doc = iam.get_group_policy(GroupName=gname, PolicyName=pol_name)["PolicyDocument"]
            actions |= _collect_actions_from_statements(doc.get("Statement", []))
        actions |= _collect_attached_policy_actions(
            iam, iam.list_attached_group_policies(GroupName=gname).get("AttachedPolicies", []))

    escalation, has_admin = _compute_escalation(actions)
    return escalation, has_admin, actions


QUARANTINE_POLICY_PREFIX = "arn:aws:iam::aws:policy/AWSCompromisedKeyQuarantine"


def _credential_report(iam):
    """The IAM credential report as {user name: row}. Generation is asynchronous."""
    for _ in range(30):
        if iam.generate_credential_report().get("State") == "COMPLETE":
            break
        time.sleep(1)
    text = iam.get_credential_report()["Content"]
    if isinstance(text, bytes):
        text = text.decode("utf-8")
    return {row["user"]: row for row in csv.DictReader(io.StringIO(text))}


def _parse_time(value):
    """A credential-report timestamp, or None for N/A, no_information and the like."""
    try:
        return datetime.datetime.fromisoformat(value.replace("Z", "+00:00"))
    except (AttributeError, ValueError):
        return None


def _unused_days(row, now):
    """Days the least recently used active credential has gone unused (CIS 1.12).

    For each active credential (console password, access key 1 and 2): days since
    it was last used, or since it was created or rotated if it was never used.
    The user's value is the largest. No active credential gives 0: there is
    nothing to disable.
    """
    creds = []
    if row.get("password_enabled") == "true":
        creds.append((row.get("password_last_used"), row.get("password_last_changed") or row.get("user_creation_time")))
    for n in ("1", "2"):
        if row.get(f"access_key_{n}_active") == "true":
            creds.append((row.get(f"access_key_{n}_last_used_date"), row.get(f"access_key_{n}_last_rotated")))
    days = 0
    for used, created in creds:
        since = _parse_time(used) or _parse_time(created) or _parse_time(row.get("user_creation_time"))
        if since:
            days = max(days, (now - since).days)
    return days


def map_iam_users(sess, account_id):
    iam = sess.client("iam")
    now = datetime.datetime.now(datetime.timezone.utc)
    try:
        report = _credential_report(iam)
    except ClientError as e:
        print(f"warn: credential report: {e}", file=sys.stderr)
        report = {}
    out = []
    for user in iam.list_users().get("Users", []):
        name = user["UserName"]
        has_inline = len(iam.list_user_policies(UserName=name).get("PolicyNames", [])) > 0
        escalation, has_admin, _ = _policy_grants(iam, name)
        attached = iam.list_attached_user_policies(UserName=name).get("AttachedPolicies", [])
        identity = {
            "kind": "user",
            "policies": {
                "has_inline_policies": has_inline,
                "has_admin_access": has_admin,
                # AWS attaches AWSCompromisedKeyQuarantine (or its V2/V3) when it finds
                # one of the user's access keys exposed in public code.
                "has_quarantine_policy": any(
                    p["PolicyArn"].startswith(QUARANTINE_POLICY_PREFIX) for p in attached),
            },
            "escalation": escalation,
        }
        if name in report:
            identity["credentials"] = {"unused_days": _unused_days(report[name], now)}
        out.append(asset(user["Arn"], "aws_iam_user", {"identity": identity}))
    return out


def map_iam_account(sess, account_id):
    """Root user facts from GetAccountSummary."""
    summary = sess.client("iam").get_account_summary()["SummaryMap"]
    return [asset(
        f"arn:aws:iam::{account_id}:root", "aws_iam_account",
        {"identity": {
            "kind": "account",
            "root": {"has_access_keys": summary.get("AccountAccessKeysPresent", 0) > 0},
        }})]


# Role paths AWS creates and manages: service-linked roles and IAM Identity Center roles.
AWS_MANAGED_ROLE_PATHS = ("/aws-service-role/", "/aws-reserved/")


def map_organization(sess, account_id):
    """The organization, when this is its management account.

    has_workload_principals is true when the management account has any IAM user,
    or any role outside the paths AWS manages. Break-glass roles count too: the
    collector can't tell them apart, so review a finding before acting on it.
    A member account can't see the management account's principals, and an
    account outside an organization has none, so neither emits an asset.
    """
    try:
        org = sess.client("organizations").describe_organization()["Organization"]
    except ClientError as e:
        if e.response["Error"]["Code"] in ("AWSOrganizationsNotInUseException", "AccessDeniedException"):
            return []
        raise
    if org.get("MasterAccountId") != account_id:
        return []
    iam = sess.client("iam")
    users = iam.list_users().get("Users", [])
    roles = [r for r in iam.list_roles().get("Roles", [])
             if not r.get("Path", "/").startswith(AWS_MANAGED_ROLE_PATHS)]
    return [asset(
        org["Arn"], "aws_organization",
        {"identity": {
            "kind": "organization",
            "management_account": {"has_workload_principals": bool(users or roles)},
        }})]


COLLECTORS = [map_password_policy, map_s3, map_security_groups, map_iam_roles, map_iam_users,
              map_iam_account, map_organization]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--region", default=os.environ.get("AWS_DEFAULT_REGION", "us-east-1"))
    ap.add_argument("--profile")
    ap.add_argument("--out", default="./observations")
    args = ap.parse_args()

    sess = boto3.Session(profile_name=args.profile, region_name=args.region)
    account_id = sess.client("sts").get_caller_identity()["Account"]

    assets = []
    for fn in COLLECTORS:
        try:
            assets += fn(sess, account_id)
        except Exception as e:
            print(f"warn: {fn.__name__}: {e}", file=sys.stderr)

    ts = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H%M%SZ")
    snapshot = {
        "schema_version": "obs.v0.1",
        "source": "deployed",
        "generated_by": {"source_type": "aws.boto3"},
        "captured_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "assets": assets,
    }
    os.makedirs(args.out, exist_ok=True)
    path = os.path.join(args.out, f"{ts}.json")
    with open(path, "w") as f:
        json.dump(snapshot, f, indent=2)
    print(f"wrote {len(assets)} assets -> {path}")
    print("next: ./stave lint --observations", args.out)


if __name__ == "__main__":
    main()
