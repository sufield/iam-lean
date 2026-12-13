# Collectors

`aws_minimal_collector.py` turns a live AWS account into a Stave observation
snapshot (`obs.v0.1`) using boto3 and read-only API calls. It lives here, not
in the Stave repo: Stave itself stays air-gapped and only reads the snapshot.

```sh
pip install boto3
python3 collectors/aws_minimal_collector.py --region us-east-1 --out ./observations
stave lint  --observations ./observations
stave apply --observations ./observations --format json
```

Users of the zepho monorepo (`aws-lab/experiments`, `ctf/threeway`,
`ctf/nccgroup`) find it through `IAM_LEAN_ROOT`, which defaults to the
sibling checkout `../iam-lean`.

Known gaps:
- IAM: inline-policy conditions are not emitted, so
  `CTL.IAM.ESCALATE.PUTUSERPOLICY.NOCONDITION.001` is indeterminate.
- S3: `read_via_identity` and `list_via_identity` need analysis of every IAM
  principal and are left out (indeterminate), not guessed.
- Security groups: `ssh_from_cidr_only` and `ssh_from_internal_cidr` are not
  emitted.

Added 2026-12-13, for the leaked-key controls (AWS Security Digest #275):
- `identity.policies.has_quarantine_policy` on each user: an
  `AWSCompromisedKeyQuarantine` policy (any version) is attached
  (`CTL.IAM.POLICY.QUARANTINE.001`).
- `identity.credentials.unused_days` on each user, from the IAM credential
  report: days the least recently used active password or access key has gone
  unused (`CTL.IAM.CRED.UNUSED45.001`).
- An `aws_iam_account` asset with `identity.root.has_access_keys`, from
  `GetAccountSummary` (`CTL.IAM.ROOT.ACCESSKEY.001`).
- An `aws_organization` asset when the account is the organization's management
  account, with `identity.management_account.has_workload_principals`: any IAM
  user, or any role outside the paths AWS manages
  (`CTL.IAM.ORG.MGMT.PRINCIPALS.001`). Break-glass roles count too, so review
  the finding. Together with the root key it fires the
  `management_account_root_key` chain.

The new calls need `iam:GenerateCredentialReport`, `iam:GetCredentialReport`,
`iam:GetAccountSummary` and `organizations:DescribeOrganization`, all read-only.

Fixed 2026-12-11: the security-group ingress fields are set only for sources
open to the internet (0.0.0.0/0, ::/0); S3 now emits Block Public Access,
default encryption, and public access computed from both bucket ACLs and the
bucket policy, with IgnorePublicAcls and RestrictPublicBuckets applied.
