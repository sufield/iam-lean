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

Known gaps (from the 2026-12-11 audit; behavior is unchanged by the move):
- Security groups: `high_risk_ports_unrestricted` and `broad_cidr_non_http`
  are set for any source range, so SSH from `10.0.0.0/8` is reported as open.
- S3: Block Public Access and default encryption are read but not emitted,
  and bucket ACLs are never read, so the S3 public controls are indeterminate.
