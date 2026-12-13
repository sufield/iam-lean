# Extractor examples

Working examples for the extractors in `Stave/Extract/`. Each example is a
folder of input files. `transform` reads the folder, runs every extractor
that recognises a file, and writes `obs.v0.1` snapshots that `stave apply`
evaluates. Every example has a `vulnerable/` folder, where the listed controls
must fire, and a `safe/` folder, where they must not.

| Example | Extractor | Input files | Controls that fire on `vulnerable/` |
|---|---|---|---|
| `s3/` | `S3.lean` | `s3_buckets.json`, `s3-public-access-<bucket>.json`, `s3-encryption-<bucket>.json` | `CTL.S3.CONTROLS.001`, `CTL.S3.ENCRYPT.001`, the four `CTL.S3.PAB.*` |
| `supply-chain/` | `SupplyChain.lean` | `iam_roles.json`, `role-attached-<role>.json` | `CTL.IAM.TRUST.OIDC.001`–`003` |
| `cross-env/` | `CrossEnv.lean` | `iam_roles.json`, `account-environments.json` | `CTL.IAM.CROSS.ENV.PATH.001` |
| `escalation/` | `Escalation.lean` | `iam_users.json`, a `get-user-policy` response | `CTL.IAM.ESCALATE.CREATEPOLICYVERSION.001` |
| `escalation-notaction/` | `Escalation.lean`, `IAM.lean` | `iam_users.json`, `user-policy-<user>-<policy>.json` | `CTL.IAM.ESCALATE.CREATEPOLICYVERSION.001` |
| `exfiltration/` | `Exfiltration.lean` | `exfiltration-paths.json` | `CTL.EXPOSURE.EXFIL.001`, `002` |
| `reachability/` | `Reachability.lean` | `reachability-graph.json` | `CTL.EXPOSURE.ANON.001`, `003`, `004` |
| `leaked-keys/` | `LeakedKeys.lean`, `IAM.lean` | `iam_account_summary.json`, `iam_credential_report.json`, `organization.json`, `iam_users.json`, `user-attached-<user>.json` | `CTL.IAM.POLICY.QUARANTINE.001`, `CTL.IAM.CRED.UNUSED45.001`, `CTL.IAM.ROOT.ACCESSKEY.001`, `CTL.IAM.ORG.MGMT.PRINCIPALS.001`, and the `management_account_root_key` chain |

Most files are raw `aws` CLI responses, named as `transform` expects. Three
are not, because AWS has no API that returns them:

- `account-environments.json` maps account IDs to `production`, `staging` or
  `development`. Build it from Organizations tags, SSM parameters or a config file.
- `exfiltration-paths.json` lists tagged assets and the compute that reads them,
  with each instance's route table.
- `reachability-graph.json` is the access graph: nodes, edges, and the nodes that
  enforce authentication or inspection.

Their shapes are documented in `Stave/Extract/Analysis.lean`.

What makes each pair differ:

- **s3:** Block Public Access off and no default encryption, versus both on.
- **supply-chain:** GitHub OIDC trust with `sub` = `*` and `AdministratorAccess`, versus a
  `sub` pinned to one repo and branch with read-only access.
- **cross-env:** the production role trusts the development account, versus only its own.
- **escalation:** an inline policy allowing `iam:CreatePolicyVersion`, versus read-only S3.
- **exfiltration:** an instance that reads a PHI bucket and routes `0.0.0.0/0` to an
  internet gateway, versus local routes only.
- **reachability:** anonymous → API Gateway → Lambda → PHI bucket, versus no edge from
  the anonymous node.
- **escalation-notaction:** `NotAction: s3:*` on every resource allows every action but S3, so it
  grants `iam:CreatePolicyVersion`. The safe case, `NotAction: iam:*`, excludes it.
- **leaked-keys:** a user with `AWSCompromisedKeyQuarantineV3` attached and a key unused
  for 122 days, a root access key, and the captured account is the organization's
  management account; versus a recently used key, no root key, and a member account.
  The files are the raw responses of `get-account-summary`, `get-credential-report`
  (its `Content` is the base64 CSV), `describe-organization`, `list-users` and
  `list-attached-user-policies`.

## Run

```bash
docker build -f .devcontainer/lean.Dockerfile -t iam-lean:latest .
examples/extractors/run.sh                 # all examples
examples/extractors/run.sh reachability    # one example
```

`run.sh` finds `stave` on `PATH`, or at `../zepho/stave/stave`; set `STAVE=` to
override. It prints `PASS` or `FAIL` per example and exits non-zero on any
failure. When a safe folder contains nothing to report, `transform` prints
`No assets extracted` and exits 1; the runner counts that as a pass.

## Run one example by hand

```bash
lake build transform
.lake/build/bin/transform examples/extractors/reachability/vulnerable /tmp/obs --account-id 111111111111
stave apply --observations /tmp/obs --include-atomic --eval-time 2026-01-02T00:00:00Z
```
