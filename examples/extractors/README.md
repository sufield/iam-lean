# Extractor examples

Working examples for the extractors in `Stave/Extract/`. Each one takes a
raw input, runs the Lean extractor, writes an `obs.v0.1` snapshot and
evaluates it with `stave apply`. Every example has a vulnerable input,
where the listed controls must fire, and a safe input, where they must not.

| Example | Extractor | Input | Controls that fire on the vulnerable input |
|---|---|---|---|
| `transform/` | `transform` (S3, IAM, EC2, … by file name) | a folder of raw `aws` CLI responses | `CTL.S3.CONTROLS.001`, `CTL.S3.ENCRYPT.001`, the four `CTL.S3.PAB.*` |
| `supply-chain/` | `SupplyChain.lean` | `aws iam list-roles` items plus `AttachedPolicies` | `CTL.IAM.TRUST.OIDC.001`–`003` |
| `cross-env/` | `CrossEnv.lean` | account → environment map plus `list-roles` items | `CTL.IAM.CROSS.ENV.PATH.001` |
| `escalation/` | `Escalation.lean` | each principal's effective `Allow` actions | `CTL.IAM.ESCALATE.CREATEPOLICYVERSION.001` |
| `exfiltration/` | `Exfiltration.lean` | tagged assets plus compute readers with their route tables | `CTL.EXPOSURE.EXFIL.001`, `002` |
| `reachability/` | `Reachability.lean` | access graph: nodes, edges, auth and inspection boundaries | `CTL.EXPOSURE.ANON.001`, `003`, `004` |

What makes each pair differ:

- **transform:** Block Public Access off and no default encryption, versus both on.
- **supply-chain:** GitHub OIDC trust with `sub` = `*` and `AdministratorAccess`, versus a
  `sub` pinned to one repo and branch with read-only access.
- **cross-env:** the production role trusts the development account, versus only its own.
- **escalation:** a user with `iam:CreatePolicyVersion`, versus read-only S3.
- **exfiltration:** an instance that reads a PHI bucket and routes `0.0.0.0/0` to an
  internet gateway, versus local routes only.
- **reachability:** anonymous → API Gateway → Lambda → PHI bucket, versus no edge from
  the anonymous node.

## Run

```bash
docker build -f .devcontainer/lean.Dockerfile -t iam-lean:latest .
examples/extractors/run.sh                 # all examples
examples/extractors/run.sh reachability    # one example
```

`run.sh` finds `stave` on `PATH`, or at `../zepho/stave/stave`; set `STAVE=` to
override. It prints `PASS` or `FAIL` per example and exits non-zero on any
failure. When a safe input contains nothing to report, the extractor prints
`no assets extracted` and exits 1; the runner counts that as a pass.

## Run one step by hand

```bash
lake build extract
.lake/build/bin/extract reachability examples/extractors/reachability/vulnerable.json /tmp/obs
stave apply --observations /tmp/obs --include-atomic --eval-time 2026-01-02T00:00:00Z
```

`extract <kind> <input.json> <output-dir> [--now TIME]` runs one of
`supply-chain`, `cross-env`, `escalation`, `exfiltration` or `reachability`.
The input shapes are listed at the top of `ExtractCli/Main.lean`.
