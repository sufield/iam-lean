import Stave.Extract.SupplyChain
import Stave.Extract.CrossEnv
import Stave.Extract.Escalation
import Stave.Extract.Exfiltration
import Stave.Extract.Reachability

/-! extract — run one analysis extractor on a JSON input file and write one
obs.v0.1 snapshot.

Usage:
  extract <kind> <input.json> <output-dir> [--now YYYY-MM-DDTHH:MM:SSZ]

Kinds and input shapes (see examples/extractors/ for complete files):
  supply-chain  {"Roles": [<aws iam list-roles item + AttachedPolicies>]}
  cross-env     {"Environments": {"<account>": "production|staging|development"},
                 "Roles": [<aws iam list-roles item>]}
  escalation    {"Principals": [{"Arn", "Type": "user|role", "Actions": [...]}]}
  exfiltration  {"Assets": [<obs asset with properties.tags>],
                 "Readers": [{"ComputeArn", "RoleArn", "Reads": [<asset id>],
                              "Routes": [<ec2 route>], "HasWildcardWrite"}]}
  reachability  {"Nodes": [{"Id", "Type", "Classification"?}],
                 "Edges": [{"Source", "Target"}],
                 "Auth": {"<node id>": "cognito|lambda_authorizer|iam|mtls"},
                 "Inspection": {"<node id>": "waf|request_validation"}}

The snapshot file is named after its capture time (default
2026-01-01T12:00:00Z). Exit codes: 0 = wrote a snapshot, 1 = no assets,
2 = usage or input error. -/

open Lean (Json ToJson)
open Extract

private def str (j : Json) (k : String) : String := (getOptStr j k).getD ""

private def strList (j : Json) (k : String) : List String :=
  (getArr j k).filterMap fun v => match v with | .str s => some s | _ => none

private def objPairs (j : Json) : List (String × String) :=
  match j with
  | .obj m => m.toArray.toList.filterMap fun (k, v) =>
      match v with | .str s => some (k, s) | _ => none
  | _ => []

def supplyChain (input : Json) : Except String (List ObsAsset) :=
  .ok (transformSupplyChain (getArr input "Roles"))

def crossEnv (input : Json) : Except String (List ObsAsset) := do
  let env ← (objPairs (getObj input "Environments")).mapM fun (acct, e) =>
    match e with
    | "production" => .ok (acct, CrossEnv.EnvClass.production)
    | "staging" => .ok (acct, .staging)
    | "development" => .ok (acct, .development)
    | other => .error s!"unknown environment '{other}' for account {acct}"
  .ok (CrossEnv.analyzeCrossEnv env (getArr input "Roles"))

def escalation (input : Json) : Except String (List ObsAsset) :=
  .ok (Escalation.transformEscalation ((getArr input "Principals").map fun p =>
    { arn := str p "Arn", principalType := str p "Type",
      effectiveActions := strList p "Actions", adminRoleArns := [] }))

def exfiltration (input : Json) : Except String (List ObsAsset) :=
  let sensitive := Exfiltration.identifySensitive (getArr input "Assets")
  let paths := (getArr input "Readers").flatMap fun r =>
    let reads := strList r "Reads"
    let reader : Exfiltration.ComputeReader :=
      { computeArn := str r "ComputeArn", roleArn := str r "RoleArn",
        egress := Exfiltration.classifyEgress (getArr r "Routes"),
        hasWildcardWrite := (getOptBool r "HasWildcardWrite").getD false }
    sensitive.filter (reads.contains ·.arn) |>.map fun res => { resource := res, reader }
  .ok (Exfiltration.transformExfiltration paths)

open Reachability in
def reachability (input : Json) : Except String (List ObsAsset) := do
  let nodes ← (getArr input "Nodes").mapM fun n => do
    let t ← match str n "Type" with
      | "anonymous" => .ok NodeType.anonymous
      | "entry_point" => .ok .entryPoint
      | "compute" => .ok .compute
      | "identity" => .ok .identity
      | "storage" => .ok .storage
      | "network" => .ok .network
      | other => .error s!"unknown node type '{other}'"
    .ok ({ nodeId := str n "Id", nodeType := t,
           dataClassification := getOptStr n "Classification" } : GraphNode)
  let edges := (getArr input "Edges").map fun e =>
    ({ source := str e "Source", target := str e "Target" } : GraphEdge)
  let auth ← (objPairs (getObj input "Auth")).mapM fun (id, b) =>
    match b with
    | "cognito" => .ok (id, AuthBoundary.cognito)
    | "lambda_authorizer" => .ok (id, .lambdaAuthorizer)
    | "iam" => .ok (id, .iam)
    | "mtls" => .ok (id, .mtls)
    | other => .error s!"unknown auth boundary '{other}'"
  let insp ← (objPairs (getObj input "Inspection")).mapM fun (id, b) =>
    match b with
    | "waf" => .ok (id, InspectionBoundary.waf)
    | "request_validation" => .ok (id, .requestValidation)
    | other => .error s!"unknown inspection boundary '{other}'"
  let paths := (bfsFromAnonymous nodes edges).map (annotateBoundaries · auth insp)
  .ok (transformReachability paths)

def run (kind : String) (input : Json) : Except String (List ObsAsset) :=
  match kind with
  | "supply-chain" => supplyChain input
  | "cross-env" => crossEnv input
  | "escalation" => escalation input
  | "exfiltration" => exfiltration input
  | "reachability" => reachability input
  | other => .error s!"unknown kind '{other}' (supply-chain, cross-env, escalation, exfiltration, reachability)"

def main (args : List String) : IO UInt32 := do
  let positional := args.filter (!·.startsWith "--")
  let now := match args.dropWhile (· != "--now") with
    | _ :: v :: _ => v
    | _ => "2026-01-01T12:00:00Z"
  match positional with
  | [kind, inPath, outDir] =>
    let raw ← IO.FS.readFile inPath
    let input ← match Json.parse raw with
      | .ok j => pure j
      | .error e => IO.eprintln s!"extract: {inPath}: {e}"; return 2
    match run kind input with
    | .error e => IO.eprintln s!"extract: {e}"; return 2
    | .ok [] => IO.eprintln "extract: no assets extracted"; return 1
    | .ok assets =>
      let snap := Json.mkObj [
        ("schema_version", .str "obs.v0.1"),
        ("source", .str "deployed"),
        ("generated_by", Json.mkObj [("source_type", .str s!"iam-lean.extract.{kind}")]),
        ("captured_at", .str now),
        ("assets", Json.arr (assets.map ToJson.toJson).toArray)]
      IO.FS.createDirAll outDir
      let file := outDir ++ "/" ++ (now.replace ":" "") ++ ".json"
      IO.FS.writeFile file (snap.pretty ++ "\n")
      IO.println s!"wrote {assets.length} asset(s) to {file}"
      return 0
  | _ =>
    IO.eprintln "Usage: extract <kind> <input.json> <output-dir> [--now YYYY-MM-DDTHH:MM:SSZ]"
    return 2
