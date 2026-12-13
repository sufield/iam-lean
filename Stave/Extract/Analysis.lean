import Stave.Extract.SupplyChain
import Stave.Extract.CrossEnv
import Stave.Extract.Exfiltration
import Stave.Extract.Reachability

/-! Inputs for the analysis extractors that `transform` runs after reading a
capture directory.

- Supply chain: `iam_roles.json` (aws iam list-roles), each role joined with
  its `role-attached-<RoleName>.json` (list-attached-role-policies).
- Cross-environment: `iam_roles.json` plus `account-environments.json`,
  `{"<account id>": "production" | "staging" | "development"}`. AWS has no
  environment flag, so this file is supplied by the user (from Organizations
  tags, SSM parameters or a config file).
- Exfiltration: `exfiltration-paths.json`,
  `{"Assets": [<asset with properties.tags>],
    "Readers": [{"ComputeArn", "RoleArn", "Reads": [<asset id>],
                 "Routes": [<ec2 route>], "HasWildcardWrite"}]}`.
- Reachability: `reachability-graph.json`,
  `{"Nodes": [{"Id", "Type", "Classification"?}], "Edges": [{"Source", "Target"}],
    "Auth": {"<node id>": "cognito|lambda_authorizer|iam|mtls"},
    "Inspection": {"<node id>": "waf|request_validation"}}`. -/

open Lean (Json)

namespace Extract.Analysis

def analysisFiles : List String :=
  ["account-environments.json", "exfiltration-paths.json", "reachability-graph.json"]

private def str (j : Json) (k : String) : String := (getOptStr j k).getD ""

private def strList (j : Json) (k : String) : List String :=
  (getArr j k).filterMap fun v => match v with | .str s => some s | _ => none

private def objPairs (j : Json) : List (String × String) :=
  match j with
  | .obj m => m.toArray.toList.filterMap fun (k, v) =>
      match v with | .str s => some (k, s) | _ => none
  | _ => []

/-- The `Roles` of every list-roles response, each with the `AttachedPolicies`
    of its `role-attached-<RoleName>.json` response when one was captured. -/
def rolesWithAttached (roleLists : List Json) (attached : List (String × Json)) : List Json :=
  roleLists.flatMap fun raw => (getArr raw "Roles").map fun role =>
    match attached.find? (·.1 == str role "RoleName") with
    | some (_, a) => match role with
      | .obj _ => role.setObjVal! "AttachedPolicies" (Json.arr (getArr a "AttachedPolicies").toArray)
      | _ => role
    | none => role

def crossEnv (envFile : Json) (roles : List Json) : Except String (List ObsAsset) := do
  let env ← (objPairs envFile).mapM fun (acct, e) =>
    match e with
    | "production" => .ok (acct, CrossEnv.EnvClass.production)
    | "staging" => .ok (acct, .staging)
    | "development" => .ok (acct, .development)
    | other => .error s!"account-environments.json: unknown environment '{other}' for {acct}"
  .ok (CrossEnv.analyzeCrossEnv env roles)

def exfiltration (input : Json) : List ObsAsset :=
  let sensitive := Exfiltration.identifySensitive (getArr input "Assets")
  let paths := (getArr input "Readers").flatMap fun r =>
    let reads := strList r "Reads"
    let reader : Exfiltration.ComputeReader :=
      { computeArn := str r "ComputeArn", roleArn := str r "RoleArn",
        egress := Exfiltration.classifyEgress (getArr r "Routes"),
        hasWildcardWrite := (getOptBool r "HasWildcardWrite").getD false }
    sensitive.filter (reads.contains ·.arn) |>.map fun res => { resource := res, reader }
  Exfiltration.transformExfiltration paths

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
      | other => .error s!"reachability-graph.json: unknown node type '{other}'"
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
    | other => .error s!"reachability-graph.json: unknown auth boundary '{other}'"
  let insp ← (objPairs (getObj input "Inspection")).mapM fun (id, b) =>
    match b with
    | "waf" => .ok (id, InspectionBoundary.waf)
    | "request_validation" => .ok (id, .requestValidation)
    | other => .error s!"reachability-graph.json: unknown inspection boundary '{other}'"
  let paths := (bfsFromAnonymous nodes edges).map (annotateBoundaries · auth insp)
  .ok (transformReachability paths)

end Extract.Analysis
