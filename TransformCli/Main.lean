import Stave.Extract.S3
import Stave.Extract.S3Access
import Stave.Extract.SNS
import Stave.Extract.Cognito
import Stave.Extract.IAM
import Stave.Extract.EC2
import Stave.Extract.KMS
import Stave.Extract.CloudTrail
import Stave.Extract.RDS
import Stave.Extract.VPC
import Stave.Extract.Misc
import Stave.Extract.Escalation
import Stave.Extract.Platform
import Stave.Extract.Analysis
import Stave.Extract.LeakedKeys

/-! transform — convert a directory of raw AWS CLI JSON into obs.v0.1 snapshots.

Usage:
  transform <input-dir> <output-dir> [--account-id ID] [--region REGION] [--now TIME]

Reads every .json file in <input-dir>, routes each to the appropriate
extractor by filename pattern, merges enrichment assets by ID, and writes
two obs.v0.1 snapshots (one hour apart) to <output-dir>. A file whose name
isn't recognized is routed by its content when the response names its entity
(`get-role`, `get-user`, `get-*-policy`, `opensearch describe-domain`,
`cognito-idp describe-user-pool`,
`cognito-identity describe-identity-pool` and `get-identity-pool-roles`).
Responses that need another file are joined after merging: bucket policies
and ACLs with the bucket's public access block, trail statuses with their
trail, snapshot permissions with their snapshot.

A per-bucket S3 file holding `{"Error": {"Code": "AccessDenied"}}` records a
denied call: the setting is unknown, so the bucket gets `safety_provable:
false` (`{}` means the setting doesn't exist).

--region REGION (default us-east-1) is used for ARNs the responses don't carry
(EBS snapshots).

--now TIME sets the capture time of the first snapshot (YYYY-MM-DDTHH:MM:SSZ,
default 2026-01-01T12:00:00Z); the second is one hour later. Each file is
named after its capture time (2026-01-01T120000Z.json), so snapshots taken
with different --now values can be merged into one directory. Time-dependent
facts, such as access-key age, are measured against TIME. Unknown options are
rejected.

Exit codes: 0 = wrote observations, 1 = no assets extracted, 2 = usage error -/

open Lean (Json ToJson)

/-- Get all key-value pairs from a JSON object via the public API. -/
private def jsonObjPairs (j : Json) : List (String × Json) :=
  match j with
  | .obj m => m.toArray.toList
  | _ => []

/-- Look up a key in a JSON object. -/
private def jsonObjGet (j : Json) (key : String) : Option Json :=
  match j.getObjValAs? Json key with
  | .ok v => some v
  | .error _ => none

/-- Deep-merge two JSON objects: when both sides have the same key and both
    values are objects, recurse; otherwise right wins. -/
partial def jsonDeepMerge (a b : Json) : Json :=
  match a, b with
  | .obj _, .obj _ =>
    let aPairs := jsonObjPairs a
    let bPairs := jsonObjPairs b
    let allKeys := (aPairs.map (·.1) ++ bPairs.map (·.1)).eraseDups
    let pairs := allKeys.map fun k =>
      let va := (jsonObjGet a k).getD Json.null
      let vb := (jsonObjGet b k).getD Json.null
      (k, match va, vb with
        | .obj _, .obj _ => jsonDeepMerge va vb
        | _, .null => va
        | _, _ => vb)
    Json.mkObj pairs
  | _, _ => b

/-- Merge an asset into an accumulator list. If an asset with the same
    id+type exists, deep-merge properties; otherwise append. -/
def mergeOne (acc : List ObsAsset) (a : ObsAsset) : List ObsAsset :=
  let key := a.id ++ ":" ++ a.assetType
  if acc.any (fun x => x.id ++ ":" ++ x.assetType == key) then
    acc.map fun x =>
      if x.id ++ ":" ++ x.assetType == key then
        { x with properties := jsonDeepMerge x.properties a.properties }
      else x
  else
    acc ++ [a]

def mergeAssets (assets : List ObsAsset) : List ObsAsset :=
  assets.foldl mergeOne []

/-- Strip a prefix and the .json suffix from a filename to get the entity name. -/
private def entityFromFilename (filename pfx : String) : String :=
  let s := (filename.drop pfx.length).toString
  if s.endsWith ".json" then
    String.ofList (s.toList.take (s.length - 5))
  else s

/-- Per-bucket S3 capture file prefixes (`<prefix><bucket>.json`). -/
def s3Prefixes : List String :=
  ["s3-public-access-", "s3-policy-", "s3-acl-", "s3-encryption-", "s3-versioning-",
   "s3-tags-", "s3-logging-", "s3-ownership-", "s3-lifecycle-", "s3-object-lock-",
   "s3-website-", "s3-cors-"]

/-- Capture times written into the two output snapshots (one hour apart, for
    duration-based controls). Access-key age is measured against the first. -/
def defaultNow : String := "2026-01-01T12:00:00Z"

/-- Proleptic Gregorian date for a day count since 1970-01-01 (Hinnant's
    civil_from_days); the inverse of `daysFromCivil`. -/
def civilFromDays (z : Int) : Int × Int × Int :=
  let z := z + 719468
  let era := (if z ≥ 0 then z else z - 146096) / 146097
  let doe := z - era * 146097
  let yoe := (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365
  let y := yoe + era * 400
  let doy := doe - (365 * yoe + yoe / 4 - yoe / 100)
  let mp := (5 * doy + 2) / 153
  let d := doy - (153 * mp + 2) / 5 + 1
  let m := if mp < 10 then mp + 3 else mp - 9
  (if m ≤ 2 then y + 1 else y, m, d)

private def pad2 (n : Int) : String := if n < 10 then s!"0{n}" else s!"{n}"

/-- Parse `YYYY-MM-DDTHH:MM:SSZ` into seconds since the epoch. -/
def parseUtc? (ts : String) : Option Int :=
  if ts.length != 20 || !ts.endsWith "Z" || ts.toList[10]? != some 'T' then none
  else
    match isoDay? ts, ((ts.drop 11).take 8).toString.splitOn ":" with
    | some day, [h, mi, se] =>
      match h.toNat?, mi.toNat?, se.toNat? with
      | some h, some mi, some se =>
        if h < 24 && mi < 60 && se < 60 then
          some (day * 86400 + h * 3600 + mi * 60 + se)
        else none
      | _, _, _ => none
    | _, _ => none

/-- Format seconds since the epoch as `YYYY-MM-DDTHH:MM:SSZ`. -/
def formatUtc (secs : Int) : String :=
  let day := if secs ≥ 0 then secs / 86400 else (secs - 86399) / 86400
  let rem := secs - day * 86400
  let (y, m, d) := civilFromDays day
  s!"{y}-{pad2 m}-{pad2 d}T{pad2 (rem / 3600)}:{pad2 (rem % 3600 / 60)}:{pad2 (rem % 60)}Z"

/-- Route a response by its content when its file name isn't recognized.
    These AWS CLI responses name their entity inside the JSON:
    `get-role` ({"Role": …}), `get-user` ({"User": …}), `get-role-policy` /
    `get-user-policy` / `get-group-policy` (PolicyDocument + RoleName/UserName/
    GroupName), `get-policy-version` is not here (it has no policy name), and
    `opensearch describe-domain` ({"DomainStatus": …}). -/
def extractByContent (raw : Json) (accountId : String) : List ObsAsset :=
  let role := getObj raw "Role"
  let user := getObj raw "User"
  if role != .null && (getOptStr role "RoleName").isSome then
    transformIAMRoles (Json.mkObj [("Roles", Json.arr #[role])])
  else if user != .null && (getOptStr user "UserName").isSome then
    transformIAMUsers (Json.mkObj [("Users", Json.arr #[user])])
  else if getObj raw "PolicyDocument" != .null then
    (transformIAMInlinePolicy raw accountId).toList
  else if getObj raw "DomainStatus" != .null then
    (transformOpenSearchDomain raw).toList
  else if (getOptStr (getObj raw "UserPool") "Arn").isSome then
    (Cognito.transformUserPool raw).toList
  else if (getOptBool raw "AllowUnauthenticatedIdentities").isSome then
    (Cognito.transformIdentityPool raw accountId).toList
  else if (getOptStr raw "IdentityPoolId").isSome && getObj raw "Roles" != .null then
    (Cognito.transformIdentityPoolRoles raw accountId).toList
  else []

/-- Snapshot file name for a capture time: colons removed, `.json` added. -/
def snapshotFileName (ts : String) : String := (ts.replace ":" "") ++ ".json"

#guard formatUtc 0 == "1970-01-01T00:00:00Z"
#guard (parseUtc? "2026-01-01T12:00:00Z").map formatUtc == some "2026-01-01T12:00:00Z"
#guard (parseUtc? "2026-12-31T23:30:00Z").map (fun t => formatUtc (t + 3600)) == some "2027-01-01T00:30:00Z"
#guard (parseUtc? "2024-02-28T23:00:00Z").map (fun t => formatUtc (t + 3600)) == some "2024-02-29T00:00:00Z"
#guard parseUtc? "2026-01-01" == none
#guard parseUtc? "2026-13-01T00:00:00Z" == none
#guard snapshotFileName "2026-01-10T00:00:00Z" == "2026-01-10T000000Z.json"

/-- Route a filename to the appropriate extractor(s). Returns extracted assets. -/
def extractFile (filename : String) (raw : Json) (accountId : String) (now : String := defaultNow)
    (region : String := "us-east-1") : List ObsAsset :=
  -- S3
  if filename == "s3_buckets.json" then transformS3Buckets raw
  else if filename.startsWith "s3-encryption-" then
    (transformS3Encryption raw (entityFromFilename filename "s3-encryption-")).toList
  else if filename.startsWith "s3-public-access-" then
    (transformS3PublicAccessBlock raw (entityFromFilename filename "s3-public-access-")).toList
  else if filename.startsWith "s3-tags-" then
    (transformS3Tags raw (entityFromFilename filename "s3-tags-")).toList
  else if filename.startsWith "s3-versioning-" then
    (transformS3Versioning raw (entityFromFilename filename "s3-versioning-")).toList
  else if filename.startsWith "s3-logging-" then
    (transformS3Logging raw (entityFromFilename filename "s3-logging-")).toList
  else if filename.startsWith "s3-policy-" then
    (transformS3BucketPolicy raw (entityFromFilename filename "s3-policy-")).toList
  else if filename.startsWith "s3-object-lock-" then
    [S3Access.transformS3ObjectLock raw (entityFromFilename filename "s3-object-lock-")]
  else if filename.startsWith "s3-website-" then
    [S3Access.transformS3Website raw (entityFromFilename filename "s3-website-")]
  else if filename.startsWith "s3-cors-" then
    [S3Access.transformS3Cors raw (entityFromFilename filename "s3-cors-")]
  -- get-bucket-acl: access facts are derived after merging (they need the PAB)
  else if filename.startsWith "s3-acl-" then
    [awsAsset ("arn:aws:s3:::" ++ entityFromFilename filename "s3-acl-") "aws_s3_bucket" (Json.mkObj [])]
  -- get-trail-status: joined to its trail after merging (the response names no trail)
  -- (collected by `main`)
  else if filename.startsWith "s3-ownership-" then
    (transformS3Ownership raw (entityFromFilename filename "s3-ownership-")).toList
  else if filename.startsWith "s3-lifecycle-" then
    (transformS3Lifecycle raw (entityFromFilename filename "s3-lifecycle-")).toList
  -- IAM: alternate names for inline-policy lists (the response names no entity,
  -- so the file name must): iam-role-policies-<role>, iam_role_policies_<role>,
  -- iam-user-policies-<user>, iam_user_policies_<user>
  else if filename.startsWith "iam-role-policies-" || filename.startsWith "iam_role_policies_" then
    let pfx := if filename.startsWith "iam-role-policies-" then "iam-role-policies-" else "iam_role_policies_"
    (transformIAMRoleInline raw ("arn:aws:iam::" ++ accountId ++ ":role/" ++ entityFromFilename filename pfx)).toList
  else if filename.startsWith "iam-user-policies-" || filename.startsWith "iam_user_policies_" then
    let pfx := if filename.startsWith "iam-user-policies-" then "iam-user-policies-" else "iam_user_policies_"
    let userName := entityFromFilename filename pfx
    (transformIAMUserInline raw accountId ("arn:aws:iam::" ++ accountId ++ ":user/" ++ userName)).toList
  -- IAM
  else if filename == "iam_roles.json" then transformIAMRoles raw
  else if filename == "iam_users.json" then transformIAMUsers raw
  else if filename == "iam_groups.json" then transformIAMGroups raw
  else if filename == "iam_password_policy.json" then (transformIAMPasswordPolicy raw accountId).toList
  else if filename.startsWith "role-detail-" then
    let roleName := entityFromFilename filename "role-detail-"
    (transformIAMRoleAttachedPolicies raw ("arn:aws:iam::" ++ accountId ++ ":role/" ++ roleName)).toList
  else if filename.startsWith "role-attached-" then
    let roleName := entityFromFilename filename "role-attached-"
    (transformIAMRoleAttachedPolicies raw ("arn:aws:iam::" ++ accountId ++ ":role/" ++ roleName)).toList
  else if filename.startsWith "user-attached-" then
    let userName := entityFromFilename filename "user-attached-"
    (transformIAMUserAttachedPolicies raw ("arn:aws:iam::" ++ accountId ++ ":user/" ++ userName)).toList
  -- Alternate capture names: iam-attached-policies-<user>, iam-inline-policies-<user>,
  -- iam-attached-role-policies-<role>, iam-inline-role-policies-<role>
  else if filename.startsWith "iam-attached-role-policies-" then
    let roleName := entityFromFilename filename "iam-attached-role-policies-"
    (transformIAMRoleAttachedPolicies raw ("arn:aws:iam::" ++ accountId ++ ":role/" ++ roleName)).toList
  else if filename.startsWith "iam-inline-role-policies-" then
    let roleName := entityFromFilename filename "iam-inline-role-policies-"
    (transformIAMRoleInline raw ("arn:aws:iam::" ++ accountId ++ ":role/" ++ roleName)).toList
  else if filename.startsWith "iam-attached-policies-" then
    let userName := entityFromFilename filename "iam-attached-policies-"
    (transformIAMUserAttachedPolicies raw ("arn:aws:iam::" ++ accountId ++ ":user/" ++ userName)).toList
  else if filename.startsWith "iam-inline-policies-" then
    let userName := entityFromFilename filename "iam-inline-policies-"
    (transformIAMUserInline raw accountId ("arn:aws:iam::" ++ accountId ++ ":user/" ++ userName)).toList
  -- Access keys: list-access-keys per user (iam-access-keys-<user> or user-access-keys-<user>)
  else if filename.startsWith "iam-access-keys-" || filename.startsWith "user-access-keys-" then
    let pfx := if filename.startsWith "iam-access-keys-" then "iam-access-keys-" else "user-access-keys-"
    let userName := entityFromFilename filename pfx
    (transformIAMUserAccessKeys raw ("arn:aws:iam::" ++ accountId ++ ":user/" ++ userName) now).toList
  else if filename.startsWith "role-inline-" then
    let roleName := entityFromFilename filename "role-inline-"
    (transformIAMRoleInline raw ("arn:aws:iam::" ++ accountId ++ ":role/" ++ roleName)).toList
  else if filename.startsWith "group-inline-" then
    let groupName := entityFromFilename filename "group-inline-"
    (transformIAMGroupInline raw accountId ("arn:aws:iam::" ++ accountId ++ ":group/" ++ groupName)).toList
  else if filename.startsWith "user-inline-" then
    let userName := entityFromFilename filename "user-inline-"
    (transformIAMUserInline raw accountId ("arn:aws:iam::" ++ accountId ++ ":user/" ++ userName)).toList
  else if filename.startsWith "user-policy-" || filename.startsWith "group-policy-" || filename.startsWith "role-policy-" then
    (transformIAMInlinePolicy raw accountId).toList
  else if filename.startsWith "policy-versions-" then
    (transformPolicyVersionList raw accountId (entityFromFilename filename "policy-versions-")).toList
  else if filename.startsWith "policy-version-" then
    (transformPolicyVersion raw accountId (entityFromFilename filename "policy-version-")).toList
  else if filename.startsWith "policy-doc-" then
    let policyName := entityFromFilename filename "policy-doc-"
    (transformManagedPolicyDoc raw accountId policyName).toList
  -- EC2
  else if filename == "ec2_volumes.json" || filename == "ebs_volumes.json" then
    transformEC2Volumes raw accountId ++ transformInstanceEbsEncryption raw accountId
  -- SNS: get-topic-attributes (sns-attributes-<topic>.json)
  -- Cognito: describe-user-pool (cognito-pool-<id>.json)
  else if filename.startsWith "cognito-pool-" then
    (Cognito.transformUserPool raw).toList
  else if filename.startsWith "sns-attributes-" then
    (SNS.transformSNSTopicAttributes raw accountId).toList
  else if filename == "ec2_instances.json" then transformEC2Instances raw accountId ++ transformInstanceExtras raw accountId
  else if filename == "ec2_security_groups.json" then transformEC2SecurityGroups raw
  else if filename.startsWith "sg-rules-" then
    let sgId := entityFromFilename filename "sg-rules-"
    let sgArn := "arn:aws:ec2:" ++ region ++ ":" ++ accountId ++ ":security-group/" ++ sgId
    (transformEC2SGRules raw sgArn).toList
  -- KMS
  else if filename == "kms_keys.json" then transformKMSKeys raw
  else if filename.startsWith "kms-rotation-" then
    let keyId := entityFromFilename filename "kms-rotation-"
    (transformKMSKeyRotation raw ("arn:aws:kms:" ++ region ++ ":" ++ accountId ++ ":key/" ++ keyId)).toList
  else if filename.startsWith "kms-key-" then
    let keyId := entityFromFilename filename "kms-key-"
    let keyArn := "arn:aws:kms:" ++ region ++ ":" ++ accountId ++ ":key/" ++ keyId
    -- kms-key-* can be describe-key (KeyMetadata) or get-key-policy (Policy)
    let describeAssets := (transformKMSDescribeKey raw).toList
    let policyAssets := (transformKMSKeyPolicy raw keyArn).toList
    describeAssets ++ policyAssets
  -- CloudTrail
  else if filename == "cloudtrail_trails.json" then transformCloudTrailTrails raw
  -- RDS
  else if filename == "rds_instances.json" then transformRDSInstances raw accountId
  else if filename.startsWith "rds-instance-" then transformRDSInstances raw accountId
  -- VPC
  else if filename == "vpc_flow_logs.json" then transformVPCFlowLogs raw accountId region
  else if filename.startsWith "flow-logs-" then transformVPCFlowLogs raw accountId region
  else if filename == "ec2_vpcs.json" then transformVPCs raw accountId region
  else if filename == "ec2_subnets.json" then transformSubnets raw
  else if filename.startsWith "ec2-user-data-" then (transformEC2UserData raw accountId region).toList
  -- ECR, EKS, Classic ELB, Neptune
  else if filename == "ecr_repositories.json" then transformECRRepositories raw
  else if filename.startsWith "ecr-policy-" then
    [transformECRPolicy raw (entityFromFilename filename "ecr-policy-") accountId region]
  else if filename.startsWith "eks-cluster-" then (transformEKSCluster raw).toList
  else if filename == "elb_load_balancers.json" then transformClassicELBs raw accountId region
  else if filename.startsWith "elb-attributes-" then
    (transformClassicELBAttributes raw (entityFromFilename filename "elb-attributes-") accountId region).toList
  else if filename == "neptune_clusters.json" then transformNeptuneClusters raw
  -- CloudFormation
  else if filename == "cfn_stacks.json" then transformCloudFormationStacks raw
  -- CloudWatch / Config / Lambda / OpenSearch
  else if filename == "cloudwatch_alarms.json" then transformCloudWatchAlarms raw
  else if filename == "config_recorders.json" then transformConfigRecorders raw accountId
  else if filename.startsWith "es_domain_" then (transformOpenSearchDomain raw).toList ++ (transformSearchDomainExtras raw).toList
  else if filename == "lambda_functions.json" then transformLambdaFunctions raw ++ transformLambdaEnv raw ++ transformLambdaExtras raw
  else if filename.startsWith "lambda-concurrency-" then
    [transformLambdaConcurrency raw (entityFromFilename filename "lambda-concurrency-") accountId region]
  else if filename.startsWith "lambda-policy-" then
    [transformLambdaPolicy raw (entityFromFilename filename "lambda-policy-") accountId region]
  -- get-account-summary and get-credential-report, by name or by content
  else if filename == "iam_account_summary.json" || getObj raw "SummaryMap" != .null then
    (transformAccountSummary raw accountId).toList
  else if filename == "iam_credential_report.json" || (getOptStr raw "ReportFormat").isSome then
    transformCredentialReport raw accountId now
  -- Unrecognized name: route by content (get-role, get-user, get-*-policy,
  -- describe-domain responses name their entity), otherwise skip
  else extractByContent raw accountId

/-- Build an obs.v0.1 snapshot JSON. -/
def buildSnapshot (assets : List ObsAsset) (capturedAt : String) : Json :=
  Json.mkObj [
    ("schema_version", .str "obs.v0.1"),
    ("source", .str "deployed"),
    ("generated_by", Json.mkObj [
      ("source_type", .str "aws.cli")
    ]),
    ("captured_at", .str capturedAt),
    ("assets", Json.arr (assets.map ToJson.toJson).toArray)
  ]

/-- Parse --flag value pairs from args. -/
def parseFlag (args : List String) (flag : String) (default : String) : String :=
  match args.dropWhile (· != flag) with
  | _ :: v :: _ => v
  | _ => default

def main (args : List String) : IO UInt32 := do
  let positional := args.filter (!·.startsWith "--")
  if positional.length < 2 then
    IO.eprintln "Usage: transform <input-dir> <output-dir> [--account-id ID] [--region REGION] [--now YYYY-MM-DDTHH:MM:SSZ]"
    IO.eprintln ""
    IO.eprintln "Converts raw AWS CLI JSON files to obs.v0.1 observations."
    IO.eprintln "Reads every .json file in <input-dir>, writes two snapshots to <output-dir>."
    return 2
  let inputDir := positional[0]!
  let outputDir := positional[1]!
  let accountId := parseFlag args "--account-id" "unknown"
  let region := parseFlag args "--region" "us-east-1"
  -- Reject unknown options instead of ignoring them.
  let known := ["--account-id", "--region", "--now"]
  match args.find? (fun a => a.startsWith "--" && !known.contains a) with
  | some bad =>
    IO.eprintln s!"Unknown option: {bad}"
    IO.eprintln "Usage: transform <input-dir> <output-dir> [--account-id ID] [--region REGION] [--now YYYY-MM-DDTHH:MM:SSZ]"
    return 2
  | none => pure ()
  let nowArg := parseFlag args "--now" defaultNow
  let nowSecs ← match parseUtc? nowArg with
    | some t => pure t
    | none =>
      IO.eprintln s!"Invalid --now value: {nowArg} (expected YYYY-MM-DDTHH:MM:SSZ, e.g. 2026-01-01T12:00:00Z)"
      return 2

  -- Read all .json files from input directory
  let entries ← System.FilePath.readDir inputDir
  let jsonFiles := entries.filter fun e => e.fileName.endsWith ".json"

  if jsonFiles.isEmpty then
    IO.eprintln s!"No .json files found in {inputDir}"
    return 2

  -- Extract assets from each file
  let mut allAssets : List ObsAsset := []
  let mut processed : Nat := 0
  let mut skipped : Nat := 0
  -- Responses joined after merging: bucket policies and ACLs (their access facts
  -- need the bucket's PAB) and trail statuses (the response names no trail).
  let mut bucketPolicies : List (String × Json) := []
  let mut bucketAcls : List (String × Json) := []
  let mut trailStatuses : List (String × Json) := []
  -- S3 configuration calls the capture recorded as AccessDenied: (file prefix, bucket)
  let mut deniedBuckets : List (String × String) := []
  -- EBS snapshots (describe-snapshots) and their createVolumePermission attributes
  let mut snapshotLists : List Json := []
  let mut snapshotPerms : List Json := []
  -- Whether describe-flow-logs was captured: then a VPC it doesn't list has none.
  let mut sawFlowLogs := false
  -- Raw lists for joining a role's facts onto what runs as it (Lambda, EC2).
  let mut lambdaLists : List Json := []
  let mut instanceLists : List Json := []
  let mut profileLists : List Json := []
  -- Inputs for the analysis extractors (see Stave/Extract/Analysis.lean).
  let mut roleLists : List Json := []
  let mut roleAttached : List (String × Json) := []
  let mut analysisInputs : List (String × Json) := []
  -- describe-organization and list-users, joined after the loop.
  let mut orgs : List Json := []
  let mut userLists : List Json := []

  for entry in jsonFiles do
    let content ← IO.FS.readFile entry.path
    match Json.parse content with
    | .ok raw =>
      let fn := entry.fileName
      -- A denied S3 configuration call: the bucket's safety can't be proven
      if fn.startsWith "s3-" && S3Access.isAccessDenied raw then
        if let some pfx := s3Prefixes.find? (fn.startsWith ·) then
          let b := entityFromFilename fn pfx
          deniedBuckets := deniedBuckets ++ [(pfx, b)]
          allAssets := allAssets ++ [S3Access.unprovableBucket b]
        processed := processed + 1
        continue
      if fn.startsWith "s3-policy-" then
        bucketPolicies := bucketPolicies ++ [(entityFromFilename fn "s3-policy-", raw)]
      if fn.startsWith "s3-acl-" then
        bucketAcls := bucketAcls ++ [(entityFromFilename fn "s3-acl-", raw)]
      if getObj raw "CreateVolumePermissions" != .null && (getOptStr raw "SnapshotId").isSome then
        snapshotPerms := snapshotPerms ++ [raw]
        processed := processed + 1
        continue
      if (getArr raw "Snapshots").any (fun s => (getOptStr s "SnapshotId").isSome) then
        snapshotLists := snapshotLists ++ [raw]
        processed := processed + 1
        continue
      if fn.startsWith "cloudtrail-status-" then
        if let some props := S3Access.trailStatusProperties raw then
          trailStatuses := trailStatuses ++ [(entityFromFilename fn "cloudtrail-status-", props)]
          processed := processed + 1
          continue
      if fn == "vpc_flow_logs.json" || fn.startsWith "flow-logs-" then sawFlowLogs := true
      if fn == "lambda_functions.json" then lambdaLists := lambdaLists ++ [raw]
      if fn == "ec2_instances.json" then instanceLists := instanceLists ++ [raw]
      if fn == "iam_instance_profiles.json" then profileLists := profileLists ++ [raw]
      if fn == "iam_roles.json" then roleLists := roleLists ++ [raw]
      if fn == "iam_users.json" then userLists := userLists ++ [raw]
      if (getOptStr (getObj raw "Organization") "MasterAccountId").isSome then
        orgs := orgs ++ [raw]
        processed := processed + 1
        continue
      if fn.startsWith "role-attached-" then
        roleAttached := roleAttached ++ [(entityFromFilename fn "role-attached-", raw)]
      if Extract.Analysis.analysisFiles.contains fn then
        analysisInputs := analysisInputs ++ [(fn, raw)]
        processed := processed + 1
        continue
      let assets := extractFile entry.fileName raw accountId (formatUtc nowSecs) region
      if assets.isEmpty then
        skipped := skipped + 1
      else
        allAssets := allAssets ++ assets
        processed := processed + 1
    | .error e =>
      IO.eprintln s!"Parse error in {entry.fileName}: {e}"
      skipped := skipped + 1

  -- Merge enrichment assets by ID
  let merged := mergeAssets allAssets

  -- Post-processing: with describe-flow-logs captured, a VPC it doesn't list has no flow log.
  let noFlowLog : List ObsAsset := if !sawFlowLogs then [] else merged.filterMap fun a =>
    if a.assetType == "aws_vpc" && getObj (getObj a.properties "network") "flow_log" == .null then
      some (awsAsset a.id a.assetType (Json.mkObj [("network", Json.mkObj [
        ("flow_log", Json.mkObj [("enabled", .bool false), ("encrypted", .bool false)]),
        ("flowlog", Json.mkObj [("is_active", .bool false), ("captures_all", .bool false)])])]))
    else none
  let merged := mergeAssets (merged ++ noFlowLog)

  -- Post-processing: a user or role with an attached customer-managed policy
  -- whose document is admin-equivalent (Allow * on *) has admin access, the
  -- same as one with AdministratorAccess. Matched by policy name, as below.
  let adminPolicyNames : List String := merged.filterMap fun a =>
    if a.assetType == "aws_iam_policy" &&
       (getOptBool (getObj (getObj a.properties "identity") "policy") "is_admin").getD false then
      (a.id.splitOn "/").getLast?
    else none
  let customAdminAssets : List ObsAsset := merged.filterMap fun a =>
    if a.assetType != "aws_iam_user" && a.assetType != "aws_iam_role" then none
    else
      let attached := (getArr (getObj a.properties "identity") "attached_policy_arns").filterMap fun j =>
        match j with | Json.str s => (s.splitOn "/").getLast? | _ => none
      if attached.any (adminPolicyNames.contains ·) then
        some (awsAsset a.id a.assetType (Json.mkObj [("identity", Json.mkObj [
          ("is_admin_equivalent", .bool true),
          ("policies", Json.mkObj [("has_admin_access", .bool true)])
        ])]))
      else none
  let merged := mergeAssets (merged ++ customAdminAssets)

  -- Post-processing: a captured inline policy document (…:inline-policy/<owner>/<name>)
  -- shows its user or role has inline policies, even when the name list wasn't captured.
  let inlineOwners : List String := merged.filterMap fun a =>
    if a.assetType != "aws_iam_policy" then none
    else match a.id.splitOn ":inline-policy/" with
      | [_, rest] => (rest.splitOn "/").head?
      | _ => none
  let inlineOwnerAssets : List ObsAsset := merged.filterMap fun a =>
    if a.assetType != "aws_iam_user" && a.assetType != "aws_iam_role" then none
    else match (a.id.splitOn "/").getLast? with
      | some n => if inlineOwners.contains n then
          some (awsAsset a.id a.assetType (Json.mkObj [("identity", Json.mkObj [
            ("policies", Json.mkObj [("has_inline_policies", .bool true)])])]))
        else none
      | none => none
  let merged := mergeAssets (merged ++ inlineOwnerAssets)

  -- Post-processing: a Lambda function's execution role and an instance's
  -- profile role are over-privileged when the role is admin-equivalent; an
  -- admin-equivalent role can also pass any role (iam:PassRole on *).
  let roleIsAdmin (roleArn : String) : Option Bool :=
    (merged.find? fun a => a.assetType == "aws_iam_role" && a.id == roleArn).map fun a =>
      let ident := getObj a.properties "identity"
      (getOptBool ident "is_admin_equivalent").getD false ||
        (getOptBool (getObj ident "policies") "has_admin_access").getD false
  let lambdaRoleAssets : List ObsAsset := lambdaLists.flatMap fun raw =>
    (getArr raw "Functions").filterMap fun f =>
      match getOptStr f "FunctionArn", getOptStr f "Role" with
      | some fnArn, some roleArn => (roleIsAdmin roleArn).map fun admin =>
          awsAsset fnArn "aws_lambda_function" (Json.mkObj [("compute", Json.mkObj [
            ("execution_role", Json.mkObj [("arn", .str roleArn),
              ("is_overprivileged", .bool admin), ("has_wildcard_passrole", .bool admin)])])])
      | _, _ => none
  let profileRole (profileArn : String) : Option String :=
    profileLists.findSome? fun raw => (getArr raw "InstanceProfiles").findSome? fun p =>
      if getOptStr p "Arn" == some profileArn then
        (getArr p "Roles").head?.bind (getOptStr · "Arn") else none
  let instanceRoleAssets : List ObsAsset := instanceLists.flatMap fun raw =>
    (getArr raw "Reservations").flatMap fun r => (getArr r "Instances").filterMap fun i =>
      match getOptStr i "InstanceId", getOptStr (getObj i "IamInstanceProfile") "Arn" with
      | some iid, some profArn =>
        (profileRole profArn).bind fun roleArn => (roleIsAdmin roleArn).map fun admin =>
          awsAsset ("arn:aws:ec2:" ++ region ++ ":" ++ accountId ++ ":instance/" ++ iid) "aws_ec2_instance"
            (Json.mkObj [("compute", Json.mkObj [("instance_profile", Json.mkObj [
              ("arn", .str profArn), ("role_arn", .str roleArn), ("is_overprivileged", .bool admin)])])])
      | _, _ => none
  let merged := mergeAssets (merged ++ lambdaRoleAssets ++ instanceRoleAssets)

  -- Post-processing: S3 access facts from each bucket's policy and ACL, after its PAB
  let accessBuckets := (bucketPolicies.map (·.1) ++ bucketAcls.map (·.1)).eraseDups
  let accessAssets : List ObsAsset := accessBuckets.map fun bucket =>
    let id := "arn:aws:s3:::" ++ bucket
    let storage := match merged.find? (·.id == id) with
      | some a => getObj a.properties "storage"
      | none => .null
    let pab := getObj (getObj storage "controls") "public_access_block"
    let rpb := (getOptBool pab "restrict_public_buckets").getD false
    let ipa := (getOptBool pab "ignore_public_acls").getD false
    let ownership := getOptStr (getObj storage "object_ownership") "rule"
    let pabKnown := !deniedBuckets.contains ("s3-public-access-", bucket)
    awsAsset id "aws_s3_bucket" (S3Access.s3AccessProperties accountId
      (bucketPolicies.lookup bucket) (bucketAcls.lookup bucket) rpb ipa ownership pabKnown)
  -- Post-processing: trail status joined to the trail by name (…:trail/<name>)
  let trailAssets : List ObsAsset := trailStatuses.filterMap fun (name, props) =>
    (merged.find? fun a => a.assetType == "aws_cloudtrail_trail" && a.id.endsWith (":trail/" ++ name)).map
      fun t => awsAsset t.id t.assetType props
  let snapshotAssets := snapshotLists.flatMap fun raw =>
    transformEBSSnapshots raw accountId region snapshotPerms
  let merged := mergeAssets (merged ++ accessAssets ++ trailAssets ++ snapshotAssets)

  -- Post-processing: managed policy versions → the users that attach the policy
  -- (CTL.IAM.POLICY.VERSIONS.*). A non-default version is broader when it allows
  -- an action the default version doesn't cover (wildcards understood). Only
  -- actions are compared, not resources or conditions.
  let jsonStrs (j : Json) : List String := match j with
    | .arr a => a.toList.filterMap fun x => match x with | .str t => some t | _ => none
    | _ => []
  let policyVersionFacts : List (String × Nat × Bool) := merged.filterMap fun a =>
    if a.assetType != "aws_iam_policy" then none
    else
      let pol := getObj (getObj a.properties "identity") "policy"
      let versions := match getObj pol "versions" with
        | .obj m => m.toArray.toList.map fun (p : String × Json) => p.2
        | _ => []
      let count := (getOptNat pol "version_count").getD versions.length
      if versions.isEmpty && count == 0 then none
      else
        let defaultActs := (versions.filter fun v => getOptBool v "is_default" == some true).flatMap
          fun v => jsonStrs (getObj v "actions")
        let broader := versions.any fun v =>
          getOptBool v "is_default" != some true &&
          (jsonStrs (getObj v "actions")).any fun act =>
            !Extract.Escalation.actionsMatch defaultActs [act]
        (a.id.splitOn "/").getLast?.map fun name => (name, count, broader)
  let versionAssets : List ObsAsset := merged.filterMap fun a =>
    if a.assetType != "aws_iam_user" then none
    else
      let attached := (getArr (getObj a.properties "identity") "attached_policy_arns").filterMap fun j =>
        match j with | Json.str t => (t.splitOn "/").getLast? | _ => none
      let facts := policyVersionFacts.filter fun (n, _, _) => attached.contains n
      if facts.isEmpty then none
      else
        let count : Nat := facts.foldl (fun (m : Nat) (f : String × Nat × Bool) => max m f.2.1) 0
        let broader := facts.any fun (f : String × Nat × Bool) => f.2.2
        some (awsAsset a.id "aws_iam_user" (Json.mkObj [("identity", Json.mkObj [
          ("kind", .str "user"),
          ("policy", Json.mkObj [
            ("version_count", .num count),
            ("has_broader_inactive_version", .bool broader)
          ])
        ])]))
  let merged := mergeAssets (merged ++ versionAssets)

  -- Post-processing: compute escalation paths from user→policy→actions
  -- Collect actions from both managed policies (by ARN) and inline policies (by principal name in ARN)
  let policyActions : List (String × List String) := merged.filterMap fun a =>
    if a.assetType == "aws_iam_policy" then
      let actions := getArr (getObj (getObj a.properties "identity") "policy") "actions"
      let strs := actions.filterMap fun j => match j with | Json.str s => some s | _ => none
      if strs.isEmpty then none else some (a.id, strs)
    else none
  -- NotAction exclusion lists per policy (each grants everything it doesn't list)
  let policyNotActs : List (String × List (List String)) := merged.filterMap fun a =>
    if a.assetType == "aws_iam_policy" then
      let gs := (getArr (getObj (getObj a.properties "identity") "policy") "not_action_grants").map jsonStrs
      if gs.isEmpty then none else some (a.id, gs)
    else none
  -- Extract inline policy owner: arn:aws:iam::ACCT:inline-policy/PRINCIPAL/POLICY → PRINCIPAL
  let inlinePolicyOwner (policyArn : String) : Option String :=
    let parts := policyArn.splitOn ":inline-policy/"
    match parts with
    | [_, rest] => (rest.splitOn "/").head?
    | _ => none
  let principals : List Extract.Escalation.PrincipalPerms := merged.filterMap fun a =>
    if a.assetType == "aws_iam_user" || a.assetType == "aws_iam_role" then
      let identity := getObj a.properties "identity"
      -- Name from identity, or extract from ARN (arn:…:user/NAME or arn:…:role/NAME)
      let principalName := match getOptStr identity "name" with
        | some n => n
        | none => match (a.id.splitOn "/").getLast? with
          | some n => n
          | none => ""
      -- Actions from attached managed policies
      -- Match by policy name suffix because AWS-managed policies use
      -- arn:aws:iam::aws:policy/Name but we store them as arn:aws:iam::<acct>:policy/Name
      let policyNameOf (arn : String) : String :=
        match (arn.splitOn "/").getLast? with | some n => n | none => arn
      let attachedArns := (getArr identity "attached_policy_arns").filterMap fun j =>
        match j with | Json.str s => some s | _ => none
      let managedActions := attachedArns.flatMap fun pArn =>
        let pName := policyNameOf pArn
        match policyActions.find? (fun (storedArn, _) => policyNameOf storedArn == pName) with
        | some (_, acts) => acts
        | none => []
      -- Actions from inline policies (matched by principal name in ARN)
      let inlineActions := policyActions.flatMap fun (pArn, acts) =>
        match inlinePolicyOwner pArn with
        | some owner => if owner == principalName then acts else []
        | none => []
      let effectiveActions := managedActions ++ inlineActions
      let ownsPolicy (pArn : String) : Bool :=
        attachedArns.any (fun arn => policyNameOf arn == policyNameOf pArn) ||
        inlinePolicyOwner pArn == some principalName
      let notActionGrants := policyNotActs.flatMap fun (pArn, gs) => if ownsPolicy pArn then gs else []
      if effectiveActions.isEmpty && notActionGrants.isEmpty then none
      else
        let pType := if a.assetType == "aws_iam_user" then "user" else "role"
        let adminRoleArns := merged.filterMap fun r =>
          if r.assetType == "aws_iam_role" then
            let isAdmin := (getOptBool (getObj r.properties "identity") "is_admin_equivalent").getD false
            if isAdmin then some r.id else none
          else none
        some { arn := a.id, principalType := pType, effectiveActions, adminRoleArns, notActionGrants }
    else none
  let escalationAssets := Extract.Escalation.transformEscalation principals

  -- Derive has_wildcard_s3_resource on user/role assets: any of the principal's
  -- policies, inline or attached (matched by policy name, as above), grants an
  -- S3 action on Resource "*" (grants_s3_wildcard_resource on the policy asset).
  let s3WildcardPolicies : List String := merged.filterMap fun p =>
    if p.assetType == "aws_iam_policy" &&
       (getOptBool (getObj (getObj p.properties "identity") "policy") "grants_s3_wildcard_resource").getD false
    then some p.id else none
  let wildcardS3Assets : List ObsAsset := merged.filterMap fun a =>
    if a.assetType == "aws_iam_user" || a.assetType == "aws_iam_role" then
      let kind := if a.assetType == "aws_iam_user" then "user" else "role"
      let identity := getObj a.properties "identity"
      let principalName := match getOptStr identity "name" with
        | some n => n
        | none => match (a.id.splitOn "/").getLast? with
          | some n => n
          | none => ""
      let lastSeg (arn : String) : String := match (arn.splitOn "/").getLast? with | some n => n | none => arn
      let attachedNames := (getArr identity "attached_policy_arns").filterMap fun j =>
        match j with | Json.str s => some (lastSeg s) | _ => none
      let hasWildcard := s3WildcardPolicies.any fun pid =>
        match pid.splitOn ":inline-policy/" with
        | [_, rest] => (rest.splitOn "/").head? == some principalName
        | _ => attachedNames.contains (lastSeg pid)
      if hasWildcard then
        some (awsAsset a.id a.assetType
          (Json.mkObj [("identity", Json.mkObj [
            ("kind", .str kind),
            ("policies", Json.mkObj [
              ("has_wildcard_s3_resource", .bool true)
            ])
          ])]))
      else none
    else none

  -- Derive has_admin_policy on group assets from their inline policy actions
  let groupAdminAssets : List ObsAsset := merged.filterMap fun a =>
    if a.assetType != "aws_iam_group" then none
    else
      let groupName := match getOptStr (getObj (getObj a.properties "identity") "group") "name" with
        | some n => n
        | none => match (a.id.splitOn "/").getLast? with
          | some n => n
          | none => ""
      if groupName.isEmpty then none
      else
        let hasAdmin := merged.any fun p =>
          if p.assetType != "aws_iam_policy" then false
          else
            let ownerMatch := match (p.id.splitOn ":inline-policy/") with
              | [_, rest] => (rest.splitOn "/").head? == some groupName
              | _ => false
            if !ownerMatch then false
            else
              let policy := getObj (getObj p.properties "identity") "policy"
              let actions := (getArr policy "actions").filterMap fun j =>
                match j with | .str s => some s | _ => none
              actions.any (· == "*")
        if hasAdmin then
          some (awsAsset a.id "aws_iam_group"
            (Json.mkObj [("identity", Json.mkObj [("group", Json.mkObj [
              ("has_admin_policy", .bool true)
            ])])]))
        else none

  -- Post-processing: an identity pool's role facts, from the actions its
  -- authenticated and unauthenticated roles allow (inline and attached).
  let roleActions (arn : String) : Option (List String) :=
    if merged.any (fun r => r.assetType == "aws_iam_role" && r.id == arn) then
      some ((principals.find? (·.arn == arn)).map (·.effectiveActions) |>.getD [])
    else none
  let adminRolesExist := merged.any fun r => r.assetType == "aws_iam_role" &&
    (getOptBool (getObj r.properties "identity") "is_admin_equivalent").getD false
  let identityPoolAssets : List ObsAsset := merged.filterMap fun a =>
    if a.assetType != "aws_cognito_identity_pool" then none
    else
      let c := getObj (getObj a.properties "identity") "cognito"
      let facts := Cognito.roleFacts ((getOptStr c "authenticated_role_arn").bind roleActions)
        ((getOptStr c "unauthenticated_role_arn").bind roleActions) adminRolesExist
      if facts.isEmpty then none
      else some (awsAsset a.id a.assetType (Json.mkObj [("identity", Json.mkObj [
        ("cognito", Json.mkObj facts)])]))
  -- Analysis extractors: OIDC supply chain and cross-environment trust from the
  -- captured roles, exfiltration and reachability from their prepared inputs.
  let roles := Extract.Analysis.rolesWithAttached roleLists roleAttached
  let input (name : String) := (analysisInputs.find? (·.1 == name)).map (·.2)
  let crossEnvAssets ← match input "account-environments.json" with
    | none => pure []
    | some env => match Extract.Analysis.crossEnv env roles with
      | .ok a => pure a
      | .error e => IO.eprintln e; return 2
  let reachAssets ← match input "reachability-graph.json" with
    | none => pure []
    | some g => match Extract.Analysis.reachability g with
      | .ok a => pure a
      | .error e => IO.eprintln e; return 2
  let exfilAssets := ((input "exfiltration-paths.json").map Extract.Analysis.exfiltration).getD []
  let users := userLists.flatMap (getArr · "Users")
  let orgAssets := orgs.filterMap fun o => transformOrganization o accountId users roles
  let analysisAssets := transformSupplyChain roles ++ crossEnvAssets ++ exfilAssets ++ reachAssets ++ orgAssets
  let final := mergeAssets (merged ++ escalationAssets ++ wildcardS3Assets ++ groupAdminAssets ++ identityPoolAssets ++ analysisAssets)
  if final.isEmpty then
    IO.eprintln s!"No assets extracted from {processed + skipped} files"
    return 1
  let invalid := final.filter (!·.structurallyValid)
  if !invalid.isEmpty then
    IO.eprintln s!"Validation failed: {invalid.length} invalid asset(s)"
    for a in invalid do
      IO.eprintln s!"  id={a.id} type={a.assetType} vendor={a.vendor}"
    IO.eprintln "Fix the input files and re-run."
    return 1

  -- Write two snapshots (one hour apart, for duration-based controls)
  let t1 := formatUtc nowSecs
  let t2 := formatUtc (nowSecs + 3600)

  -- Ensure output directory exists
  IO.FS.createDirAll outputDir

  let snap1 := buildSnapshot final t1
  let snap2 := buildSnapshot final t2

  let path1 := s!"{outputDir}/{snapshotFileName t1}"
  let path2 := s!"{outputDir}/{snapshotFileName t2}"

  IO.FS.writeFile path1 (snap1.pretty 2 ++ "\n")
  IO.FS.writeFile path2 (snap2.pretty 2 ++ "\n")

  IO.println s!"Extracted {final.length} assets from {processed} files ({skipped} skipped)"
  IO.println s!"Wrote: {path1}"
  IO.println s!"Wrote: {path2}"
  return 0
