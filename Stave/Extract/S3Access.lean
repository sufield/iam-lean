import Stave.Extract.Asset

/-! S3 access: who can reach a bucket, from its bucket policy (`get-bucket-policy`),
its ACL (`get-bucket-acl`) and its public access block (PAB).

The policy and ACL are captured in separate files from the PAB, so the CLI collects
them per bucket and calls `s3AccessProperties` after merging, once the PAB is known.

Field meanings follow Stave's field catalog (`internal/core/translation/fields_storage.go`):
* `read_via_resource` / `write_via_resource`: the bucket policy grants object read /
  write to a public principal, and RestrictPublicBuckets doesn't void it.
* `public_read` / `public_list` / `public_write`: anonymous callers can read objects /
  list the bucket / write objects, by policy or ACL, after the PAB.
* `latent_public_read` / `latent_public_list`: would be public if the PAB were removed.
* `policy_is_effectively_public`: the policy alone is public, as GetBucketPolicyStatus
  reports it (the PAB is not considered).

A bucket ACL `READ` grant lets callers list the bucket, not read objects, so it sets
`public_list`, not `public_read`. -/

open Lean (Json)

namespace S3Access

private def strList (j : Json) : List String :=
  match j with
  | .str s => [s]
  | .arr a => a.toList.filterMap fun x => match x with | .str s => some s | _ => none
  | _ => []

/-- Glob match with `*` (any run) and `?` (one character). -/
partial def globMatch : List Char → List Char → Bool
  | [], [] => true
  | '*' :: ps, t => globMatch ps t || (match t with | [] => false | _ :: ts => globMatch ('*' :: ps) ts)
  | '?' :: ps, _ :: ts => globMatch ps ts
  | c :: ps, d :: ts => c == d && globMatch ps ts
  | _, _ => false

/-- IAM action pattern `pat` (e.g. `s3:Get*`) covers `action`; case-insensitive. -/
def actionMatches (pat action : String) : Bool :=
  globMatch pat.toLower.toList action.toLower.toList

/-- The statement's Action (or NotAction) covers `action`. -/
def statementCovers (stmt : Json) (action : String) : Bool :=
  let acts := strList (getObj stmt "Action")
  let notActs := strList (getObj stmt "NotAction")
  if !acts.isEmpty then acts.any (actionMatches · action)
  else if !notActs.isEmpty then !(notActs.any (actionMatches · action))
  else false

/-- Principal strings: `"*"`, or the `AWS` entries of a principal object. -/
def awsPrincipals (stmt : Json) : List String :=
  match getObj stmt "Principal" with
  | .str s => [s]
  | p => strList (getObj p "AWS")

def isWildcardPrincipal (stmt : Json) : Bool := (awsPrincipals stmt).contains "*"

def hasServicePrincipal (stmt : Json) : Bool :=
  !(strList (getObj (getObj stmt "Principal") "Service")).isEmpty

/-- Account id of a principal: a bare 12-digit id or the account field of an ARN. -/
def principalAccount (p : String) : Option String :=
  if p.length == 12 && p.toList.all Char.isDigit then some p
  else match p.splitOn ":" with
    | "arn" :: _ :: _ :: _ :: acct :: _ => if acct.isEmpty then none else some acct
    | _ => none

/-- (condition key lower-cased, values) for every key in the Condition block. -/
def conditionEntries (stmt : Json) : List (String × List String) :=
  match getObj stmt "Condition" with
  | .obj ops => ops.toList.foldl (init := []) fun acc (_, keys) =>
      match keys with
      | .obj ks => acc ++ ks.toList.map fun (k, v) => (k.toLower, strList v)
      | _ => acc
  | _ => []

/-- Condition keys that narrow who can use a statement, so a wildcard principal
    with one of them is not public (the keys GetBucketPolicyStatus treats so). -/
def restrictingKeys : List String :=
  ["aws:sourceip", "aws:sourcevpc", "aws:sourcevpce", "aws:sourcearn",
   "aws:sourceaccount", "aws:sourceowner", "aws:sourceorgid", "aws:sourceorgpaths",
   "aws:principalorgid", "aws:principalorgpaths", "aws:principalaccount",
   "aws:principalarn", "aws:userid", "aws:username",
   "s3:dataaccesspointarn", "s3:dataaccesspointaccount"]

/-- The Condition narrows the principal. `aws:SourceIp` with an any-address CIDR doesn't. -/
def conditionRestricts (stmt : Json) : Bool :=
  (conditionEntries stmt).any fun (k, vs) =>
    if k == "aws:sourceip" then vs.any fun v => v != "0.0.0.0/0" && v != "::/0"
    else restrictingKeys.contains k

/-- Allow statement open to anyone: wildcard principal, no narrowing condition. -/
def isPublicAllow (stmt : Json) : Bool :=
  getOptStr stmt "Effect" == some "Allow" && isWildcardPrincipal stmt && !conditionRestricts stmt

/-- The policy grants `action` to anyone, net of unconditional wildcard Denies. -/
def policyGrantsPublic (stmts : List Json) (action : String) : Bool :=
  stmts.any (fun s => isPublicAllow s && statementCovers s action) &&
  !(stmts.any fun s => getOptStr s "Effect" == some "Deny" && isWildcardPrincipal s &&
      (getObj s "Condition" == .null) && statementCovers s action)

def allUsersUri : String := "http://acs.amazonaws.com/groups/global/AllUsers"
def authUsersUri : String := "http://acs.amazonaws.com/groups/global/AuthenticatedUsers"

/-- ACL grants `perm` (or FULL_CONTROL) to the group `uri`. -/
def aclGrants (grants : List Json) (uri perm : String) : Bool :=
  grants.any fun g =>
    getOptStr (getObj g "Grantee") "URI" == some uri &&
    (getOptStr g "Permission" == some perm || getOptStr g "Permission" == some "FULL_CONTROL")

def aclGrantsExactly (grants : List Json) (uri perm : String) : Bool :=
  grants.any fun g =>
    getOptStr (getObj g "Grantee") "URI" == some uri && getOptStr g "Permission" == some perm

/-- A canonical-user grantee that isn't the bucket owner. -/
def aclHasExternalGrant (acl : Json) : Bool :=
  let owner := getOptStr (getObj acl "Owner") "ID"
  (getArr acl "Grants").any fun g =>
    let ge := getObj g "Grantee"
    getOptStr ge "Type" == some "CanonicalUser" &&
    match getOptStr ge "ID", owner with
    | some id, some o => id != o
    | _, _ => false

/-- `properties` for a bucket's access facts. `policy?` / `acl?` are the captured
    responses (`{}` for a bucket without a policy); fields that need a response that
    wasn't captured are left out. `rpb` / `ipa` are RestrictPublicBuckets and
    IgnorePublicAcls; `ownership?` is the ObjectOwnership rule, when captured. -/
def s3AccessProperties (accountId : String) (policy? acl? : Option Json)
    (rpb ipa : Bool) (ownership? : Option String) (pabKnown : Bool := true) : Json :=
  let stmts := match policy? with
    | some p =>
      let doc := match getOptStr p "Policy" with
        | some s => (Json.parse s).toOption.getD .null
        | none => p
      match getObj doc "Statement" with
      | .arr a => a.toList
      | .obj o => [.obj o]
      | _ => []
    | none => []
  let grants := match acl? with | some a => getArr a "Grants" | none => []
  -- policy
  let polRead := policyGrantsPublic stmts "s3:GetObject"
  let polList := policyGrantsPublic stmts "s3:ListBucket"
  let polWrite := policyGrantsPublic stmts "s3:PutObject" || policyGrantsPublic stmts "s3:DeleteObject"
  let polGetPolicy := policyGrantsPublic stmts "s3:GetBucketPolicy"
  let allows := stmts.filter fun s => getOptStr s "Effect" == some "Allow"
  let wildcards := allows.filter isWildcardPrincipal
  let selfOnly := !wildcards.isEmpty && wildcards.all fun s =>
    (conditionEntries s).any fun (k, vs) =>
      (k == "aws:principalaccount" || k == "aws:sourceaccount") && !vs.isEmpty && vs.all (· == accountId)
  let externals := (allows.flatMap awsPrincipals).filterMap principalAccount
    |>.filter (· != accountId) |>.eraseDups
  -- ACL
  let aclList := aclGrants grants allUsersUri "READ"
  let aclWrite := aclGrants grants allUsersUri "WRITE"
  let aclReadAcp := aclGrants grants allUsersUri "READ_ACP"
  let aclWriteAcp := aclGrants grants allUsersUri "WRITE_ACP"
  let authRead := aclGrants grants authUsersUri "READ"
  let authWrite := aclGrants grants authUsersUri "WRITE"
  let authWriteAcp := aclGrants grants authUsersUri "WRITE_ACP"
  -- effective, after the PAB
  let readViaResource := polRead && !rpb
  let writeViaResource := polWrite && !rpb
  let publicList := (polList && !rpb) || (aclList && !ipa)
  let publicWrite := writeViaResource || (aclWrite && !ipa)
  let b := fun (k : String) (v : Bool) => (k, Json.bool v)
  -- Facts that depend on the PAB; left out when it couldn't be read.
  let effectivePolicy := if policy?.isNone || !pabKnown then [] else [
    b "read_via_resource" readViaResource,
    b "write_via_resource" writeViaResource,
    b "public_read" readViaResource,
    b "latent_public_read" (polRead && rpb)]
  let policyFields := if policy?.isNone then [] else effectivePolicy ++ [
    b "policy_is_effectively_public" (stmts.any isPublicAllow),
    b "has_wildcard_principal" (!wildcards.isEmpty),
    b "wildcard_principal_self_delegation_only" selfOnly,
    ("external_account_ids", Json.arr (externals.map Json.str).toArray),
    b "has_cross_account_grant" (!externals.isEmpty),
    b "has_external_access" (!externals.isEmpty),
    b "has_service_principal_grant" (allows.any hasServicePrincipal),
    b "exposes_bucket_policy" (polGetPolicy && !rpb)]
  let aclFields := if acl?.isNone || !pabKnown then [] else [
    b "acl_public_read" (aclReadAcp && !ipa),
    b "public_admin" (aclWriteAcp && !ipa),
    b "has_full_control_public" (aclGrantsExactly grants allUsersUri "FULL_CONTROL" && !ipa),
    b "authenticated_read" (authRead && !ipa),
    b "authenticated_write" (authWrite && !ipa),
    b "authenticated_admin" (authWriteAcp && !ipa),
    b "has_full_control_authenticated" (aclGrantsExactly grants authUsersUri "FULL_CONTROL" && !ipa),
    b "has_external_acl_grant" (acl?.map aclHasExternalGrant |>.getD false)]
  let bothFields := if (policy?.isNone && acl?.isNone) || !pabKnown then [] else [
    b "public_list" publicList,
    b "allows_anonymous_list" publicList,
    b "public_write" publicWrite,
    b "latent_public_list" (((polList && rpb) || (aclList && ipa)) && !publicList),
    b "is_public" (readViaResource || publicList || publicWrite)]
  let aclBlock := if acl?.isNone || !pabKnown then [] else
    let canBePublic := match ownership? with
      | some rule => [b "objects_can_be_public" (rule != "BucketOwnerEnforced" && !ipa)]
      | none => []
    [("acl", Json.mkObj ([b "public_read_grant" aclList] ++ canBePublic))]
  Json.mkObj [("storage", Json.mkObj (
    [("access", Json.mkObj (policyFields ++ aclFields ++ bothFields))] ++ aclBlock))]

-- Self-tests

private def pol (stmts : List Json) : Json :=
  Json.mkObj [("Policy", .str (Json.compress (Json.mkObj [("Statement", Json.arr stmts.toArray)])))]

private def access (j : Json) : Json := getObj (getObj j "storage") "access"

private def publicGet : Json := Json.mkObj [("Effect", .str "Allow"), ("Principal", .str "*"),
  ("Action", .str "s3:GetObject"), ("Resource", .str "arn:aws:s3:::b/*")]

#guard actionMatches "s3:Get*" "s3:GetObject"
#guard actionMatches "*" "s3:PutObject"
#guard !actionMatches "s3:List*" "s3:GetObject"
#guard actionMatches "S3:getobject" "s3:GetObject"

-- Public GetObject, no PAB → public read via the policy
#guard
  let a := access (s3AccessProperties "111111111111" (some (pol [publicGet])) none false false none)
  getOptBool a "public_read" == some true && getOptBool a "read_via_resource" == some true &&
  getOptBool a "policy_is_effectively_public" == some true &&
  getOptBool a "public_list" == some false && getOptBool a "latent_public_read" == some false

-- RestrictPublicBuckets masks it: latent, not effective
#guard
  let a := access (s3AccessProperties "111111111111" (some (pol [publicGet])) none true false none)
  getOptBool a "public_read" == some false && getOptBool a "latent_public_read" == some true &&
  getOptBool a "policy_is_effectively_public" == some true

-- aws:SourceVpce narrows the wildcard principal; s3:x-amz-acl doesn't
#guard
  let vpce := Json.mkObj [("Effect", .str "Allow"), ("Principal", .str "*"), ("Action", .str "s3:GetObject"),
    ("Condition", Json.mkObj [("StringEquals", Json.mkObj [("aws:SourceVpce", .str "vpce-1")])])]
  let acl := Json.mkObj [("Effect", .str "Allow"), ("Principal", .str "*"), ("Action", .str "s3:PutObject"),
    ("Condition", Json.mkObj [("StringEquals", Json.mkObj [("s3:x-amz-acl", .str "public-read")])])]
  let a := access (s3AccessProperties "111111111111" (some (pol [vpce, acl])) none false false none)
  getOptBool a "public_read" == some false && getOptBool a "public_write" == some true

-- Cross-account principal
#guard
  let x := Json.mkObj [("Effect", .str "Allow"),
    ("Principal", Json.mkObj [("AWS", .str "arn:aws:iam::222222222222:root")]), ("Action", .str "s3:GetObject")]
  let a := access (s3AccessProperties "111111111111" (some (pol [x])) none false false none)
  getObj a "external_account_ids" == Json.arr #[.str "222222222222"] &&
  getOptBool a "has_cross_account_grant" == some true && getOptBool a "public_read" == some false

-- No policy (`{}`): everything false
#guard
  let a := access (s3AccessProperties "111111111111" (some (Json.mkObj [])) none false false none)
  getOptBool a "public_read" == some false && getOptBool a "has_wildcard_principal" == some false

-- ACL: AllUsers READ lists, WRITE writes, FULL_CONTROL is everything; IgnorePublicAcls voids them
#guard
  let acl := Json.mkObj [("Grants", Json.arr #[
    Json.mkObj [("Grantee", Json.mkObj [("Type", .str "Group"), ("URI", .str allUsersUri)]),
                ("Permission", .str "FULL_CONTROL")]])]
  let a := access (s3AccessProperties "1" none (some acl) false false none)
  let m := access (s3AccessProperties "1" none (some acl) false true none)
  getOptBool a "public_list" == some true && getOptBool a "public_write" == some true &&
  getOptBool a "has_full_control_public" == some true && getOptBool a "public_admin" == some true &&
  getOptBool a "public_read" == none &&
  getOptBool m "public_list" == some false && getOptBool m "latent_public_list" == some true

-- PAB unknown (denied): policy-only facts, nothing that depends on the PAB
#guard
  let a := access (s3AccessProperties "111111111111" (some (pol [publicGet])) none false false none false)
  getOptBool a "public_read" == none && getOptBool a "policy_is_effectively_public" == some true &&
  getOptBool a "public_list" == none

-- Nothing captured: no access facts
#guard getObj (s3AccessProperties "1" none none false false none) "storage" ==
  Json.mkObj [("access", Json.mkObj [])]

/-- A captured response that records a denied call: `{"Error": {"Code": "AccessDenied"}}`
    (the AWS CLI error code, written by the capture in place of a response). The
    setting is unknown, which is different from `{}` (the setting doesn't exist). -/
def isAccessDenied (raw : Json) : Bool :=
  match getOptStr (getObj raw "Error") "Code" with
  | some c => c == "AccessDenied" || c == "AccessDeniedException"
  | none => false

/-- Properties for a bucket whose security configuration couldn't be read. -/
def unprovableBucket (bucket : String) : ObsAsset :=
  awsAsset ("arn:aws:s3:::" ++ bucket) "aws_s3_bucket" (Json.mkObj [("safety_provable", .bool false)])

#guard isAccessDenied (Json.mkObj [("Error", Json.mkObj [("Code", .str "AccessDenied")])])
#guard !isAccessDenied (Json.mkObj [])

-- Per-bucket configuration responses (bucket name from the file name).

private def bucketAsset (bucket : String) (storage : List (String × Json)) : ObsAsset :=
  awsAsset ("arn:aws:s3:::" ++ bucket) "aws_s3_bucket" (Json.mkObj [("storage", Json.mkObj storage)])

/-- `get-object-lock-configuration` → `storage.object_lock`. `{}` (no configuration) → disabled.
    Retention in Years counts 365 days a year. -/
def transformS3ObjectLock (raw : Json) (bucket : String) : ObsAsset :=
  let cfg := getObj raw "ObjectLockConfiguration"
  let enabled := getOptStr cfg "ObjectLockEnabled" == some "Enabled"
  let ret := getObj (getObj cfg "Rule") "DefaultRetention"
  let days := match getOptNat ret "Days", getOptNat ret "Years" with
    | some d, _ => some d
    | none, some y => some (y * 365)
    | none, none => none
  let fields := [("enabled", Json.bool enabled)] ++
    (match getOptStr ret "Mode" with | some m => [("mode", Json.str m)] | none => []) ++
    (match days with | some d => [("retention_days", (d : Json))] | none => [])
  bucketAsset bucket [("object_lock", Json.mkObj fields)]

/-- `get-bucket-website` → `storage.website.enabled`. `{}` → not a website. -/
def transformS3Website (raw : Json) (bucket : String) : ObsAsset :=
  let enabled := getObj raw "IndexDocument" != .null || getObj raw "RedirectAllRequestsTo" != .null
  bucketAsset bucket [("website", Json.mkObj [("enabled", .bool enabled)])]

/-- `get-bucket-cors` → `storage.cors`. `{}` → no CORS configuration. -/
def transformS3Cors (raw : Json) (bucket : String) : ObsAsset :=
  let rules := getArr raw "CORSRules"
  let wildcard := rules.any fun r => (strList (getObj r "AllowedOrigins")).contains "*"
  bucketAsset bucket [("cors", Json.mkObj [
    ("configured", .bool (!rules.isEmpty)), ("allows_wildcard_origin", .bool wildcard)])]

#guard
  let raw := Json.mkObj [("ObjectLockConfiguration", Json.mkObj [("ObjectLockEnabled", .str "Enabled"),
    ("Rule", Json.mkObj [("DefaultRetention", Json.mkObj [("Mode", .str "GOVERNANCE"), ("Years", (1 : Json))])])])]
  getObj (getObj (transformS3ObjectLock raw "b").properties "storage") "object_lock" ==
    Json.mkObj [("enabled", .bool true), ("mode", .str "GOVERNANCE"), ("retention_days", (365 : Json))]
#guard getObj (getObj (transformS3ObjectLock (Json.mkObj []) "b").properties "storage") "object_lock" ==
    Json.mkObj [("enabled", .bool false)]
#guard
  let raw := Json.mkObj [("CORSRules", Json.arr #[Json.mkObj [("AllowedOrigins", Json.arr #[.str "*"])]])]
  getObj (getObj (transformS3Cors raw "b").properties "storage") "cors" ==
    Json.mkObj [("configured", .bool true), ("allows_wildcard_origin", .bool true)]
#guard getObj (getObj (getObj (transformS3Website (Json.mkObj []) "b").properties "storage") "website") "enabled" == .bool false

/-- `cloudtrail get-trail-status` → properties for the trail it describes (the
    response names no trail; the CLI joins it by the file name). -/
def trailStatusProperties (raw : Json) : Option Json :=
  match getOptBool raw "IsLogging" with
  | none => none
  | some logging => some (Json.mkObj [
      ("trail", Json.mkObj [("is_logging", .bool logging)]),
      ("audit", Json.mkObj [("trail_stopped", .bool (!logging))])])

end S3Access
