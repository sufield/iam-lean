import Stave.Extract.Asset

/-! IAM transforms — 9 jq filter equivalents:
  iam-roles, iam-users, iam-groups, iam-password-policy,
  iam-role-attached-policies, iam-role-tags,
  iam-group-inline, iam-user-inline, iam-inline-policy. -/

open Lean (Json)

-- iam-roles.jq: .Roles[] → one aws_iam_role per role (skip AWSServiceRole*)
private def extractTrustedServices (trustDoc : Json) : List String :=
  let stmts := getArr trustDoc "Statement"
  let services := stmts.flatMap fun stmt =>
    let principal := getObj stmt "Principal"
    match principal.getObjValAs? String "Service" with
    | .ok s => [s]
    | .error _ => match principal.getObjValAs? (Array Json) "Service" with
      | .ok arr => arr.toList.filterMap fun j =>
        match j with | .str s => some s | _ => none
      | .error _ => []
  List.eraseDups services

-- Principal: "*" or Principal: {"AWS": "*"} → wildcard trust
private def hasWildcardPrincipal (trustDoc : Json) : Bool :=
  let stmts := getArr trustDoc "Statement"
  stmts.any fun stmt =>
    let principal := getObj stmt "Principal"
    principal == Json.str "*" ||
    (match principal.getObjValAs? String "AWS" with
     | .ok s => s == "*"
     | .error _ => match principal.getObjValAs? (Array Json) "AWS" with
       | .ok arr => arr.toList.any fun j => j == Json.str "*"
       | .error _ => false)

/-- Account ID named by an AWS principal string: `arn:aws:iam::ACCT:…` or a bare
    12-digit account ID. `*` and malformed values give none. -/
def principalAccount? (p : String) : Option String :=
  if p.length == 12 && p.all Char.isDigit then some p
  else match p.splitOn ":" with
    | "arn" :: _ :: "iam" :: _ :: acct :: _ =>
      if acct.length == 12 && acct.all Char.isDigit then some acct else none
    | _ => none

/-- AWS principals of a trust statement (`Principal.AWS`, string or list). -/
private def awsPrincipals (stmt : Json) : List String :=
  match getObj (getObj stmt "Principal") "AWS" with
  | .str s => [s]
  | .arr a => a.toList.filterMap fun j => match j with | .str s => some s | _ => none
  | _ => []

/-- The statement's Condition block names `sts:ExternalId` under any operator. -/
private def requiresExternalId (stmt : Json) : Bool :=
  match getObj stmt "Condition" with
  | .obj ops => ops.toArray.any fun (_, cond) => match cond with
    | .obj keys => keys.toArray.any fun (k, _) => k.toLower == "sts:externalid"
    | _ => false
  | _ => false

/-- Cross-account trust facts for CTL.IAM.TRUST.EXTERNALID.001: an Allow statement
    trusting a principal in another account (`ownAccount` is the role's own),
    whether that principal is the account root, and whether it lacks an
    `sts:ExternalId` condition. Returns (cross_account, root, without_external_id). -/
def crossAccountTrust (trustDoc : Json) (ownAccount : String) : Bool × Bool × Bool :=
  let stmts := (getArr trustDoc "Statement").filter fun st => getOptStr st "Effect" == some "Allow"
  let foreign (st : Json) : List String := (awsPrincipals st).filter fun p =>
    match principalAccount? p with
    | some a => a != ownAccount
    | none => false
  let crossStmts := stmts.filter fun st => !(foreign st).isEmpty
  let isRoot (p : String) : Bool := (principalAccount? p).isSome && (p.endsWith ":root" || p.all Char.isDigit)
  let root := crossStmts.any fun st => (foreign st).any isRoot
  let noExt := crossStmts.any fun st => !requiresExternalId st
  (!crossStmts.isEmpty, root, noExt)

def transformIAMRoles (raw : Json) : List ObsAsset :=
  (getArr raw "Roles").filterMap fun role =>
    match getOptStr role "RoleName", getOptStr role "Arn" with
    | some name, some arn =>
      if "AWSServiceRole".isPrefixOf name then none
      else
        let trustDoc := getObj role "AssumeRolePolicyDocument"
        let services := extractTrustedServices trustDoc
        let wildcardTrust := hasWildcardPrincipal trustDoc
        let ownAccount := (principalAccount? arn).getD ""
        let (crossAcct, rootPrincipal, noExternalId) := crossAccountTrust trustDoc ownAccount
        -- The trust document itself, as a JSON string: Stave's policy export
        -- reads identity.trust_policy_json to build role-assumption chains.
        let trustJson : List (String × Json) :=
          if trustDoc == .null then [] else [("trust_policy_json", .str trustDoc.compress)]
        some (awsAsset arn "aws_iam_role"
          (Json.mkObj [("identity", Json.mkObj ([
            ("kind", .str "role"),
            ("name", .str name),
            ("trusted_services", Json.arr (services.map Json.str).toArray),
            ("trust_policy", Json.mkObj [
              ("has_wildcard_principal", .bool wildcardTrust),
              ("has_cross_account_trust", .bool crossAcct),
              ("principal_is_account_root", .bool rootPrincipal)
            ]),
            ("role", Json.mkObj [
              ("cross_account_trust_without_external_id", .bool (crossAcct && noExternalId)),
              ("principal_is_account_root", .bool rootPrincipal)
            ])
          ] ++ trustJson))]))
    | _, _ => none

-- iam-users.jq: .Users[] → one base aws_iam_user per user
def transformIAMUsers (raw : Json) : List ObsAsset :=
  (getArr raw "Users").filterMap fun user =>
    match getOptStr user "UserName", getOptStr user "Arn" with
    | some name, some arn =>
      some (awsAsset arn "aws_iam_user"
        (Json.mkObj [("identity", Json.mkObj [
          ("kind", .str "user"),
          ("name", .str name),
          ("arn", .str arn)
        ])]))
    | _, _ => none

-- iam-groups.jq: .Groups[] → one base aws_iam_group per group
def transformIAMGroups (raw : Json) : List ObsAsset :=
  (getArr raw "Groups").filterMap fun group =>
    match getOptStr group "GroupName", getOptStr group "Arn" with
    | some name, some arn =>
      some (awsAsset arn "aws_iam_group"
        (Json.mkObj [("identity", Json.mkObj [("group", Json.mkObj [
          ("name", .str name)
        ])])]))
    | _, _ => none

-- iam-password-policy.jq: .PasswordPolicy → one aws_iam_password_policy
def transformIAMPasswordPolicy (raw : Json) (account : String) : Option ObsAsset :=
  let pp := getObj raw "PasswordPolicy"
  if pp == .null then none
  else some (awsAsset
    ("arn:aws:iam::" ++ account ++ ":password-policy")
    "aws_iam_password_policy"
    (Json.mkObj [("identity", Json.mkObj [
      ("kind", .str "password_policy"),
      ("password_policy", Json.mkObj [
        ("minimum_length", match getOptNat pp "MinimumPasswordLength" with | some n => .num n | none => .num 0),
        ("require_uppercase", .bool ((getOptBool pp "RequireUppercaseCharacters").getD false)),
        ("require_lowercase", .bool ((getOptBool pp "RequireLowercaseCharacters").getD false)),
        ("require_numbers", .bool ((getOptBool pp "RequireNumbers").getD false)),
        ("require_symbols", .bool ((getOptBool pp "RequireSymbols").getD false)),
        ("reuse_prevention_count", match getOptNat pp "PasswordReusePrevention" with | some n => .num n | none => .num 0),
        ("max_password_age", match getOptNat pp "MaxPasswordAge" with | some n => .num n | none => .num 0)
      ])
    ])]))

-- iam-role-attached-policies.jq: RoleArn from JSON or filename fallback
def transformIAMRoleAttachedPolicies (raw : Json) (roleArn : String := "") : Option ObsAsset :=
  let arn := match getOptStr raw "RoleArn" with | some s => s | none => roleArn
  if arn.isEmpty then none
  else
    let policies := getArr raw "AttachedPolicies"
    let policyArns := policies.filterMap fun p => getOptStr p "PolicyArn"
    let isAdmin := policyArns.any (· == "arn:aws:iam::aws:policy/AdministratorAccess")
    some (awsAsset arn "aws_iam_role"
      (Json.mkObj [("identity", Json.mkObj [
        ("attached_policy_arns", Json.arr (policyArns.map Json.str).toArray),
        ("is_admin_equivalent", .bool isAdmin),
        ("policies", Json.mkObj [
          ("has_admin_access", .bool isAdmin)
        ])
      ])]))

-- iam-user-attached-policies: same as role but for users
def transformIAMUserAttachedPolicies (raw : Json) (userArn : String := "") : Option ObsAsset :=
  let arn := match getOptStr raw "UserArn" with | some s => s | none => userArn
  if arn.isEmpty then none
  else
    let policies := getArr raw "AttachedPolicies"
    let policyArns := policies.filterMap fun p => getOptStr p "PolicyArn"
    let isAdmin := policyArns.any (· == "arn:aws:iam::aws:policy/AdministratorAccess")
    -- AWS attaches AWSCompromisedKeyQuarantine (or its V2/V3) when it finds one of
    -- the user's access keys exposed in public code (CTL.IAM.POLICY.QUARANTINE.001).
    let quarantined := policyArns.any ("arn:aws:iam::aws:policy/AWSCompromisedKeyQuarantine".isPrefixOf ·)
    some (awsAsset arn "aws_iam_user"
      (Json.mkObj [("identity", Json.mkObj [
        ("attached_policy_arns", Json.arr (policyArns.map Json.str).toArray),
        ("is_admin_equivalent", .bool isAdmin),
        ("policies", Json.mkObj [
          ("has_admin_access", .bool isAdmin),
          ("has_quarantine_policy", .bool quarantined)
        ])
      ])]))

-- iam-managed-policy-doc: get-policy-version output → extract policy actions
-- Only extracts actions from Allow statements; Deny statements are excluded.
private def extractPolicyActions (stmts : List Json) : List String :=
  stmts.flatMap fun stmt =>
    let effect := (getOptStr stmt "Effect").getD ""
    if effect != "Allow" then []
    else
      match getObj stmt "Action" with
      | Json.arr a => a.toList.filterMap fun j => match j with | Json.str s => some s | _ => none
      | Json.str s => [s]
      | _ => []

private def strList (j : Json) : List String :=
  match j with
  | Json.str s => [s]
  | Json.arr a => a.toList.filterMap fun j => match j with | Json.str s => some s | _ => none
  | _ => []

/-- The exclusion list of each Allow statement written with NotAction. Such a
    statement grants every action except those listed, so a flat Action list
    can't carry it. -/
def extractNotActionGrants (stmts : List Json) : List (List String) :=
  stmts.filterMap fun stmt =>
    if getOptStr stmt "Effect" != some "Allow" then none
    else
      let excl := strList (getObj stmt "NotAction")
      if excl.isEmpty then none else some excl

/-- `excluded` covers `action`: "*", the action itself, or "service:*" (case-insensitive). -/
def notActionExcludes (excluded : List String) (action : String) : Bool :=
  let a := action.toLower
  let svc := (a.splitOn ":").head!
  excluded.any fun e => let e := e.toLower; e == "*" || e == a || e == svc ++ ":*"

/-- `not_action_grants` property, only when the policy has such statements. -/
def notActionGrantsField (stmts : List Json) : List (String × Json) :=
  match extractNotActionGrants stmts with
  | [] => []
  | gs => [("not_action_grants", Json.arr (gs.map fun g => Json.arr (g.map Json.str).toArray).toArray)]

/-- An Allow statement grants an S3 action (`s3:…`, `s3:*` or `*`) on every bucket:
`Resource` is `*` or an `arn:aws:s3:::*` wildcard. -/
def grantsS3WildcardResource (stmts : List Json) : Bool :=
  stmts.any fun stmt =>
    getOptStr stmt "Effect" == some "Allow" &&
    (strList (getObj stmt "Action")).any (fun a => a == "*" || (a.toLower.startsWith "s3:")) &&
    (strList (getObj stmt "Resource")).any (fun r => r == "*" || r.startsWith "arn:aws:s3:::*")

private def isAdminPolicy (stmts : List Json) : Bool :=
  stmts.any fun stmt =>
    let effect := (getOptStr stmt "Effect").getD ""
    let resource := getObj stmt "Resource"
    let actions := match getObj stmt "Action" with
      | Json.str s => [s]
      | Json.arr a => a.toList.filterMap fun j => match j with | Json.str s => some s | _ => none
      | _ => []
    -- NotAction on every resource that still allows IAM is admin-equivalent:
    -- the holder can attach any policy to itself.
    let notActs := strList (getObj stmt "NotAction")
    effect == "Allow" && (resource == Json.str "*") &&
      (actions.any (· == "*") || (!notActs.isEmpty && !notActionExcludes notActs "iam:AttachUserPolicy"))

def transformManagedPolicyDoc (raw : Json) (accountId : String) (policyName : String := "") : Option ObsAsset :=
  let pv := getObj raw "PolicyVersion"
  let doc := getObj pv "Document"
  let stmtsRaw := getObj doc "Statement"
  let stmts := match stmtsRaw with
    | .arr a => a.toList
    | j => if j == .null then [] else [j]
  if stmts.isEmpty && policyName.isEmpty then none
  else
    let actions := extractPolicyActions stmts
    some (awsAsset
      ("arn:aws:iam::" ++ accountId ++ ":policy/" ++ policyName)
      "aws_iam_policy"
      (Json.mkObj [("identity", Json.mkObj [
        ("kind", .str "policy"),
        ("policy", Json.mkObj ([
          ("is_admin", .bool (isAdminPolicy stmts)),
          ("grants_s3_wildcard_resource", .bool (grantsS3WildcardResource stmts)),
          ("actions", Json.arr (actions.map Json.str).toArray)
        ] ++ notActionGrantsField stmts))
      ])]))

-- iam-role-tags.jq: annotated with RoleArn → merge asset
def transformIAMRoleTags (raw : Json) (roleArn : String := "") : Option ObsAsset :=
  let arn := match getOptStr raw "RoleArn" with | some s => s | none => roleArn
  if arn.isEmpty then none
  else
    let tags := getArr raw "Tags"
    let tagPairs := tags.filterMap fun t =>
      match getOptStr t "Key", getOptStr t "Value" with
      | some k, some v => some (k, Json.str v)
      | _, _ => none
    some (awsAsset arn "aws_iam_role"
      (Json.mkObj [("identity", Json.mkObj [
        ("tags", Json.mkObj tagPairs)
      ])]))

-- iam-group-inline.jq: GroupName-keyed → has_inline_policies
-- groupArn fallback: list-group-policies output lacks GroupName.
def transformIAMGroupInline (raw : Json) (account : String) (groupArn : String := "") : Option ObsAsset :=
  let name := match getOptStr raw "GroupName" with
    | some n => n
    | none => if groupArn.isEmpty then "" else
      match (groupArn.splitOn "/").getLast? with | some n => n | none => ""
  let arn := if groupArn.isEmpty then "arn:aws:iam::" ++ account ++ ":group/" ++ name else groupArn
  if name.isEmpty then none
  else
    let hasInline := (getArr raw "PolicyNames").length > 0
    some (awsAsset arn "aws_iam_group"
      (Json.mkObj [("identity", Json.mkObj [("group", Json.mkObj [
        ("has_inline_policies", .bool hasInline)
      ])])]))

-- iam-user-inline.jq: UserName-keyed → has_inline_policies
-- userArn fallback: list-user-policies output lacks UserName.
def transformIAMUserInline (raw : Json) (account : String) (userArn : String := "") : Option ObsAsset :=
  let name := match getOptStr raw "UserName" with
    | some n => n
    | none => if userArn.isEmpty then "" else
      match (userArn.splitOn "/").getLast? with | some n => n | none => ""
  let arn := if userArn.isEmpty then "arn:aws:iam::" ++ account ++ ":user/" ++ name else userArn
  if name.isEmpty then none
  else
    let hasInline := (getArr raw "PolicyNames").length > 0
    some (awsAsset arn "aws_iam_user"
      (Json.mkObj [("identity", Json.mkObj [("policies", Json.mkObj [
        ("has_inline_policies", .bool hasInline)
      ])])]))

-- role-inline: has_inline_policies on the role asset.
-- The file has only {"PolicyNames":[…]}; the role ARN comes from the caller.
def transformIAMRoleInline (raw : Json) (roleArn : String) : Option ObsAsset :=
  let hasInline := (getArr raw "PolicyNames").length > 0
  some (awsAsset roleArn "aws_iam_role"
    (Json.mkObj [("identity", Json.mkObj [("policies", Json.mkObj [
      ("has_inline_policies", .bool hasInline)
    ])])]))

-- iam-inline-policy.jq: inline policy document → shadow_logic signal
private def findNotAction (stmts : List Json) : Option Json :=
  stmts.find? fun stmt => (getObj stmt "NotAction") != .null

def transformIAMInlinePolicy (raw : Json) (account : String) : Option ObsAsset :=
  let principal := match getOptStr raw "UserName" with
    | some n => n
    | none => match getOptStr raw "GroupName" with
      | some n => n
      | none => match getOptStr raw "RoleName" with
        | some n => n
        | none => ""
  if principal.isEmpty then none
  else
    let policyName := (getOptStr raw "PolicyName").getD ""
    let stmtsRaw := getObj (getObj raw "PolicyDocument") "Statement"
    let stmts := match stmtsRaw with
      | .arr a => a.toList
      | j => if j == .null then [] else [j]
    let shadowLogic := match findNotAction stmts with
      | some na =>
        let notActionVal := getObj na "NotAction"
        let actions := match notActionVal with
          | .arr a => a.toList
          | .str s => [.str s]
          | _ => []
        Json.mkObj [
          ("has_not_action", .bool true),
          ("not_action_values", Json.arr actions.toArray),
          ("effect", match getOptStr na "Effect" with | some e => .str e | none => .null),
          ("resource", getObj na "Resource")
        ]
      | none => Json.mkObj [("has_not_action", .bool false)]
    let actions := extractPolicyActions stmts
    some (awsAsset
      ("arn:aws:iam::" ++ account ++ ":inline-policy/" ++ principal ++ "/" ++ policyName)
      "aws_iam_policy"
      (Json.mkObj [("identity", Json.mkObj [
        ("kind", .str "policy"),
        ("policy", Json.mkObj ([
          ("shadow_logic", shadowLogic),
          ("grants_s3_wildcard_resource", .bool (grantsS3WildcardResource stmts)),
          ("actions", Json.arr (actions.map Json.str).toArray)
        ] ++ notActionGrantsField stmts))
      ])]))

-- Self-tests

#guard grantsS3WildcardResource [Json.mkObj [("Effect", .str "Allow"),
  ("Action", .str "s3:*"), ("Resource", .str "*")]]
#guard grantsS3WildcardResource [Json.mkObj [("Effect", .str "Allow"),
  ("Action", Json.arr #[.str "s3:GetObject"]), ("Resource", Json.arr #[.str "arn:aws:s3:::*/*"])]]
#guard !grantsS3WildcardResource [Json.mkObj [("Effect", .str "Allow"),
  ("Action", .str "s3:*"), ("Resource", .str "arn:aws:s3:::my-bucket/*")]]
#guard !grantsS3WildcardResource [Json.mkObj [("Effect", .str "Allow"),
  ("Action", .str "ec2:*"), ("Resource", .str "*")]]
#guard !grantsS3WildcardResource [Json.mkObj [("Effect", .str "Deny"),
  ("Action", .str "s3:*"), ("Resource", .str "*")]]

#guard
  let raw := Json.mkObj [("Roles", Json.arr #[
    Json.mkObj [
      ("RoleName", .str "MyRole"),
      ("Arn", .str "arn:aws:iam::123:role/MyRole"),
      ("AssumeRolePolicyDocument", Json.mkObj [("Statement", Json.arr #[])])
    ],
    Json.mkObj [
      ("RoleName", .str "AWSServiceRoleForSSO"),
      ("Arn", .str "arn:aws:iam::123:role/AWSServiceRoleForSSO"),
      ("AssumeRolePolicyDocument", Json.mkObj [("Statement", Json.arr #[])])
    ]
  ])]
  match transformIAMRoles raw with
  | [a] => a.id == "arn:aws:iam::123:role/MyRole" && a.assetType == "aws_iam_role"
  | _ => false

-- The trust document is emitted verbatim (compressed) for Stave's policy export.
#guard
  let trust := Json.mkObj [("Statement", Json.arr #[Json.mkObj [
    ("Effect", .str "Allow"), ("Action", .str "sts:AssumeRole"),
    ("Principal", Json.mkObj [("AWS", .str "arn:aws:iam::123:user/dev")])]])]
  let raw := Json.mkObj [("Roles", Json.arr #[Json.mkObj [
    ("RoleName", .str "R"), ("Arn", .str "arn:aws:iam::123:role/R"),
    ("AssumeRolePolicyDocument", trust)]])]
  match transformIAMRoles raw with
  | [a] => ((a.properties.getObjValD "identity").getObjValD "trust_policy_json") == .str trust.compress
  | _ => false

#guard
  let raw := Json.mkObj [("Users", Json.arr #[
    Json.mkObj [("UserName", .str "alice"), ("Arn", .str "arn:aws:iam::123:user/alice")]
  ])]
  match transformIAMUsers raw with
  | [a] => a.assetType == "aws_iam_user" && a.vendor == "aws"
  | _ => false

#guard
  let raw := Json.mkObj [
    ("RoleArn", .str "arn:aws:iam::123:role/Admin"),
    ("AttachedPolicies", Json.arr #[
      Json.mkObj [("PolicyArn", .str "arn:aws:iam::aws:policy/AdministratorAccess")]
    ])
  ]
  match transformIAMRoleAttachedPolicies raw with
  | some a => a.id == "arn:aws:iam::123:role/Admin" && a.vendor == "aws"
  | none => false

-- No RoleArn → none
#guard (transformIAMRoleAttachedPolicies (Json.mkObj [])).isNone
#guard (transformIAMRoleTags (Json.mkObj [])).isNone

-- iam-access-keys: `aws iam list-access-keys --user-name U` → access key hygiene
-- on the user asset. IAM user access keys never expire, so a user holding an
-- active key has a credential without an expiry (CTL.IAM.CRED.EXPIRY.001).

/-- Days since 1970-01-01 for a proleptic Gregorian date (Hinnant's days_from_civil). -/
def daysFromCivil (y m d : Int) : Int :=
  let y := if m ≤ 2 then y - 1 else y
  let era := (if y ≥ 0 then y else y - 399) / 400
  let yoe := y - era * 400
  let mp := (m + 9) % 12
  let doy := (153 * mp + 2) / 5 + d - 1
  let doe := yoe * 365 + yoe / 4 - yoe / 100 + doy
  era * 146097 + doe - 719468

/-- Day number of an ISO-8601 timestamp's date part (`YYYY-MM-DD…`). -/
def isoDay? (ts : String) : Option Int :=
  match (ts.take 10).toString.splitOn "-" with
  | [y, m, d] =>
    match y.toNat?, m.toNat?, d.toNat? with
    | some y, some m, some d =>
      if m ≥ 1 && m ≤ 12 && d ≥ 1 && d ≤ 31 then some (daysFromCivil y m d) else none
    | _, _, _ => none
  | _ => none

/-- Keys older than this many days are stale (CTL.IAM.CRED.ROTATION.001). -/
def accessKeyMaxAgeDays : Int := 90

/-- `userArn` comes from the caller (the file name), because the response
    names the user only inside each key entry and not at all when there are
    no keys. `asOf` is the snapshot's capture time: key age is measured
    against it. -/
def transformIAMUserAccessKeys (raw : Json) (userArn : String) (asOf : String) : Option ObsAsset :=
  if userArn.isEmpty || (getObj raw "AccessKeyMetadata") == .null then none
  else
    let keys := getArr raw "AccessKeyMetadata"
    let active := keys.filter fun k => getOptStr k "Status" == some "Active"
    let now := isoDay? asOf
    let ageDays (k : Json) : Option Int :=
      match now, (getOptStr k "CreateDate").bind isoDay? with
      | some n, some c => some (n - c)
      | _, _ => none
    let stale := active.any fun k => match ageDays k with
      | some a => a > accessKeyMaxAgeDays
      | none => false
    let oldest := (active.filterMap ageDays).foldl max 0
    let credentials := if active.isEmpty then [] else
      [("credentials", Json.mkObj [("has_expiry", .bool false)])]
    some (awsAsset userArn "aws_iam_user"
      (Json.mkObj [("identity", Json.mkObj ([
        ("kind", .str "user"),
        ("access_keys", Json.mkObj [
          ("total_count", .num keys.length),
          ("active_count", .num active.length),
          ("has_stale_key", .bool stale),
          ("oldest_active_key_age_days", .num (Lean.JsonNumber.fromInt oldest))
        ])
      ] ++ credentials))]))

#guard daysFromCivil 1970 1 1 == 0
#guard daysFromCivil 2026 1 1 - daysFromCivil 2025 1 1 == 365
#guard isoDay? "2026-12-02T15:27:23.984000+00:00" == some (daysFromCivil 2026 12 2)
#guard isoDay? "not-a-date" == none

-- Two active keys, one older than 90 days at capture time
#guard
  let k (date status : String) := Json.mkObj [("Status", .str status), ("CreateDate", .str date)]
  let raw := Json.mkObj [("AccessKeyMetadata", Json.arr #[k "2025-06-01T00:00:00Z" "Active",
    k "2025-12-30T00:00:00Z" "Active", k "2024-01-01T00:00:00Z" "Inactive"])]
  match transformIAMUserAccessKeys raw "arn:aws:iam::1:user/u" "2026-01-01T12:00:00Z" with
  | some a =>
    let ak := getObj (getObj a.properties "identity") "access_keys"
    getOptNat ak "active_count" == some 2 && getOptNat ak "total_count" == some 3 &&
    getOptBool ak "has_stale_key" == some true &&
    getOptBool (getObj (getObj a.properties "identity") "credentials") "has_expiry" == some false
  | none => false

-- No keys: counts are zero and no credential-expiry claim is made
#guard
  match transformIAMUserAccessKeys (Json.mkObj [("AccessKeyMetadata", Json.arr #[])]) "arn:aws:iam::1:user/u" "2026-01-01T12:00:00Z" with
  | some a =>
    getOptNat (getObj (getObj a.properties "identity") "access_keys") "active_count" == some 0 &&
    getObj (getObj a.properties "identity") "credentials" == .null
  | none => false

-- Not a list-access-keys response
#guard (transformIAMUserAccessKeys (Json.mkObj []) "arn:aws:iam::1:user/u" "2026-01-01T12:00:00Z").isNone

-- Cross-account trust
#guard principalAccount? "arn:aws:iam::999888777666:root" == some "999888777666"
#guard principalAccount? "999888777666" == some "999888777666"
#guard principalAccount? "*" == none

#guard
  let doc (cond : Json) := Json.mkObj [("Statement", Json.arr #[Json.mkObj [
    ("Effect", .str "Allow"),
    ("Principal", Json.mkObj [("AWS", .str "arn:aws:iam::999888777666:root")]),
    ("Action", .str "sts:AssumeRole"), ("Condition", cond)]])]
  crossAccountTrust (doc .null) "000000000000" == (true, true, true) &&
  crossAccountTrust (doc (Json.mkObj [("StringEquals", Json.mkObj [("sts:ExternalId", .str "x")])])) "000000000000"
    == (true, true, false) &&
  -- same-account root is not cross-account
  crossAccountTrust (doc .null) "999888777666" == (false, false, false)

-- Managed policy versions (CTL.IAM.POLICY.VERSIONS.*) ------------------------
-- policy-versions-<name>.json : `aws iam list-policy-versions`
-- policy-version-<name>-<id>.json : `aws iam get-policy-version` for one version
-- Both merge onto the aws_iam_policy asset arn:aws:iam::<acct>:policy/<name>.
-- Main joins them to the users that attach the policy.

/-- `list-policy-versions` → identity.policy.version_count on the policy. -/
def transformPolicyVersionList (raw : Json) (accountId policyName : String) : Option ObsAsset :=
  if policyName.isEmpty || (getObj raw "Versions") == .null then none
  else
    let versions := getArr raw "Versions"
    let defaultId := (versions.find? fun v => getOptBool v "IsDefaultVersion" == some true).bind
      (getOptStr · "VersionId")
    some (awsAsset ("arn:aws:iam::" ++ accountId ++ ":policy/" ++ policyName) "aws_iam_policy"
      (Json.mkObj [("identity", Json.mkObj [
        ("kind", .str "policy"),
        ("policy", Json.mkObj ([("version_count", .num versions.length)] ++
          (match defaultId with | some d => [("default_version_id", .str d)] | none => [])))
      ])]))

/-- Allow-statement actions of a policy document (string or list). -/
def allowActions (doc : Json) : List String :=
  let stmts := match getObj doc "Statement" with
    | .arr a => a.toList
    | .null => []
    | j => [j]
  stmts.flatMap fun st =>
    if getOptStr st "Effect" != some "Allow" then []
    else match getObj st "Action" with
      | .str s => [s]
      | .arr a => a.toList.filterMap fun j => match j with | .str s => some s | _ => none
      | _ => []

/-- One `get-policy-version` response. The file name gives `<name>-<VersionId>`;
    the version ID is read from the response, and stripped from the end of
    `nameAndVersion` to get the policy name. -/
def transformPolicyVersion (raw : Json) (accountId nameAndVersion : String) : Option ObsAsset :=
  let pv := getObj raw "PolicyVersion"
  match getOptStr pv "VersionId" with
  | none => none
  | some vid =>
    let suffix := "-" ++ vid
    if !nameAndVersion.endsWith suffix then none
    else
      let name := (nameAndVersion.dropEnd suffix.length).toString
      let isDefault := (getOptBool pv "IsDefaultVersion").getD false
      let actions := allowActions (getObj pv "Document")
      some (awsAsset ("arn:aws:iam::" ++ accountId ++ ":policy/" ++ name) "aws_iam_policy"
        (Json.mkObj [("identity", Json.mkObj [
          ("kind", .str "policy"),
          ("policy", Json.mkObj [("versions", Json.mkObj [(vid, Json.mkObj [
            ("is_default", .bool isDefault),
            ("actions", Json.arr (actions.map Json.str).toArray)
          ])])])
        ])]))

#guard
  let raw := Json.mkObj [("Versions", Json.arr #[
    Json.mkObj [("VersionId", .str "v2"), ("IsDefaultVersion", .bool true)],
    Json.mkObj [("VersionId", .str "v1"), ("IsDefaultVersion", .bool false)]])]
  match transformPolicyVersionList raw "1" "p" with
  | some a => getOptNat (getObj (getObj a.properties "identity") "policy") "version_count" == some 2
  | none => false

#guard
  let raw := Json.mkObj [("PolicyVersion", Json.mkObj [("VersionId", .str "v1"),
    ("IsDefaultVersion", .bool false),
    ("Document", Json.mkObj [("Statement", Json.mkObj [("Effect", .str "Allow"),
      ("Action", .str "*"), ("Resource", .str "*")])])])]
  match transformPolicyVersion raw "1" "my-policy-v1" with
  | some a => a.id == "arn:aws:iam::1:policy/my-policy"
  | none => false

-- NotAction grants everything it does not exclude.
#guard extractNotActionGrants [Json.mkObj [("Effect", .str "Allow"), ("NotAction", .str "s3:*"), ("Resource", .str "*")]] == [["s3:*"]]
#guard extractNotActionGrants [Json.mkObj [("Effect", .str "Deny"), ("NotAction", .str "s3:*")]] == []
#guard isAdminPolicy [Json.mkObj [("Effect", .str "Allow"), ("NotAction", .str "s3:*"), ("Resource", .str "*")]] == true
#guard isAdminPolicy [Json.mkObj [("Effect", .str "Allow"), ("NotAction", .str "iam:*"), ("Resource", .str "*")]] == false
