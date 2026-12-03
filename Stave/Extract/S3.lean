import Stave.Extract.Asset

/-! S3 transforms — 4 jq filter equivalents:
  s3-buckets, s3-encryption, s3-public-access-block, s3-tags.
  Enrichment assets (encryption/PAB/tags) merge onto the base bucket by id. -/

open Lean (Json)

-- s3-buckets.jq: .Buckets[] → one aws_s3_bucket per bucket
def transformS3Buckets (raw : Json) : List ObsAsset :=
  (getArr raw "Buckets").filterMap fun bucket =>
    match getOptStr bucket "Name" with
    | some name => some (awsAsset
        ("arn:aws:s3:::" ++ name)
        "aws_s3_bucket"
        (Json.mkObj [("storage", Json.mkObj [
          ("kind", .str "bucket"),
          ("name", .str name)
        ])]))
    | none => none

-- s3-encryption.jq: per-bucket encryption → merge asset
-- bucket param: fallback when JSON lacks the Bucket field (real AWS CLI output)
def transformS3Encryption (raw : Json) (bucket : String := "") : Option ObsAsset :=
  let b := match getOptStr raw "Bucket" with | some s => s | none => bucket
  if b.isEmpty then none
  else
    let rules := getArr (getObj raw "ServerSideEncryptionConfiguration") "Rules"
    let enc := match rules.head? with
      | some r => getObj r "ApplyServerSideEncryptionByDefault"
      | none => .null
    let algo := match getOptStr enc "SSEAlgorithm" with | some a => a | none => "none"
    let kmsKey := match getOptStr enc "KMSMasterKeyID" with | some k => Json.str k | none => .null
    let atRestEnabled := algo != "none"
    some (awsAsset
      ("arn:aws:s3:::" ++ b)
      "aws_s3_bucket"
      (Json.mkObj [("storage", Json.mkObj [
        ("encryption", Json.mkObj [
          ("algorithm", .str algo),
          ("kms_key_id", kmsKey),
          ("at_rest_enabled", .bool atRestEnabled)
        ])
      ])]))

-- s3-public-access-block.jq: per-bucket PAB → merge asset
def transformS3PublicAccessBlock (raw : Json) (bucket : String := "") : Option ObsAsset :=
  let b := match getOptStr raw "Bucket" with | some s => s | none => bucket
  if b.isEmpty then none
  else
    let pab := getObj raw "PublicAccessBlockConfiguration"
    let bpa := (getOptBool pab "BlockPublicAcls").getD false
    let bpp := (getOptBool pab "BlockPublicPolicy").getD false
    let ipa := (getOptBool pab "IgnorePublicAcls").getD false
    let rpb := (getOptBool pab "RestrictPublicBuckets").getD false
    some (awsAsset
      ("arn:aws:s3:::" ++ b)
      "aws_s3_bucket"
      (Json.mkObj [("storage", Json.mkObj [
        ("controls", Json.mkObj [
          ("public_access_block", Json.mkObj [
            ("block_public_acls", .bool bpa),
            ("block_public_policy", .bool bpp),
            ("ignore_public_acls", .bool ipa),
            ("restrict_public_buckets", .bool rpb)
          ]),
          ("public_access_fully_blocked", .bool (bpa && bpp && ipa && rpb))
        ]),
        -- RestrictPublicBuckets voids public-principal policy grants.
        ("prefix_exposure", Json.mkObj [
          ("identity_read_blocked", .bool rpb)
        ])
      ])]))

-- s3-tags.jq: per-bucket tags → merge asset
def transformS3Tags (raw : Json) (bucket : String := "") : Option ObsAsset :=
  let b := match getOptStr raw "Bucket" with | some s => s | none => bucket
  if b.isEmpty then none
  else
    let tagSet := getArr raw "TagSet"
    let tagPairs := tagSet.filterMap fun t =>
      match getOptStr t "Key", getOptStr t "Value" with
      | some k, some v => some (k, Json.str v)
      | _, _ => none
    some (awsAsset
      ("arn:aws:s3:::" ++ b)
      "aws_s3_bucket"
      (Json.mkObj [("storage", Json.mkObj [
        ("tags", Json.mkObj tagPairs)
      ])]))

-- s3-ownership: `get-bucket-ownership-controls` → storage.object_ownership.rule
-- (CTL.S3.OWNERSHIP.001). A bucket without ownership controls returns an error,
-- captured as `{}`: no rule is emitted, and Stave treats the missing rule as
-- unsafe, which matches AWS (no controls means ObjectWriter behaviour).
def transformS3Ownership (raw : Json) (bucket : String := "") : Option ObsAsset :=
  if bucket.isEmpty then none
  else
    let rule := (getArr (getObj raw "OwnershipControls") "Rules").head?.bind
      (getOptStr · "ObjectOwnership")
    match rule with
    | none => none
    | some r => some (awsAsset ("arn:aws:s3:::" ++ bucket) "aws_s3_bucket"
        (Json.mkObj [("storage", Json.mkObj [
          ("object_ownership", Json.mkObj [("rule", .str r)])
        ])]))

#guard
  let raw := Json.mkObj [("OwnershipControls", Json.mkObj [("Rules",
    Json.arr #[Json.mkObj [("ObjectOwnership", .str "BucketOwnerEnforced")]])])]
  match transformS3Ownership raw "b" with
  | some a => getOptStr (getObj (getObj a.properties "storage") "object_ownership") "rule" == some "BucketOwnerEnforced"
  | none => false
#guard (transformS3Ownership (Json.mkObj []) "b").isNone

-- s3-versioning: per-bucket versioning status → merge asset
def transformS3Versioning (raw : Json) (bucket : String := "") : Option ObsAsset :=
  let b := match getOptStr raw "Bucket" with | some s => s | none => bucket
  if b.isEmpty then none
  else
    let status := (getOptStr raw "Status").getD ""
    let mfaDelete := (getOptStr raw "MFADelete").getD ""
    some (awsAsset
      ("arn:aws:s3:::" ++ b)
      "aws_s3_bucket"
      (Json.mkObj [("storage", Json.mkObj [
        ("versioning", Json.mkObj [
          ("enabled", .bool (status == "Enabled")),
          ("mfa_delete", .bool (mfaDelete == "Enabled"))
        ])
      ])]))

-- s3-logging: per-bucket logging config → merge asset
def transformS3Logging (raw : Json) (bucket : String := "") : Option ObsAsset :=
  let b := match getOptStr raw "Bucket" with | some s => s | none => bucket
  if b.isEmpty then none
  else
    let loggingEnabled := getObj raw "LoggingEnabled"
    some (awsAsset
      ("arn:aws:s3:::" ++ b)
      "aws_s3_bucket"
      (Json.mkObj [("storage", Json.mkObj [
        ("logging", Json.mkObj [
          ("enabled", .bool (loggingEnabled != .null))
        ])
      ])]))

-- s3-policy helpers ---------------------------------------------------------

/-- A JSON value that is a string or an array of strings, as a list. -/
private def strOrArr (j : Json) : List String :=
  match j with
  | .str s => [s]
  | .arr a => a.toList.filterMap fun x => match x with | .str s => some s | _ => none
  | _ => []

/-- Statements of a bucket policy. Accepts the AWS CLI shape
    `{"Policy": "<json string>"}` and an already-decoded policy document
    `{"Statement": ...}`. `Statement` may be one object or an array. -/
def s3PolicyStatements (raw : Json) : List Json :=
  let doc := match getOptStr raw "Policy" with
    | some str => match Json.parse str with
      | .ok j => j
      | .error _ => .null
    | none => raw
  match doc.getObjValAs? Json "Statement" with
  | .ok (.arr a) => a.toList
  | .ok (.obj o) => [.obj o]
  | _ => []

/-- Principal grants anonymous access: `"*"`, `{"AWS": "*"}` or an AWS list containing `"*"`. -/
private def isPublicPrincipal (stmt : Json) : Bool :=
  let p := getObj stmt "Principal"
  match p with
  | .str "*" => true
  | _ => (strOrArr (getObj p "AWS")).any (· == "*")

/-- Action list covers s3:GetObject. -/
private def grantsGetObject (stmt : Json) : Bool :=
  (strOrArr (getObj stmt "Action")).any fun a =>
    let a := a.toLower
    a == "*" || a == "s3:*" || a == "s3:getobject" || a == "s3:get*" || a == "s3:getobject*"

/-- Statement has a non-empty Condition block (e.g. aws:SourceIp, aws:SourceVpce),
    so it does not grant unconditional public access. -/
private def hasCondition (stmt : Json) : Bool :=
  match getObj stmt "Condition" with
  | .obj o => o.size > 0
  | _ => false

/-- Object-key scope a resource ARN grants within `bucket`, as a prefix that
    Stave's `ObjectPrefix.Matches` understands. `bucket/*` → `"*"`,
    `bucket/invoices/*` → `"invoices/"`. A partial key (`invoices/2026*`,
    `secrets/env.prod`) widens to its enclosing folder, so a partial grant
    inside a protected prefix still counts as exposing it. -/
def s3ResourceScope (bucket arn : String) : Option String :=
  let base := "arn:aws:s3:::" ++ bucket ++ "/"
  if arn == "*" || arn == "arn:aws:s3:::*" || arn == "arn:aws:s3:::*/*" then some "*"
  else if !arn.startsWith base then none
  else
    let rest := (arn.drop base.length).toString
    let beforeWild := String.ofList (rest.toList.takeWhile fun c => c != '*' && c != '?')
    let chars := beforeWild.toList
    let upToSlash := match chars.reverse.dropWhile (· != '/') with
      | [] => ""
      | r => String.ofList r.reverse
    if upToSlash.isEmpty then some "*" else some upToSlash

/-- Unconditional public `s3:GetObject` grants as (scope, statement id) pairs. -/
def s3PublicReadGrants (bucket : String) (stmts : List Json) : List (String × String) :=
  let indexed := stmts.zipIdx
  indexed.foldl (init := []) fun acc (stmt, i) =>
    let effect := (getOptStr stmt "Effect").getD ""
    if effect != "Allow" || !isPublicPrincipal stmt || !grantsGetObject stmt || hasCondition stmt then acc
    else
      let sid := match getOptStr stmt "Sid" with
        | some s => if s.isEmpty then s!"Statement[{i}]" else s
        | none => s!"Statement[{i}]"
      let scopes := (strOrArr (getObj stmt "Resource")).filterMap (s3ResourceScope bucket)
      scopes.foldl (init := acc) fun acc' sc =>
        if acc'.any (·.1 == sc) then acc' else acc' ++ [(sc, sid)]

-- s3-policy: per-bucket policy → derive in_transit_enforced and prefix_exposure.
-- in_transit_enforced: a Deny statement with Condition.Bool["aws:SecureTransport"] == "false".
-- prefix_exposure: identity (policy) evidence for Stave's prefix_exposure controls
-- (CTL.S3.PUBLIC.PREFIX.001). A captured policy file — including `{}` for a bucket
-- with no policy — counts as evidence; identity_read_blocked comes from the PAB file.
def transformS3BucketPolicy (raw : Json) (bucket : String := "") : Option ObsAsset :=
  let b := match getOptStr raw "Bucket" with | some s => s | none => bucket
  if b.isEmpty then none
  else
    let stmts := s3PolicyStatements raw
    let hasTlsDeny := stmts.any fun stmt =>
      let effect := (getOptStr stmt "Effect").getD ""
      let condBool := getObj (getObj stmt "Condition") "Bool"
      let secureTransport := (strOrArr (getObj condBool "aws:SecureTransport")).map (·.toLower)
      effect == "Deny" && secureTransport.contains "false"
    let grants := s3PublicReadGrants b stmts
    some (awsAsset
      ("arn:aws:s3:::" ++ b)
      "aws_s3_bucket"
      (Json.mkObj [("storage", Json.mkObj [
        ("encryption", Json.mkObj [
          ("in_transit_enforced", .bool hasTlsDeny)
        ]),
        ("prefix_exposure", Json.mkObj [
          ("has_identity_evidence", .bool true),
          ("identity_read_scopes", Json.arr (grants.map (fun g => Json.str g.1)).toArray),
          ("identity_source_by_scope", Json.mkObj (grants.map fun g => (g.1, Json.str g.2)))
        ])
      ])]))

-- s3-lifecycle: per-bucket lifecycle config → merge asset
def transformS3Lifecycle (raw : Json) (bucket : String := "") : Option ObsAsset :=
  let b := match getOptStr raw "Bucket" with | some s => s | none => bucket
  if b.isEmpty then none
  else
    let rules := getArr raw "Rules"
    let hasLifecycle := !rules.isEmpty
    -- An enabled rule with AbortIncompleteMultipartUpload cleans up abandoned
    -- multipart uploads (CTL.S3.LIFECYCLE.MULTIPART.001).
    let abortsMultipart := rules.any fun r =>
      getOptStr r "Status" == some "Enabled" &&
      (getOptNat (getObj r "AbortIncompleteMultipartUpload") "DaysAfterInitiation").isSome
    some (awsAsset
      ("arn:aws:s3:::" ++ b)
      "aws_s3_bucket"
      (Json.mkObj [("storage", Json.mkObj [
        ("lifecycle", Json.mkObj [
          ("enabled", .bool hasLifecycle),
          ("aborts_incomplete_multipart", .bool abortsMultipart)
        ])
      ])]))

#guard
  let rule := Json.mkObj [("Status", .str "Enabled"),
    ("AbortIncompleteMultipartUpload", Json.mkObj [("DaysAfterInitiation", (7 : Nat))])]
  match transformS3Lifecycle (Json.mkObj [("Rules", Json.arr #[rule])]) "b" with
  | some a => getOptBool (getObj (getObj a.properties "storage") "lifecycle") "aborts_incomplete_multipart" == some true
  | none => false
#guard
  match transformS3Lifecycle (Json.mkObj []) "b" with
  | some a => getOptBool (getObj (getObj a.properties "storage") "lifecycle") "aborts_incomplete_multipart" == some false
  | none => false

-- Core lemma: awsAsset always produces correct vendor and type
theorem awsAsset_vendor (id t : String) (p : Json) :
    (awsAsset id t p).vendor = "aws" := rfl

theorem awsAsset_assetType (id t : String) (p : Json) :
    (awsAsset id t p).assetType = t := rfl

-- Self-tests with concrete JSON

#guard
  let raw := Json.mkObj [("Buckets", Json.arr #[
    Json.mkObj [("Name", .str "my-bucket")]
  ])]
  match transformS3Buckets raw with
  | [a] => a.id == "arn:aws:s3:::my-bucket" &&
            a.assetType == "aws_s3_bucket" &&
            a.vendor == "aws"
  | _ => false

#guard
  let raw := Json.mkObj [
    ("Bucket", .str "test-bucket"),
    ("PublicAccessBlockConfiguration", Json.mkObj [
      ("BlockPublicAcls", .bool true),
      ("BlockPublicPolicy", .bool true),
      ("IgnorePublicAcls", .bool true),
      ("RestrictPublicBuckets", .bool true)
    ])
  ]
  match transformS3PublicAccessBlock raw with
  | some a => a.id == "arn:aws:s3:::test-bucket" && a.vendor == "aws"
  | none => false

#guard
  let raw := Json.mkObj [
    ("Bucket", .str "test-bucket"),
    ("PublicAccessBlockConfiguration", Json.mkObj [
      ("BlockPublicAcls", .bool true),
      ("BlockPublicPolicy", .bool false),
      ("IgnorePublicAcls", .bool true),
      ("RestrictPublicBuckets", .bool true)
    ])
  ]
  match transformS3PublicAccessBlock raw with
  | some a => a.vendor == "aws"
  | none => false

#guard
  let raw := Json.mkObj [
    ("Bucket", .str "tagged-bucket"),
    ("TagSet", Json.arr #[
      Json.mkObj [("Key", .str "env"), ("Value", .str "prod")],
      Json.mkObj [("Key", .str "team"), ("Value", .str "security")]
    ])
  ]
  match transformS3Tags raw with
  | some a => a.id == "arn:aws:s3:::tagged-bucket"
  | none => false

-- Missing bucket name → none
#guard (transformS3Encryption (Json.mkObj [])).isNone
#guard (transformS3PublicAccessBlock (Json.mkObj [])).isNone
#guard (transformS3Tags (Json.mkObj [])).isNone

-- Bucket policy: AWS CLI `{"Policy": "<string>"}` shape is decoded
#guard
  let pol := "{\"Statement\":[{\"Sid\":\"Pub\",\"Effect\":\"Allow\",\"Principal\":\"*\",\"Action\":\"s3:GetObject\",\"Resource\":\"arn:aws:s3:::b/invoices/*\"}]}"
  s3PublicReadGrants "b" (s3PolicyStatements (Json.mkObj [("Policy", .str pol)])) == [("invoices/", "Pub")]

-- Account-scoped principal is not public
#guard
  let stmt := Json.mkObj [("Effect", .str "Allow"),
    ("Principal", Json.mkObj [("AWS", .str "arn:aws:iam::123456789012:root")]),
    ("Action", .str "s3:GetObject"), ("Resource", .str "arn:aws:s3:::b/secrets/*")]
  s3PublicReadGrants "b" [stmt] == []

-- Conditioned public grant is not unconditional public access
#guard
  let stmt := Json.mkObj [("Effect", .str "Allow"), ("Principal", .str "*"),
    ("Action", .str "s3:GetObject"), ("Resource", .str "arn:aws:s3:::b/*"),
    ("Condition", Json.mkObj [("IpAddress", Json.mkObj [("aws:SourceIp", .str "10.0.0.0/8")])])]
  s3PublicReadGrants "b" [stmt] == []

#guard s3ResourceScope "b" "arn:aws:s3:::b/*" == some "*"
#guard s3ResourceScope "b" "arn:aws:s3:::b/invoices/*" == some "invoices/"
#guard s3ResourceScope "b" "arn:aws:s3:::b/invoices/2026*" == some "invoices/"
#guard s3ResourceScope "b" "arn:aws:s3:::b/secrets/env.prod" == some "secrets/"
#guard s3ResourceScope "b" "arn:aws:s3:::b" == none
#guard s3ResourceScope "b" "arn:aws:s3:::other/*" == none
