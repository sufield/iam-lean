import Stave.Extract.IAM

/-! Leaked-key and root-credential facts (AWS Security Digest #275):

- `aws iam get-account-summary` → `aws_iam_account` with
  `identity.root.has_access_keys` (CTL.IAM.ROOT.ACCESSKEY.001).
- `aws iam get-credential-report` → `identity.credentials.unused_days` on each
  user (CTL.IAM.CRED.UNUSED45.001) and the root user's keys on `aws_iam_account`.
- `aws organizations describe-organization` → `aws_organization` with
  `identity.management_account.has_workload_principals`
  (CTL.IAM.ORG.MGMT.PRINCIPALS.001), when the captured account is the
  management account.

The quarantine-policy fact (CTL.IAM.POLICY.QUARANTINE.001) is set by
`transformIAMUserAttachedPolicies` in IAM.lean. -/

open Lean (Json)

/-- The account's root user: one `aws_iam_account` asset per account. -/
def rootAccountArn (accountId : String) : String := s!"arn:aws:iam::{accountId}:root"

def transformAccountSummary (raw : Json) (accountId : String) : Option ObsAsset :=
  match (getObj raw "SummaryMap"), getOptNat (getObj raw "SummaryMap") "AccountAccessKeysPresent" with
  | .null, _ => none
  | _, none => none
  | _, some n => some (awsAsset (rootAccountArn accountId) "aws_iam_account"
      (Json.mkObj [("identity", Json.mkObj [
        ("kind", .str "account"),
        ("root", Json.mkObj [("has_access_keys", .bool (n > 0))])])]))

/-- Decode standard base64 (with or without padding); `none` on any other character. -/
def base64Decode? (s : String) : Option String := do
  let alphabet := "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/".toList
  let chars := s.toList.filter (fun c => c != '=' && c != '\n' && c != '\r')
  let vals ← chars.mapM fun c => alphabet.idxOf? c
  let rec go : List Nat → List UInt8
    | a :: b :: c :: d :: rest =>
      let n := a * 262144 + b * 4096 + c * 64 + d
      (n / 65536 % 256).toUInt8 :: (n / 256 % 256).toUInt8 :: (n % 256).toUInt8 :: go rest
    | [a, b, c] => let n := a * 262144 + b * 4096 + c * 64
      [(n / 65536 % 256).toUInt8, (n / 256 % 256).toUInt8]
    | [a, b] => let n := a * 262144 + b * 4096
      [(n / 65536 % 256).toUInt8]
    | _ => []
  String.fromUTF8? (ByteArray.mk (go vals).toArray)

#guard base64Decode? "dXNlcixhcm4K" == some "user,arn\n"
#guard base64Decode? "YQ==" == some "a"
#guard base64Decode? "a!b" == none

/-- Credential-report rows as header → value maps. The report's fields hold no
    commas or quotes (names, ARNs, timestamps, true/false, N/A). -/
def credentialReportRows (csv : String) : List (List (String × String)) :=
  match (csv.splitOn "\n").filter (!·.isEmpty) with
  | [] => []
  | hdr :: rows =>
    let names := hdr.splitOn ","
    rows.map fun r => names.zip (r.splitOn ",")

private def field (row : List (String × String)) (k : String) : String :=
  ((row.find? (·.1 == k)).map (·.2)).getD ""

/-- Days the least recently used active credential has gone unused (CIS 1.12):
    for each active password or access key, days since its last use, or since it
    was set or rotated if never used. 0 when no credential is active. -/
def unusedDays (row : List (String × String)) (today : Int) : Int :=
  let since (used set : String) : Option Int :=
    match isoDay? used with
    | some d => some d
    | none => match isoDay? set with
      | some d => some d
      | none => isoDay? (field row "user_creation_time")
  let creds :=
    (if field row "password_enabled" == "true" then
      [since (field row "password_last_used") (field row "password_last_changed")] else []) ++
    (["1", "2"].filterMap fun n =>
      if field row s!"access_key_{n}_active" == "true" then
        some (since (field row s!"access_key_{n}_last_used_date") (field row s!"access_key_{n}_last_rotated"))
      else none)
  (creds.filterMap id).foldl (fun acc d => max acc (today - d)) 0

/-- `aws iam get-credential-report` (Content is the base64 CSV). `asOf` is the
    snapshot's capture time: unused days are measured against it. -/
def transformCredentialReport (raw : Json) (accountId asOf : String) : List ObsAsset :=
  match getOptStr raw "Content", isoDay? asOf with
  | some content, some today =>
    match base64Decode? content with
    | none => []
    | some csv => (credentialReportRows csv).filterMap fun row =>
      if field row "user" == "<root_account>" then
        let hasKeys := field row "access_key_1_active" == "true" || field row "access_key_2_active" == "true"
        some (awsAsset (rootAccountArn accountId) "aws_iam_account"
          (Json.mkObj [("identity", Json.mkObj [
            ("kind", .str "account"),
            ("root", Json.mkObj [("has_access_keys", .bool hasKeys)])])]))
      else if (field row "arn").isEmpty then none
      else some (awsAsset (field row "arn") "aws_iam_user"
          (Json.mkObj [("identity", Json.mkObj [
            ("kind", .str "user"),
            ("credentials", Json.mkObj [
              ("unused_days", .num (Lean.JsonNumber.fromInt (unusedDays row today)))])])]))
  | _, _ => []

/-- Role paths AWS creates and manages: service-linked and IAM Identity Center roles. -/
def awsManagedRolePath (path : String) : Bool :=
  "/aws-service-role/".isPrefixOf path || "/aws-reserved/".isPrefixOf path

/-- `aws organizations describe-organization`, when `accountId` is the management
    account. Workload principals: any IAM user, or any role outside the paths AWS
    manages (break-glass roles count too; the response can't tell them apart).
    `users` and `roles` are the captured list-users and list-roles items. -/
def transformOrganization (raw : Json) (accountId : String) (users roles : List Json) : Option ObsAsset :=
  let org := getObj raw "Organization"
  match getOptStr org "Arn", getOptStr org "MasterAccountId" with
  | some arn, some mgmt =>
    if mgmt != accountId then none
    else
      let workloadRoles := roles.filter fun r => !awsManagedRolePath ((getOptStr r "Path").getD "/")
      some (awsAsset arn "aws_organization"
        (Json.mkObj [("identity", Json.mkObj [
          ("kind", .str "organization"),
          ("management_account", Json.mkObj [
            ("has_workload_principals", .bool (!users.isEmpty || !workloadRoles.isEmpty))])])]))
  | _, _ => none

-- Self-tests

#guard (transformAccountSummary (Json.mkObj [("SummaryMap", Json.mkObj [("AccountAccessKeysPresent", .num 1)])]) "1").map (·.id)
  == some "arn:aws:iam::1:root"

#guard unusedDays [("password_enabled", "true"), ("password_last_used", "2026-12-10T00:00:00+00:00"),
    ("access_key_1_active", "true"), ("access_key_1_last_used_date", "N/A"),
    ("access_key_1_last_rotated", "2026-09-01T00:00:00+00:00")] (daysFromCivil 2026 12 13) == 103

#guard unusedDays [("password_enabled", "false"), ("access_key_1_active", "false")] (daysFromCivil 2026 12 13) == 0

#guard (transformOrganization (Json.mkObj [("Organization", Json.mkObj [
    ("Arn", .str "arn:aws:organizations::2:organization/o-x"), ("MasterAccountId", .str "2")])]) "1" [] []).isNone
