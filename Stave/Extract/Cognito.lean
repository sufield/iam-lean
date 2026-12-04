import Stave.Extract.Asset

/-! Cognito: `cognito-idp describe-user-pool` → one `aws_cognito_user_pool`
(identity.kind = user_pool), with the facts the response shows:

* `auth.mfa_enforced`: MfaConfiguration is ON (OPTIONAL lets users skip it).
* `cognito.email_auto_verified`: email is in AutoVerifiedAttributes.
* `password_policy.is_weak`: minimum length under 12, or fewer than three of
  the four character classes required (CTL.COGNITO.PASSWORD.001's definition).
* `password_policy.temp_password_valid_days_exceeded`: temporary passwords valid
  for more than 7 days.
* `cognito.device_tracking_enabled`: a DeviceConfiguration is set.
* `advanced_security.mode`: UserPoolAddOns.AdvancedSecurityMode, when present.
* `cognito.allow_admin_create_only` and `governance.self_registration_restricted`:
  AdminCreateUserConfig.AllowAdminCreateUserOnly (false means anyone can sign up).
* `cognito.attr_verification_before_update`: every auto-verified attribute (email,
  phone) is listed in UserAttributeUpdateSettings.AttributesRequireVerificationBeforeUpdate,
  so a changed address keeps the old value until the new one is confirmed.
* `governance.deletion_protection_enabled`: DeletionProtection is ACTIVE.

`cognito-identity describe-identity-pool` → one `aws_cognito_identity_pool`
(identity.kind = cognito_identity_pool) with `access.allow_unauthenticated`;
`get-identity-pool-roles` adds `cognito.has_role_mapping` and the two role ARNs,
from which `transform` derives the role facts (`roleFacts`) once it knows each
role's actions.

Facts that need other calls (WAF, clients, risk configuration, triggers' targets)
are left out, so their controls don't fire on missing evidence. -/

open Lean (Json)

namespace Cognito

def transformUserPool (raw : Json) : Option ObsAsset :=
  let pool := getObj raw "UserPool"
  match getOptStr pool "Arn" with
  | none => none
  | some arn =>
    let mfa := getOptStr pool "MfaConfiguration" == some "ON"
    let autoVerified := match getObj pool "AutoVerifiedAttributes" with
      | .arr a => a.toList.contains (.str "email")
      | _ => false
    let pw := getObj (getObj pool "Policies") "PasswordPolicy"
    let minLen := (getOptNat pw "MinimumLength").getD 8
    let classes := ["RequireUppercase", "RequireLowercase", "RequireNumbers", "RequireSymbols"].filter
      fun k => (getOptBool pw k).getD false
    let weak := minLen < 12 || classes.length < 3
    let tempDays := (getOptNat pw "TemporaryPasswordValidityDays").getD 7
    let deviceTracking := getObj pool "DeviceConfiguration" != .null
    let advMode := getOptStr (getObj pool "UserPoolAddOns") "AdvancedSecurityMode"
    let adminOnly := (getOptBool (getObj pool "AdminCreateUserConfig") "AllowAdminCreateUserOnly").getD false
    let strs : Json → List String := fun j => match j with
      | Json.arr a => a.toList.filterMap fun x => match x with | Json.str v => some v | _ => none
      | _ => []
    let verifyBeforeUpdate := strs (getObj (getObj pool "UserAttributeUpdateSettings") "AttributesRequireVerificationBeforeUpdate")
    let autoVerifiedAttrs := strs (getObj pool "AutoVerifiedAttributes")
    let attrVerify := !verifyBeforeUpdate.isEmpty && autoVerifiedAttrs.all verifyBeforeUpdate.contains
    let deletionProtection := getOptStr pool "DeletionProtection" == some "ACTIVE"
    some (awsAsset arn "aws_cognito_user_pool" (Json.mkObj [("identity", Json.mkObj ([
      ("kind", .str "user_pool"),
      ("auth", Json.mkObj [("mfa_enforced", .bool mfa)]),
      ("cognito", Json.mkObj [
        ("email_auto_verified", .bool autoVerified),
        ("device_tracking_enabled", .bool deviceTracking),
        ("allow_admin_create_only", .bool adminOnly),
        ("attr_verification_before_update", .bool attrVerify)]),
      ("governance", Json.mkObj [
        ("self_registration_restricted", .bool adminOnly),
        ("deletion_protection_enabled", .bool deletionProtection)]),
      ("password_policy", Json.mkObj [
        ("is_weak", .bool weak),
        ("temp_password_valid_days_exceeded", .bool (tempDays > 7))])
    ] ++ (match advMode with
      | some m => [("advanced_security", Json.mkObj [("mode", .str m)])]
      | none => [])))]))

#guard
  let raw := Json.mkObj [("UserPool", Json.mkObj [
    ("Arn", .str "arn:aws:cognito-idp:us-east-1:1:userpool/p"), ("MfaConfiguration", .str "OFF"),
    ("AutoVerifiedAttributes", Json.arr #[.str "email"]),
    ("Policies", Json.mkObj [("PasswordPolicy", Json.mkObj [("MinimumLength", (8 : Json)),
      ("RequireUppercase", .bool false), ("RequireLowercase", .bool false)])])])]
  match transformUserPool raw with
  | some a =>
    let i := getObj a.properties "identity"
    getOptBool (getObj i "password_policy") "is_weak" == some true &&
    getOptBool (getObj i "auth") "mfa_enforced" == some false &&
    getOptBool (getObj i "cognito") "email_auto_verified" == some true
  | none => false

/-- `arn:aws:cognito-identity:<region>:<account>:identitypool/<region>:<uuid>`;
the region is the pool ID's prefix. -/
def identityPoolArn (accountId poolId : String) : String :=
  let region := (poolId.splitOn ":").head!
  s!"arn:aws:cognito-identity:{region}:{accountId}:identitypool/{poolId}"

/-- `describe-identity-pool` output. -/
def transformIdentityPool (raw : Json) (accountId : String) : Option ObsAsset :=
  match getOptStr raw "IdentityPoolId", getOptBool raw "AllowUnauthenticatedIdentities" with
  | some id, some unauth =>
    some (awsAsset (identityPoolArn accountId id) "aws_cognito_identity_pool" (Json.mkObj [
      ("identity", Json.mkObj [
        ("kind", .str "cognito_identity_pool"),
        ("access", Json.mkObj [("allow_unauthenticated", .bool unauth)])])]))
  | _, _ => none

/-- `get-identity-pool-roles` output: the role ARNs and whether role mappings are set. -/
def transformIdentityPoolRoles (raw : Json) (accountId : String) : Option ObsAsset :=
  match getOptStr raw "IdentityPoolId" with
  | none => none
  | some id =>
    let roles := getObj raw "Roles"
    let mappings := match getObj raw "RoleMappings" with
      | .obj o => o.size > 0
      | _ => false
    let arnField := fun (k : String) => match getOptStr roles k with
      | some r => [(k ++ "_role_arn", Json.str r)]
      | none => []
    some (awsAsset (identityPoolArn accountId id) "aws_cognito_identity_pool" (Json.mkObj [
      ("identity", Json.mkObj [
        ("kind", .str "cognito_identity_pool"),
        ("cognito", Json.mkObj ([("has_role_mapping", .bool mappings)] ++
          arnField "authenticated" ++ arnField "unauthenticated"))])]))

private def covers (actions : List String) (service : String) (name : String := "*") : Bool :=
  actions.any fun a =>
    let a := a.toLower
    a == "*" || a == service ++ ":*" || (name == "*" && a.startsWith (service ++ ":")) ||
    a == service ++ ":" ++ name.toLower

private def isBroad (actions : List String) (limit : Nat) : Bool :=
  actions.length > limit || actions.any (fun a => a == "*" || a.endsWith ":*")

/-- The identity pool's role facts, from the actions each role's policies allow.
`adminRolesExist`: some role in the capture is admin-equivalent, so an
`sts:AssumeRole` grant can reach one. -/
def roleFacts (authActions unauthActions : Option (List String)) (adminRolesExist : Bool) :
    List (String × Json) :=
  (match unauthActions with
   | some u => [
      ("unauth_role_has_s3", .bool (covers u "s3")),
      ("unauth_role_has_ddb", .bool (covers u "dynamodb")),
      ("unauth_role_has_lambda", .bool (covers u "lambda" "InvokeFunction")),
      ("unauth_role_has_iam", .bool (covers u "iam")),
      ("unauth_role_broad", .bool (isBroad u 10))]
   | none => []) ++
  (match authActions with
   | some a => [
      ("auth_role_broad", .bool (isBroad a 20)),
      ("auth_role_has_passrole", .bool (covers a "iam" "PassRole")),
      ("auth_role_can_escalate_via_assume", .bool (covers a "sts" "AssumeRole" && adminRolesExist))]
   | none => [])

#guard
  let raw := Json.mkObj [("UserPool", Json.mkObj [
    ("Arn", .str "arn:aws:cognito-idp:us-east-1:1:userpool/p"),
    ("AutoVerifiedAttributes", Json.arr #[.str "email"]),
    ("AdminCreateUserConfig", Json.mkObj [("AllowAdminCreateUserOnly", .bool false)]),
    ("UserAttributeUpdateSettings", Json.mkObj [
      ("AttributesRequireVerificationBeforeUpdate", Json.arr #[.str "email"])])])]
  match transformUserPool raw with
  | some a =>
    let i := getObj a.properties "identity"
    getOptBool (getObj i "governance") "self_registration_restricted" == some false &&
    getOptBool (getObj i "cognito") "attr_verification_before_update" == some true &&
    getOptBool (getObj i "governance") "deletion_protection_enabled" == some false
  | none => false

#guard
  match transformIdentityPool (Json.mkObj [("IdentityPoolId", .str "us-east-1:abc"),
      ("AllowUnauthenticatedIdentities", .bool true)]) "1" with
  | some a => a.id == "arn:aws:cognito-identity:us-east-1:1:identitypool/us-east-1:abc" &&
    getOptBool (getObj (getObj a.properties "identity") "access") "allow_unauthenticated" == some true
  | none => false

#guard roleFacts none (some ["s3:PutObject"]) false ==
  [("unauth_role_has_s3", .bool true), ("unauth_role_has_ddb", .bool false),
   ("unauth_role_has_lambda", .bool false), ("unauth_role_has_iam", .bool false),
   ("unauth_role_broad", .bool false)]
#guard (roleFacts (some ["iam:PassRole"]) none false).contains ("auth_role_has_passrole", .bool true)

end Cognito
