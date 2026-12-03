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
    some (awsAsset arn "aws_cognito_user_pool" (Json.mkObj [("identity", Json.mkObj ([
      ("kind", .str "user_pool"),
      ("auth", Json.mkObj [("mfa_enforced", .bool mfa)]),
      ("cognito", Json.mkObj [
        ("email_auto_verified", .bool autoVerified),
        ("device_tracking_enabled", .bool deviceTracking)]),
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

end Cognito
