import Stave.Extract.S3Access

/-! SNS: `sns get-topic-attributes` → one `aws_sns_topic` (messaging.kind = topic).

Emitted: encryption (KmsMasterKeyId), the topic policy's public, broad-grant,
cross-account and TLS-enforcement facts, whether the topic has subscriptions and
whether any delivery-status logging role is set. Facts the response can't show
(dormancy, alarms, data events) are left out. -/

open Lean (Json)

namespace SNS

/-- Topic attributes are all strings; a missing attribute is `none`. -/
private def attr (attrs : Json) (k : String) : Option String :=
  match getOptStr attrs k with
  | some "" => none
  | v => v

def transformSNSTopicAttributes (raw : Json) (accountId : String) : Option ObsAsset :=
  let attrs := getObj raw "Attributes"
  match attr attrs "TopicArn" with
  | none => none
  | some arn =>
    let kms := attr attrs "KmsMasterKeyId"
    let encrypted := kms.isSome
    let usesCmk := match kms with
      | some k => k != "alias/aws/sns"
      | none => false
    let stmts := match attr attrs "Policy" with
      | some p => match Json.parse p with
        | .ok doc => match getObj doc "Statement" with
          | .arr a => a.toList
          | .obj o => [.obj o]
          | _ => []
        | .error _ => []
      | none => []
    let broad := fun (action : String) =>
      stmts.any fun s => S3Access.isPublicAllow s && S3Access.statementCovers s action
    let tlsDeny := stmts.any fun s =>
      getOptStr s "Effect" == some "Deny" &&
      (S3Access.conditionEntries s).any fun (k, vs) => k == "aws:securetransport" && vs.any (·.toLower == "false")
    let allows := stmts.filter fun s => getOptStr s "Effect" == some "Allow"
    let crossAccount := (allows.flatMap S3Access.awsPrincipals).filterMap S3Access.principalAccount
      |>.any (· != accountId)
    let orgCondition := allows.any fun s =>
      (S3Access.conditionEntries s).any fun (k, _) => k == "aws:principalorgid" || k == "aws:sourceorgid"
    let subs := ((attr attrs "SubscriptionsConfirmed").bind String.toNat?).getD 0 +
      ((attr attrs "SubscriptionsPending").bind String.toNat?).getD 0
    let logging := ["HTTPSuccessFeedbackRoleArn", "HTTPFailureFeedbackRoleArn",
      "LambdaSuccessFeedbackRoleArn", "LambdaFailureFeedbackRoleArn",
      "SQSSuccessFeedbackRoleArn", "SQSFailureFeedbackRoleArn",
      "FirehoseSuccessFeedbackRoleArn", "FirehoseFailureFeedbackRoleArn",
      "ApplicationSuccessFeedbackRoleArn", "ApplicationFailureFeedbackRoleArn"].any
      fun k => (attr attrs k).isSome
    some (awsAsset arn "aws_sns_topic" (Json.mkObj [("messaging", Json.mkObj [
      ("kind", .str "topic"),
      ("encryption", Json.mkObj [("encrypted", .bool encrypted)]),
      ("policy", Json.mkObj [("has_public_access", .bool (stmts.any S3Access.isPublicAllow))]),
      ("sns", Json.mkObj [
        ("encrypted", .bool encrypted),
        ("uses_cmk", .bool usesCmk),
        ("policy_enforces_ssl", .bool tlsDeny),
        ("subscribe_broadly_granted", .bool (broad "SNS:Subscribe")),
        ("setattr_broadly_granted", .bool (broad "SNS:SetTopicAttributes")),
        ("delete_broadly_granted", .bool (broad "SNS:DeleteTopic")),
        ("policy_cross_account", .bool crossAccount),
        ("policy_has_org_condition", .bool orgCondition),
        ("has_subscriptions", .bool (subs > 0)),
        ("has_any_delivery_logging", .bool logging)
      ])
    ])]))

#guard
  let pol := "{\"Statement\":[{\"Effect\":\"Allow\",\"Principal\":\"*\",\"Action\":[\"SNS:Publish\",\"SNS:Subscribe\"]}]}"
  let raw := Json.mkObj [("Attributes", Json.mkObj [
    ("TopicArn", .str "arn:aws:sns:us-east-1:1:t"), ("Policy", .str pol),
    ("SubscriptionsConfirmed", .str "0"), ("SubscriptionsPending", .str "0")])]
  match transformSNSTopicAttributes raw "1" with
  | some a =>
    let m := getObj a.properties "messaging"
    getOptBool (getObj m "policy") "has_public_access" == some true &&
    getOptBool (getObj m "sns") "subscribe_broadly_granted" == some true &&
    getOptBool (getObj m "sns") "delete_broadly_granted" == some false &&
    getOptBool (getObj m "encryption") "encrypted" == some false &&
    getOptBool (getObj m "sns") "has_subscriptions" == some false
  | none => false

#guard (transformSNSTopicAttributes (Json.mkObj []) "1").isNone

end SNS
