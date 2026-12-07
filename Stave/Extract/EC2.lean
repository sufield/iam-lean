import Stave.Extract.Asset

/-! EC2 transforms — 3 jq filter equivalents:
  ec2-volumes, ec2-instances, ec2-security-groups.
  Account ID is required for ARN construction. -/

open Lean (Json)

-- Drop the last character of a string (AZ letter → region)
private def dropLast (s : String) : String :=
  if s.isEmpty then s
  else String.ofList (s.toList.dropLast)

-- ec2-volumes.jq: .Volumes[] → one aws_ebs_volume per volume
def transformEC2Volumes (raw : Json) (account : String) : List ObsAsset :=
  (getArr raw "Volumes").filterMap fun vol =>
    match getOptStr vol "VolumeId", getOptStr vol "AvailabilityZone" with
    | some vid, some az =>
      let region := dropLast az
      let attached := (getArr vol "Attachments").length > 0
      let isError := getOptStr vol "State" == some "error"
      let isGp2 := getOptStr vol "VolumeType" == some "gp2"
      let encrypted := (getOptBool vol "Encrypted").getD false
      some (awsAsset
        ("arn:aws:ec2:" ++ region ++ ":" ++ account ++ ":volume/" ++ vid)
        "aws_ebs_volume"
        (Json.mkObj [("compute", Json.mkObj [
          ("kind", .str "ebs_volume"),
          ("ebs", Json.mkObj [
            ("attached", .bool attached),
            ("is_error_state", .bool isError),
            ("is_gp2", .bool isGp2),
            ("encrypted", .bool encrypted),
            -- a customer-managed key: any KMS key other than the aws/ebs default alias
            ("uses_cmk", .bool (encrypted && match getOptStr vol "KmsKeyId" with
              | some k => !(k.splitOn "alias/aws/").length > 1 | none => false))
          ])
        ])]))
    | _, _ => none

-- ec2-instances.jq: .Reservations[].Instances[] → one aws_ec2_instance per instance
def transformEC2Instances (raw : Json) (account : String) : List ObsAsset :=
  (getArr raw "Reservations").flatMap fun reservation =>
    (getArr reservation "Instances").filterMap fun inst =>
      -- Terminated instances stay listed for about an hour; they no longer exist.
      let terminated := getOptStr (getObj inst "State") "Name" == some "terminated"
      match getOptStr inst "InstanceId" with
      | none => none
      | some iid => if terminated then none else
        let az := (getOptStr (getObj inst "Placement") "AvailabilityZone").getD ""
        let region := dropLast az
        let hasPublicIp := (getOptStr inst "PublicIpAddress").isSome
        let metaOpts := getObj inst "MetadataOptions"
        let imdsv2 := getOptStr metaOpts "HttpTokens" == some "required"
        some (awsAsset
          ("arn:aws:ec2:" ++ region ++ ":" ++ account ++ ":instance/" ++ iid)
          "aws_ec2_instance"
          (Json.mkObj [("compute", Json.mkObj [
            ("kind", .str "instance"),
            ("network", Json.mkObj [
              ("has_public_ip", .bool hasPublicIp),
              ("imdsv2_required", .bool imdsv2)
            ])
          ])]))

-- ec2-security-groups.jq: .SecurityGroups[] → one aws_ec2_security_group per SG

private def isInternet (perm : Json) : Bool :=
  (getArr perm "IpRanges").any fun r =>
    getOptStr r "CidrIp" == some "0.0.0.0/0"

private def highRiskPorts : List Nat := [21, 23, 22, 80, 3389, 3306, 5432, 1433, 1521, 27017, 2049]

private def parseCidrMask (cidr : String) : Option Nat :=
  let parts := cidr.splitOn "/"
  match parts with
  | [_, mask] => String.toNat? mask
  | _ => none

def transformEC2SecurityGroups (raw : Json) : List ObsAsset :=
  (getArr raw "SecurityGroups").filterMap fun sg =>
    match getOptStr sg "SecurityGroupArn" with
    | none => none
    | some arn =>
      let perms := getArr sg "IpPermissions"
      let hasBroadPortRange := perms.any fun r =>
        let proto := (getOptStr r "IpProtocol").getD ""
        (proto == "tcp" || proto == "udp") &&
        getOptNat r "FromPort" != getOptNat r "ToPort" &&
        isInternet r
      let highRiskExposed := perms.any fun r =>
        match getOptNat r "FromPort", getOptNat r "ToPort" with
        | some fp, some tp =>
          fp == tp && isInternet r && highRiskPorts.contains fp
        | _, _ => false
      let icmpAll := perms.any fun r =>
        getOptStr r "IpProtocol" == some "icmp" && isInternet r
      let hasBroadCidr := perms.any fun r =>
        getOptStr r "IpProtocol" == some "-1" &&
        (getArr r "IpRanges").any fun range =>
          match getOptStr range "CidrIp" with
          | some cidr =>
            match parseCidrMask cidr with
            | some n => n < 32
            | none => false
          | none => false
      let hasUnrestrictedIngress := perms.any fun r =>
        let proto := (getOptStr r "IpProtocol").getD ""
        (proto == "tcp" || proto == "udp" || proto == "-1") && isInternet r
      let isDefault := getOptStr sg "GroupName" == some "default"
      let hasRules := !perms.isEmpty || !(getArr sg "IpPermissionsEgress").isEmpty
      some (awsAsset arn "aws_ec2_security_group"
        (Json.mkObj [("compute", Json.mkObj [
          ("kind", .str "security_group"),
          ("is_default", .bool isDefault),
          ("rules_empty", .bool !hasRules)]),
         ("network", Json.mkObj [
          ("kind", .str "security_group"),
          ("security_group", Json.mkObj [
            ("is_default", .bool isDefault),
            ("has_rules", .bool hasRules),
            ("has_broad_port_range", .bool hasBroadPortRange),
            ("high_risk_ports_exposed", .bool highRiskExposed),
            ("icmp_all_types_from_internet", .bool icmpAll),
            ("has_broad_cidr", .bool hasBroadCidr),
            ("has_unrestricted_ingress", .bool hasUnrestrictedIngress)
          ])
        ])]))

-- sg-rules: per-SG rules from describe-security-group-rules → compute property
private def isBroadCidrNonHttp (rules : List Json) : Bool :=
  rules.any fun rule =>
    let isIngress := !(getOptBool rule "IsEgress").getD true
    let proto := (getOptStr rule "IpProtocol").getD ""
    let cidr := (getOptStr rule "CidrIpv4").getD ""
    let fromPort := (getOptNat rule "FromPort").getD 0
    let toPort := (getOptNat rule "ToPort").getD 0
    isIngress && (cidr == "0.0.0.0/0") &&
    (proto == "-1" ||
     (proto == "tcp" && !(fromPort == 80 && toPort == 80) && !(fromPort == 443 && toPort == 443)))

private def hasHighRiskUnrestricted (rules : List Json) : Bool :=
  rules.any fun rule =>
    let isIngress := !(getOptBool rule "IsEgress").getD true
    let cidr := (getOptStr rule "CidrIpv4").getD ""
    let fromPort := (getOptNat rule "FromPort").getD 0
    let toPort := (getOptNat rule "ToPort").getD 0
    isIngress && (cidr == "0.0.0.0/0") &&
    fromPort == toPort && highRiskPorts.contains fromPort

def transformEC2SGRules (raw : Json) (sgArn : String) : Option ObsAsset :=
  if sgArn.isEmpty then none
  else
    let rules := getArr raw "SecurityGroupRules"
    some (awsAsset sgArn "aws_ec2_security_group"
      (Json.mkObj [("compute", Json.mkObj [
        ("kind", .str "security_group"),
        ("inbound_rules", Json.mkObj [
          ("broad_cidr_non_http", .bool (isBroadCidrNonHttp rules)),
          ("high_risk_ports_unrestricted", .bool (hasHighRiskUnrestricted rules))
        ])
      ])]))

-- Self-tests

#guard
  let raw := Json.mkObj [("Volumes", Json.arr #[
    Json.mkObj [
      ("VolumeId", .str "vol-123"),
      ("AvailabilityZone", .str "us-east-1a"),
      ("Encrypted", .bool true),
      ("VolumeType", .str "gp3"),
      ("State", .str "available"),
      ("Attachments", Json.arr #[])
    ]
  ])]
  match transformEC2Volumes raw "123456789012" with
  | [a] => a.id == "arn:aws:ec2:us-east-1:123456789012:volume/vol-123" &&
            a.assetType == "aws_ebs_volume" && a.vendor == "aws"
  | _ => false

#guard
  let raw := Json.mkObj [("SecurityGroups", Json.arr #[
    Json.mkObj [
      ("SecurityGroupArn", .str "arn:aws:ec2:us-east-1:123:security-group/sg-abc"),
      ("IpPermissions", Json.arr #[
        Json.mkObj [
          ("IpProtocol", .str "tcp"),
          ("FromPort", .num 22),
          ("ToPort", .num 22),
          ("IpRanges", Json.arr #[Json.mkObj [("CidrIp", .str "0.0.0.0/0")]])
        ]
      ])
    ]
  ])]
  match transformEC2SecurityGroups raw with
  | [a] => a.assetType == "aws_ec2_security_group" && a.vendor == "aws"
  | _ => false

/-- `ec2 describe-snapshots` → one `aws_ebs_snapshot` per snapshot. `perms` are
    `describe-snapshot-attribute --attribute createVolumePermission` responses
    (each names its SnapshotId); a snapshot without one has unknown sharing. -/
def transformEBSSnapshots (raw : Json) (account region : String) (perms : List Json) : List ObsAsset :=
  (getArr raw "Snapshots").filterMap fun snap =>
    match getOptStr snap "SnapshotId" with
    | none => none
    | some sid =>
      let encrypted := (getOptBool snap "Encrypted").getD false
      let sharing : List (String × Json) :=
        match perms.find? (fun p => getOptStr p "SnapshotId" == some sid) with
        | none => []
        | some p =>
          let entries := getArr p "CreateVolumePermissions"
          let isPublic := entries.any fun e => getOptStr e "Group" == some "all"
          let crossAccount := entries.any fun e =>
            match getOptStr e "UserId" with | some u => u != account | none => false
          [("is_public", .bool isPublic),
           ("access", Json.mkObj [("has_cross_account_share", .bool crossAccount)]),
           ("ebs_shared", .bool (!entries.isEmpty))]
      let shared := match sharing.lookup "ebs_shared" with
        | some v => [("snapshot_shared", v)]
        | none => []
      some (awsAsset
        ("arn:aws:ec2:" ++ region ++ ":" ++ account ++ ":snapshot/" ++ sid)
        "aws_ebs_snapshot"
        (Json.mkObj [("compute", Json.mkObj ([
          ("kind", .str "ebs_snapshot"),
          ("encrypted", .bool encrypted),
          ("ebs", Json.mkObj ([("snapshot_encrypted", .bool encrypted)] ++ shared))
        ] ++ sharing.filter (·.1 != "ebs_shared")))]))

#guard
  let raw := Json.mkObj [("Snapshots", Json.arr #[Json.mkObj [("SnapshotId", .str "snap-1"), ("Encrypted", .bool false)]])]
  let perm := Json.mkObj [("SnapshotId", .str "snap-1"),
    ("CreateVolumePermissions", Json.arr #[Json.mkObj [("Group", .str "all")]])]
  match transformEBSSnapshots raw "1" "us-east-1" [perm] with
  | [a] =>
    let c := getObj a.properties "compute"
    a.id == "arn:aws:ec2:us-east-1:1:snapshot/snap-1" && getOptBool c "is_public" == some true &&
    getOptBool (getObj c "ebs") "snapshot_shared" == some true
  | _ => false

#guard
  let inst := fun (id st : String) => Json.mkObj [("InstanceId", .str id),
    ("State", Json.mkObj [("Name", .str st)]),
    ("Placement", Json.mkObj [("AvailabilityZone", .str "us-east-1a")])]
  let raw := Json.mkObj [("Reservations", Json.arr #[Json.mkObj [("Instances",
    Json.arr #[inst "i-1" "running", inst "i-2" "terminated"])]])]
  (transformEC2Instances raw "1").map (·.id) == ["arn:aws:ec2:us-east-1:1:instance/i-1"]
