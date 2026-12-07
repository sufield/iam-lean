import Stave.Extract.Asset

/-! Platform transforms: ECR, EKS, Classic ELB, Neptune, subnets, VPCs, EC2
user data and Lambda environment secrets. Each maps one AWS CLI response to
the properties the Stave controls for that service read. ARNs the responses
don't carry are built from the account and region transform was given. -/

open Lean (Json)

/-! ### Secrets in text (user data, environment variables) -/

private def lower (s : String) : String := s.map Char.toLower

/-- An AWS access key ID: AKIA or ASIA followed by 16 upper-case letters or digits. -/
private def hasAccessKeyId (s : String) : Bool :=
  let cs := s.toList
  let rec go : List Char → Bool
    | [] => false
    | c :: rest =>
      let w := (c :: rest).take 20
      let isKey := w.length == 20 &&
        (String.ofList (w.take 4) == "AKIA" || String.ofList (w.take 4) == "ASIA") &&
        (w.drop 4).all (fun x => x.isUpper || x.isDigit)
      isKey || go rest
  go cs

/-- Names that mark a value as a credential. -/
private def secretMarkers : List String :=
  ["aws_secret_access_key", "secret_key", "secret_access_key", "password", "passwd",
   "api_key", "apikey", "private_key", "access_token", "auth_token"]

/-- Text holds a credential: an access key ID, or an assignment to a credential name. -/
def textHasSecrets (s : String) : Bool :=
  hasAccessKeyId s || (let l := lower s; secretMarkers.any (fun m => (l.splitOn m).length > 1))

/-- An environment variable is a credential: its name says so, or its value is an access key ID. -/
def envVarIsSecret (name value : String) : Bool :=
  hasAccessKeyId value || (let l := lower name; secretMarkers.any (fun m => (l.splitOn m).length > 1) ||
    l == "access_key" || l == "secret" || l == "token")

/-! ### Base64 (user data is base64 in describe-instance-attribute) -/

private def b64val (c : Char) : Option Nat :=
  if 'A' ≤ c && c ≤ 'Z' then some (c.toNat - 'A'.toNat)
  else if 'a' ≤ c && c ≤ 'z' then some (c.toNat - 'a'.toNat + 26)
  else if '0' ≤ c && c ≤ '9' then some (c.toNat - '0'.toNat + 52)
  else if c == '+' || c == '-' then some 62
  else if c == '/' || c == '_' then some 63
  else none

/-- Decode base64 to text (bytes read as Latin-1, enough to search for markers). -/
def base64Decode (s : String) : String :=
  let vals := s.toList.filterMap b64val
  let rec go : List Nat → List Char
    | a :: b :: c :: d :: rest =>
      let n := a * 262144 + b * 4096 + c * 64 + d
      Char.ofNat (n / 65536) :: Char.ofNat (n / 256 % 256) :: Char.ofNat (n % 256) :: go rest
    | [a, b, c] => let n := a * 262144 + b * 4096 + c * 64
      [Char.ofNat (n / 65536), Char.ofNat (n / 256 % 256)]
    | [a, b] => let n := a * 262144 + b * 4096
      [Char.ofNat (n / 65536)]
    | _ => []
  String.ofList (go vals)

#guard base64Decode "aGVsbG8=" == "hello"
#guard base64Decode "aGk=" == "hi"
#guard textHasSecrets "export AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMAAA"
#guard textHasSecrets "define('DB_PASSWORD', 'x');"
#guard !textHasSecrets "sudo apt-get install -y apache2"
#guard envVarIsSecret "access_key" "x"
#guard envVarIsSecret "NAME" "AKIAIOSFODNN7EXAMPLE"
#guard !envVarIsSecret "LOG_LEVEL" "debug"

/-! ### EC2 user data: describe-instance-attribute --attribute userData -/

def transformEC2UserData (raw : Json) (account region : String) : Option ObsAsset :=
  match getOptStr raw "InstanceId" with
  | none => none
  | some iid =>
    let text := base64Decode ((getOptStr (getObj raw "UserData") "Value").getD "")
    some (awsAsset ("arn:aws:ec2:" ++ region ++ ":" ++ account ++ ":instance/" ++ iid) "aws_ec2_instance"
      (Json.mkObj [("compute", Json.mkObj [
        ("kind", .str "instance"),
        ("user_data", Json.mkObj [
          ("present", .bool !text.isEmpty),
          ("has_secrets", .bool (textHasSecrets text))])])]))

/-! ### Lambda: list-functions, environment facts -/

private def objPairs (j : Json) : List (String × Json) :=
  match j with
  | .obj m => m.toArray.toList
  | _ => []

def transformLambdaEnv (raw : Json) : List ObsAsset :=
  (getArr raw "Functions").filterMap fun fn =>
    (getOptStr fn "FunctionArn").map fun arn =>
      let vars : List (String × String) := (objPairs (getObj (getObj fn "Environment") "Variables")).map
        fun p => (p.1, match p.2 with | Json.str s => s | _ => "")
      let rawCreds := vars.any fun (k, v) => envVarIsSecret k v
      let usesSM := vars.any fun (_, v) => (v.splitOn "arn:aws:secretsmanager:").length > 1
      awsAsset arn "aws_lambda_function" (Json.mkObj [("compute", Json.mkObj [
        ("kind", .str "function"),
        ("function", Json.mkObj [
          ("env_has_raw_credentials", .bool rawCreds),
          ("uses_secrets_manager", .bool usesSM)]),
        ("env", Json.mkObj [
          ("has_variables", .bool !vars.isEmpty),
          ("kms_encrypted", .bool (getOptStr fn "KMSKeyArn").isSome)])])])

/-! ### ECR: describe-repositories, get-repository-policy -/

def transformECRRepositories (raw : Json) : List ObsAsset :=
  (getArr raw "repositories").filterMap fun r =>
    (getOptStr r "repositoryArn").map fun arn =>
      let scan := (getOptBool (getObj r "imageScanningConfiguration") "scanOnPush").getD false
      let cmk := getOptStr (getObj r "encryptionConfiguration") "encryptionType" == some "KMS"
      awsAsset arn "aws_ecr_repository" (Json.mkObj [("container_registry", Json.mkObj [
        ("kind", .str "repository"),
        ("name", .str ((getOptStr r "repositoryName").getD "")),
        ("image_tag_mutability", .str ((getOptStr r "imageTagMutability").getD "MUTABLE")),
        ("scanning", Json.mkObj [("enabled", .bool scan), ("enhanced", .bool false)]),
        ("encryption", Json.mkObj [("uses_cmk", .bool cmk)])])])

/-- A repository policy response; `{}` (no policy) means the repository isn't public. -/
def transformECRPolicy (raw : Json) (repo account region : String) : ObsAsset :=
  let text := (getOptStr raw "policyText").getD ""
  let isPublic := match Json.parse text with
    | .ok p => (getArr p "Statement").any fun s =>
        getOptStr s "Effect" == some "Allow" &&
        (getObj s "Principal" == .str "*" || getOptStr (getObj s "Principal") "AWS" == some "*")
    | .error _ => false
  awsAsset ("arn:aws:ecr:" ++ region ++ ":" ++ account ++ ":repository/" ++ repo) "aws_ecr_repository"
    (Json.mkObj [("container_registry", Json.mkObj [
      ("kind", .str "repository"),
      ("access", Json.mkObj [("public", .bool isPublic)])])])

/-! ### EKS: describe-cluster -/

private def eksLogTypes : List String := ["api", "audit", "authenticator", "controllerManager", "scheduler"]

def transformEKSCluster (raw : Json) : Option ObsAsset :=
  let c := getObj raw "cluster"
  (getOptStr c "arn").map fun arn =>
    let vpc := getObj c "resourcesVpcConfig"
    let pub := (getOptBool vpc "endpointPublicAccess").getD false
    let priv := (getOptBool vpc "endpointPrivateAccess").getD false
    let cidrs := (getArr vpc "publicAccessCidrs").filterMap fun j => match j with | .str s => some s | _ => none
    let unrestricted := pub && (cidrs.isEmpty || cidrs.contains "0.0.0.0/0")
    let enabled : List String := (getArr (getObj c "logging") "clusterLogging").flatMap fun g =>
      if (getOptBool g "enabled").getD false then
        (getArr g "types").filterMap fun j => match j with | .str s => some s | _ => none
      else []
    let secrets := (getArr c "encryptionConfig").any fun e =>
      (getArr e "resources").any (· == .str "secrets")
    awsAsset arn "aws_eks_cluster" (Json.mkObj [
      ("container", Json.mkObj [
        ("kind", .str "eks_cluster"),
        ("endpoint", Json.mkObj [("private_access_enabled", .bool priv)])]),
      ("endpoint", Json.mkObj [("public_access", .bool pub), ("public_unrestricted", .bool unrestricted)]),
      ("logging", Json.mkObj [
        ("all_types_enabled", .bool (eksLogTypes.all enabled.contains)),
        ("audit_enabled", .bool (enabled.contains "audit")),
        -- EKS delivers enabled control-plane log types to CloudWatch Logs
        ("audit_delivering", .bool (enabled.contains "audit"))]),
      ("encryption", Json.mkObj [("secrets_encrypted", .bool secrets)])])

/-! ### Classic ELB: describe-load-balancers, describe-load-balancer-attributes -/

def elbArn (name account region : String) : String :=
  "arn:aws:elasticloadbalancing:" ++ region ++ ":" ++ account ++ ":loadbalancer/" ++ name

def transformClassicELBs (raw : Json) (account region : String) : List ObsAsset :=
  (getArr raw "LoadBalancerDescriptions").filterMap fun lb =>
    (getOptStr lb "LoadBalancerName").map fun name =>
      let ls := (getArr lb "ListenerDescriptions").map (getObj · "Listener")
      let proto (l : Json) (k : String) := lower ((getOptStr l k).getD "")
      let hasHttps := ls.any fun l => proto l "Protocol" == "https" || proto l "Protocol" == "ssl"
      let hasHttp := ls.any fun l => proto l "Protocol" == "http" || proto l "Protocol" == "tcp"
      let backendPlain := ls.any fun l => proto l "InstanceProtocol" == "http" || proto l "InstanceProtocol" == "tcp"
      awsAsset (elbArn name account region) "aws_elb" (Json.mkObj [
        ("compute", Json.mkObj [
          ("kind", .str "elb"),
          ("elb", Json.mkObj [
            ("lb_type", .str "classic"),
            ("has_listeners", .bool !ls.isEmpty),
            ("clb_backend_plaintext", .bool backendPlain),
            ("internet_facing", .bool (getOptStr lb "Scheme" == some "internet-facing"))])]),
        -- A Classic Load Balancer can't redirect HTTP to HTTPS: plain HTTP is served as is.
        ("loadbalancer", Json.mkObj [("encryption", Json.mkObj [
          ("http_to_https_redirect", .bool (!hasHttp && hasHttps))])])])

def transformClassicELBAttributes (raw : Json) (name account region : String) : Option ObsAsset :=
  let a := getObj raw "LoadBalancerAttributes"
  if a == .null then none else
  let logs := (getOptBool (getObj a "AccessLog") "Enabled").getD false
  some (awsAsset (elbArn name account region) "aws_elb" (Json.mkObj [
    ("loadbalancer", Json.mkObj [("logging", Json.mkObj [("access_log_enabled", .bool logs)])]),
    ("network", Json.mkObj [("kind", .str "elb"), ("elb", Json.mkObj [("access_logging_enabled", .bool logs)])])]))

/-! ### Neptune: neptune describe-db-clusters -/

def transformNeptuneClusters (raw : Json) : List ObsAsset :=
  (getArr raw "DBClusters").filterMap fun c =>
    if getOptStr c "Engine" != some "neptune" then none else
    (getOptStr c "DBClusterArn").map fun arn =>
      let exports := (getArr c "EnabledCloudwatchLogsExports").filterMap fun j => match j with | .str s => some s | _ => none
      awsAsset arn "aws_neptune_cluster" (Json.mkObj [("database", Json.mkObj [
        ("kind", .str "neptune_cluster"),
        ("encryption", Json.mkObj [("at_rest_enabled", .bool ((getOptBool c "StorageEncrypted").getD false))]),
        ("logging", Json.mkObj [("cloudwatch_export_enabled", .bool (exports.contains "audit"))]),
        ("iam_authentication_enabled", .bool ((getOptBool c "IAMDatabaseAuthenticationEnabled").getD false)),
        ("backup_retention_days", .num ((getOptNat c "BackupRetentionPeriod").getD 0))])])

/-! ### Subnets and VPCs: describe-subnets, describe-vpcs -/

def transformSubnets (raw : Json) : List ObsAsset :=
  (getArr raw "Subnets").filterMap fun s =>
    (getOptStr s "SubnetArn").map fun arn =>
      awsAsset arn "aws_ec2_subnet" (Json.mkObj [("network", Json.mkObj [
        ("kind", .str "subnet"),
        ("subnet", Json.mkObj [
          ("map_public_ip", .bool ((getOptBool s "MapPublicIpOnLaunch").getD false)),
          ("vpc_id", .str ((getOptStr s "VpcId").getD ""))])])])

def vpcArn (vpcId account region : String) : String :=
  "arn:aws:ec2:" ++ region ++ ":" ++ account ++ ":vpc/" ++ vpcId

/-- One aws_vpc per VPC. Flow-log facts come from describe-flow-logs; a VPC
    with none gets them after merging (see the transform's post-processing). -/
def transformVPCs (raw : Json) (account region : String) : List ObsAsset :=
  (getArr raw "Vpcs").filterMap fun v =>
    (getOptStr v "VpcId").map fun vid =>
      awsAsset (vpcArn vid account region) "aws_vpc" (Json.mkObj [("network", Json.mkObj [
        ("kind", .str "vpc"),
        ("is_default", .bool ((getOptBool v "IsDefault").getD false))])])

-- Self-tests

#guard
  let raw := Json.mkObj [("cluster", Json.mkObj [
    ("arn", .str "arn:aws:eks:us-west-2:1:cluster/c"),
    ("resourcesVpcConfig", Json.mkObj [("endpointPublicAccess", .bool true),
      ("publicAccessCidrs", Json.arr #[.str "0.0.0.0/0"])])])]
  match transformEKSCluster raw with
  | some a => getOptBool (getObj a.properties "endpoint") "public_unrestricted" == some true &&
              getOptBool (getObj a.properties "logging") "all_types_enabled" == some false
  | none => false

#guard
  let raw := Json.mkObj [("LoadBalancerDescriptions", Json.arr #[Json.mkObj [
    ("LoadBalancerName", .str "lb"),
    ("ListenerDescriptions", Json.arr #[Json.mkObj [("Listener", Json.mkObj [
      ("Protocol", .str "HTTP"), ("InstanceProtocol", .str "HTTP")])]])]])]
  match transformClassicELBs raw "1" "us-west-2" with
  | [a] => a.id == "arn:aws:elasticloadbalancing:us-west-2:1:loadbalancer/lb" &&
           getOptBool (getObj (getObj a.properties "compute") "elb") "clb_backend_plaintext" == some true
  | _ => false

#guard (transformECRPolicy (Json.mkObj []) "r" "1" "us-west-2").id == "arn:aws:ecr:us-west-2:1:repository/r"

/-! ### EC2: per-instance EBS encryption, from describe-volumes attachments -/

def transformInstanceEbsEncryption (raw : Json) (account : String) : List ObsAsset :=
  let vols := getArr raw "Volumes"
  let pairs : List (String × String × Bool) := vols.flatMap fun v =>
    let az := (getOptStr v "AvailabilityZone").getD ""
    let region := String.ofList az.toList.dropLast
    let enc := (getOptBool v "Encrypted").getD false
    (getArr v "Attachments").filterMap fun a =>
      (getOptStr a "InstanceId").map fun iid => (iid, region, enc)
  let ids := (pairs.map (·.1)).eraseDups
  ids.filterMap fun iid =>
    let mine := pairs.filter (·.1 == iid)
    mine.head?.map fun (_, region, _) =>
      awsAsset ("arn:aws:ec2:" ++ region ++ ":" ++ account ++ ":instance/" ++ iid) "aws_ec2_instance"
        (Json.mkObj [("compute", Json.mkObj [
          ("kind", .str "instance"),
          ("encryption", Json.mkObj [("ebs_encrypted", .bool (mine.all (·.2.2)))])])])

/-! ### EC2: instance monitoring and IMDS hop limit, from describe-instances -/

def transformInstanceExtras (raw : Json) (account : String) : List ObsAsset :=
  (getArr raw "Reservations").flatMap fun r =>
    (getArr r "Instances").filterMap fun i =>
      if getOptStr (getObj i "State") "Name" == some "terminated" then none else
      (getOptStr i "InstanceId").map fun iid =>
        let az := (getOptStr (getObj i "Placement") "AvailabilityZone").getD ""
        let region := String.ofList az.toList.dropLast
        let m := getObj i "MetadataOptions"
        awsAsset ("arn:aws:ec2:" ++ region ++ ":" ++ account ++ ":instance/" ++ iid) "aws_ec2_instance"
          (Json.mkObj [("compute", Json.mkObj [
            ("kind", .str "instance"),
            ("monitoring", Json.mkObj [("detailed_enabled", .bool (getOptStr (getObj i "Monitoring") "State" == some "enabled"))]),
            ("ebs_optimized", .bool ((getOptBool i "EbsOptimized").getD false)),
            ("network", Json.mkObj [("imds_hop_limit", .num ((getOptNat m "HttpPutResponseHopLimit").getD 1))])])])

/-! ### Lambda: tracing, DLQ, VPC (list-functions) and resource policy (get-policy) -/

def transformLambdaExtras (raw : Json) : List ObsAsset :=
  (getArr raw "Functions").filterMap fun fn =>
    (getOptStr fn "FunctionArn").map fun arn =>
      let inVpc := !(getArr (getObj fn "VpcConfig") "SubnetIds").isEmpty
      awsAsset arn "aws_lambda_function" (Json.mkObj [("compute", Json.mkObj [
        ("kind", .str "function"),
        ("tracing", Json.mkObj [("mode_active", .bool (getOptStr (getObj fn "TracingConfig") "Mode" == some "Active"))]),
        ("async", Json.mkObj [("dlq_configured", .bool (getOptStr (getObj fn "DeadLetterConfig") "TargetArn").isSome)]),
        ("vpc", Json.mkObj [("in_vpc", .bool inVpc)]),
        ("function", Json.mkObj [("vpc_configured", .bool inVpc)])])])

/-- get-policy response; `{}` (no policy) means nobody else may invoke. -/
def transformLambdaPolicy (raw : Json) (name account region : String) : ObsAsset :=
  let text := (getOptStr raw "Policy").getD ""
  let isPublic := match Json.parse text with
    | .ok p => (getArr p "Statement").any fun s =>
        getOptStr s "Effect" == some "Allow" &&
        (getObj s "Principal" == .str "*" || getOptStr (getObj s "Principal") "AWS" == some "*") &&
        getObj s "Condition" == .null
    | .error _ => false
  awsAsset ("arn:aws:lambda:" ++ region ++ ":" ++ account ++ ":function:" ++ name) "aws_lambda_function"
    (Json.mkObj [("compute", Json.mkObj [
      ("kind", .str "function"),
      ("policy", Json.mkObj [("public_invoke", .bool isPublic)])])])

/-! ### Elasticsearch / OpenSearch: describe-(elasticsearch-)domain, network and encryption -/

/-- TLS policies older than TLS 1.2. -/
private def weakTlsPolicies : List String := ["Policy-Min-TLS-1-0-2019-07"]

def transformSearchDomainExtras (raw : Json) : Option ObsAsset :=
  let ds := getObj raw "DomainStatus"
  (getOptStr ds "ARN").map fun arn =>
    let vpc := getObj ds "VPCOptions"
    let inVpc := !(getArr vpc "SubnetIds").isEmpty
    let ep := getObj ds "DomainEndpointOptions"
    let tls := (getOptStr ep "TLSSecurityPolicy").getD "Policy-Min-TLS-1-0-2019-07"
    let cfg := match getObj ds "ClusterConfig" with
      | .null => getObj ds "ElasticsearchClusterConfig"
      | c => c
    awsAsset arn "aws_opensearch_domain" (Json.mkObj [("search_service", Json.mkObj [
      ("kind", .str "domain"),
      ("access", Json.mkObj [("publicly_accessible", .bool !inVpc), ("vpc_enabled", .bool inVpc)]),
      ("encryption", Json.mkObj [
        ("at_rest_enabled", .bool ((getOptBool (getObj ds "EncryptionAtRestOptions") "Enabled").getD false)),
        ("node_to_node_enabled", .bool ((getOptBool (getObj ds "NodeToNodeEncryptionOptions") "Enabled").getD false))]),
      ("transport", Json.mkObj [("https_enforced", .bool ((getOptBool ep "EnforceHTTPS").getD false))]),
      ("encrypt", Json.mkObj [("tls_policy_below_modern_floor", .bool (weakTlsPolicies.contains tls))]),
      ("capacity", Json.mkObj [
        ("dedicated_master_enabled", .bool ((getOptBool cfg "DedicatedMasterEnabled").getD false)),
        ("data_node_count", .num ((getOptNat cfg "InstanceCount").getD 0))])])])

#guard
  let raw := Json.mkObj [("Volumes", Json.arr #[Json.mkObj [("AvailabilityZone", .str "us-west-2a"),
    ("Encrypted", .bool false), ("Attachments", Json.arr #[Json.mkObj [("InstanceId", .str "i-1")]])]])]
  match transformInstanceEbsEncryption raw "1" with
  | [a] => a.id == "arn:aws:ec2:us-west-2:1:instance/i-1"
  | _ => false

/-- get-function-concurrency response; `{}` means no reserved concurrency. -/
def transformLambdaConcurrency (raw : Json) (name account region : String) : ObsAsset :=
  let n := getOptNat raw "ReservedConcurrentExecutions"
  awsAsset ("arn:aws:lambda:" ++ region ++ ":" ++ account ++ ":function:" ++ name) "aws_lambda_function"
    (Json.mkObj [("compute", Json.mkObj [
      ("kind", .str "function"),
      ("concurrency", Json.mkObj ([("reserved_set", .bool n.isSome)] ++
        (match n with | some v => [("reserved_value", .num v)] | none => [])))])])

#guard getOptBool (getObj (getObj (transformLambdaConcurrency (Json.mkObj []) "f" "1" "r").properties "compute") "concurrency") "reserved_set" == some false
