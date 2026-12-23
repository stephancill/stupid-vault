// Any AWS service can be called. A request signed with role credentials carries a
// session token, so only hosts AWS itself runs are accepted:
// `<service>.<region>.amazonaws.com` (or `.api.aws`) with a single label in front of
// the region. Hosts customers can get (execute-api, elb, bucket and lambda-url hosts)
// always have more labels or another domain. The tables below are only for AWS hosts
// that break that pattern or sign under another name; they come from botocore.

export type AwsHost = {
  // Host without region and domain, for example `lambda` or `api.ecr`.
  service: string;
  signingName: string;
  region: string;
  global: boolean;
};

// `<host>.amazonaws.com`, signed for us-east-1.
const GLOBAL_SERVICES = new Set([
  "budgets",
  "cloudfront",
  "iam",
  "route53",
  "savingsplans",
  "sts",
  "waf",
]);

// AWS hosts with more than one label in front of the region.
const MULTI_LABEL_HOSTS: Record<string, string> = {
  "a2i-runtime.sagemaker": "sagemaker",
  "admin.wickr": "wickr",
  "api.airflow": "airflow",
  "api.detective": "detective",
  "api.ecr": "ecr",
  "api.ecr-public": "ecr-public",
  "api.iotdeviceadvisor": "iotdeviceadvisor",
  "api.iotmanagedintegrations": "iotmanagedintegrations",
  "api.iotsitewise": "iotsitewise",
  "api.iottwinmaker": "iottwinmaker",
  "api.iotwireless": "iotwireless",
  "api.mediatailor": "mediatailor",
  "api.pricing": "pricing",
  "api.sagemaker": "sagemaker",
  "api.sustainability": "sustainability",
  "api.tunneling.iot": "IoTSecuredTunneling",
  "catalog.marketplace": "aws-marketplace",
  "controlplane.payment-cryptography": "payment-cryptography",
  "data-ats.iot": "iotdata",
  "data.iotsitewise": "iotsitewise",
  "data.iottwinmaker": "iottwinmaker",
  "data.jobs.iot": "iot-jobs-data",
  "data.mediastore": "mediastore",
  "data.qapps": "qapps",
  "dataplane.payment-cryptography": "payment-cryptography",
  "edge.sagemaker": "sagemaker",
  "entitlement.marketplace": "aws-marketplace",
  "env.airflow": "airflow",
  "featurestore-runtime.sagemaker": "sagemaker",
  "ingest.timestream": "timestream",
  "management.deadline": "deadline",
  "maps.geo": "geo-maps",
  "metering.marketplace": "aws-marketplace",
  "gateway-runtime.sagemaker": "sagemaker",
  "inferencerouter-runtime.sagemaker": "sagemaker",
  "job-runtime.sagemaker": "sagemaker",
  "training-session-runtime.sagemaker": "sagemaker",
  "metrics.sagemaker": "sagemaker",
  "models.lex": "lex",
  "places.geo": "geo-places",
  "query.timestream": "timestream",
  "routes.geo": "geo-routes",
  "runtime.lex": "lex",
  "runtime.sagemaker": "sagemaker",
  "scheduling.deadline": "deadline",
  "sms-voice.pinpoint": "sms-voice",
  "streams.dynamodb": "dynamodb",
};

// Single-label hosts that sign under a name other than the label.
const SIGNING_NAMES: Record<string, string> = {
  "account-access-runtime": "account-access",
  "agent-registry-control": "agent-registry",
  "agreement-marketplace": "aws-marketplace",
  appconfigdata: "appconfig",
  appstream2: "appstream",
  "analytics-omics": "omics",
  "bedrock-agent": "bedrock",
  "bedrock-agent-runtime": "bedrock",
  "bedrock-agentcore-control": "bedrock-agentcore",
  "bedrock-data-automation": "bedrock",
  "bedrock-data-automation-runtime": "bedrock",
  "bedrock-runtime": "bedrock",
  "cassandra-streams": "cassandra",
  "cloudwatch-omni": "cloudwatch",
  cloudhsmv2: "cloudhsm",
  "contact-lens": "connect",
  "control-storage-omics": "omics",
  "credentialbroker-control": "credentialbroker",
  "data-lakeformation": "lakeformation",
  "data-servicediscovery": "servicediscovery",
  "data-signer": "signer",
  "deployment-marketplace": "aws-marketplace",
  "discovery-marketplace": "aws-marketplace",
  "elb-proxy": "elasticloadbalancing",
  email: "ses",
  eventsv2: "events",
  forecastquery: "forecast",
  "iam-toolbox": "iam",
  "identity-chime": "chime",
  ivsrealtime: "ivs",
  "kinesis-queues": "kinesis",
  "mail-manager": "ses",
  "media-pipelines-chime": "chime",
  "meetings-chime": "chime",
  "memory-db": "memorydb",
  "messaging-chime": "chime",
  "migrationhub-config": "mgh",
  "models-v2-lex": "lex",
  oidc: "sso-oauth",
  "partnercentral-analytics": "partnercentral",
  "personalize-events": "personalize",
  "personalize-runtime": "personalize",
  pinpoint: "mobiletargeting",
  "query-lakeformation": "lakeformation",
  "reporting-marketplace": "aws-marketplace",
  "runtime-medical-imaging": "medical-imaging",
  "runtime-v2-lex": "lex",
  "servicecatalog-appregistry": "servicecatalog",
  "storage-omics": "omics",
  "stream-logs": "logs",
  "sync-states": "states",
  "tags-omics": "omics",
  "voice-chime": "chime",
  "workflows-omics": "omics",
};

export const AWS_HOST_HELP =
  "use an AWS service endpoint such as https://<service>.<region>.amazonaws.com (S3 path-style: https://s3.<region>.amazonaws.com/bucket/key)";

// Regions of the standard partition (no China, GovCloud or isolated regions).
export function isAwsRegion(region: string): boolean {
  return /^(af|ap|ca|eu|il|me|mx|sa|us)-(central|north|south|east|west|northeast|northwest|southeast|southwest)-[1-9]$/.test(
    region
  );
}

export function resolveAwsHost(url: URL): AwsHost | null {
  // `host` includes a non-default port, which never matches.
  const m = url.host.match(/^([a-z0-9.-]+)\.(amazonaws\.com|api\.aws)$/);
  if (!m) return null;
  if (GLOBAL_SERVICES.has(m[1]) && m[2] === "amazonaws.com") {
    return {
      service: m[1],
      signingName: m[1],
      region: "us-east-1",
      global: true,
    };
  }
  const dot = m[1].lastIndexOf(".");
  const service = m[1].slice(0, Math.max(dot, 0));
  const region = m[1].slice(dot + 1);
  if (!isAwsRegion(region)) return null;

  let signingName: string | undefined;
  if (/^[a-z0-9-]+$/.test(service)) {
    signingName = Object.hasOwn(SIGNING_NAMES, service)
      ? SIGNING_NAMES[service]
      : service;
  } else if (Object.hasOwn(MULTI_LABEL_HOSTS, service)) {
    signingName = MULTI_LABEL_HOSTS[service];
  } else if (/^\d{12}\.s3-control$/.test(service)) {
    signingName = "s3";
  }
  if (service === "s3-control") signingName = "s3";
  return signingName ? { service, signingName, region, global: false } : null;
}
