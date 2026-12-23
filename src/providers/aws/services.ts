import { LAMBDA_ROUTES, type RestRoute } from "./lambdaRoutes";

// Which AWS hosts may be called, and how each one is signed and read.
// Adding a service that uses an existing style takes one row here; see
// docs/AWS.md. Never add a host whose name a customer can choose
// (execute-api, elb, lambda-url, bucket hosts): role requests carry a session
// token.

export type AwsService = {
  // `<host>.<region>.amazonaws.com`, or `<host>.amazonaws.com` when global.
  host: string;
  // Global services are signed for this region.
  globalRegion?: string;
  signingName: string;
  label: string;
  // rest-json: the method and path name the operation (looked up in `routes`).
  // s3: path-style REST. json: POST / with X-Amz-Target. form: POST / with
  // Action= in a form body.
  style: "rest-json" | "s3" | "json" | "form";
  routes?: RestRoute[];
  targetPrefix?: string;
  // When set, everything else is refused.
  onlyOperations?: string[];
  blockedOperations?: string[];
  // Body fields that name what the operation acts on.
  resourceFields: string[];
};

export const AWS_SERVICES: AwsService[] = [
  {
    host: "lambda",
    signingName: "lambda",
    label: "Lambda",
    style: "rest-json",
    routes: LAMBDA_ROUTES,
    resourceFields: [
      "FunctionName",
      "name",
      "Name",
      "imageIdentifier",
      "imageVersion",
      "baseImageArn",
      "codeArtifact",
      "Role",
      "executionRoleArn",
      "buildRoleArn",
      "ingressNetworkConnectors",
      "egressNetworkConnectors",
      "Principal",
    ],
  },
  {
    host: "s3",
    signingName: "s3",
    label: "S3",
    style: "s3",
    resourceFields: [],
  },
  {
    host: "logs",
    signingName: "logs",
    label: "CloudWatch Logs",
    style: "json",
    targetPrefix: "Logs_20140328",
    resourceFields: [
      "logGroupName",
      "logGroupNames",
      "logGroupIdentifier",
      "logGroupIdentifiers",
      "logGroupNamePrefix",
      "logGroupNamePattern",
      "logGroupArnList",
      "logStreamName",
      "logStreamNames",
      "resourceArn",
      "resourceIdentifier",
      "queryId",
      "policyName",
      "filterName",
      "destinationName",
      "destinationArn",
      "roleArn",
    ],
  },
  {
    host: "servicequotas",
    signingName: "servicequotas",
    label: "Service Quotas",
    style: "json",
    targetPrefix: "ServiceQuotasV20190624",
    resourceFields: ["ServiceCode", "QuotaCode", "DesiredValue", "ResourceARN"],
  },
  {
    host: "sts",
    signingName: "sts",
    label: "STS",
    style: "form",
    // Everything else on STS exists to hand out credentials.
    onlyOperations: ["GetCallerIdentity"],
    resourceFields: [],
  },
  {
    host: "iam",
    globalRegion: "us-east-1",
    signingName: "iam",
    label: "IAM",
    style: "form",
    // Calls that return, set or register a credential the caller could then
    // use without the vault.
    blockedOperations: [
      "CreateAccessKey",
      "CreateLoginProfile",
      "UpdateLoginProfile",
      "ChangePassword",
      "CreateServiceSpecificCredential",
      "ResetServiceSpecificCredential",
      "CreateVirtualMFADevice",
      "UploadSigningCertificate",
      "UploadSSHPublicKey",
      "AcceptDelegationRequest",
      "SendDelegationToken",
    ],
    resourceFields: [
      "UserName",
      "RoleName",
      "GroupName",
      "InstanceProfileName",
      "PolicyArn",
      "PolicyName",
      "Name",
      "AccessKeyId",
      "OpenIDConnectProviderArn",
      "SAMLProviderArn",
      "TemplateArn",
    ],
  },
];

// Regions of the standard partition (no China, GovCloud or isolated regions).
export function isAwsRegion(region: string): boolean {
  return /^(af|ap|ca|eu|il|me|mx|sa|us)-(central|north|south|east|west|northeast|northwest|southeast|southwest)-[1-9]$/.test(
    region
  );
}

export function resolveAwsHost(
  url: URL
): { service: AwsService; region: string } | null {
  // `host` includes a non-default port, which no row matches.
  const m = url.host.match(/^([a-z0-9-]+)(?:\.([a-z0-9-]+))?\.amazonaws\.com$/);
  const service = m && AWS_SERVICES.find((s) => s.host === m[1]);
  if (!service) return null;
  if (service.globalRegion) {
    return m[2] ? null : { service, region: service.globalRegion };
  }
  return m[2] && isAwsRegion(m[2]) ? { service, region: m[2] } : null;
}

export function allowedAwsHosts(): string[] {
  return AWS_SERVICES.map(
    (s) => `${s.host}${s.globalRegion ? "" : ".<region>"}.amazonaws.com`
  );
}
