import type {
  InterpretedRequest,
  ProxyInterpretInput,
} from "../../proxy/interpret";
import type { ProxyProvider } from "../../proxy/provider";
import { parseAwsCredential } from "./credential";
import {
  type AwsOperation,
  AwsRequestError,
  printable,
  readAwsRequest,
} from "./operations";
import { allowedAwsHosts, resolveAwsHost } from "./services";
import { type AwsKeys, canonicalizeAwsUrl, signV4 } from "./sigv4";
import { assumeRole } from "./sts";

// AWS through /v1/proxy. The broker signs each approved request (SigV4); see
// docs/AWS.md.

const CHECKSUM_HEADERS = [
  "algorithm",
  "crc32",
  "crc32c",
  "crc64nvme",
  "md5",
  "mode",
  "sha1",
  "sha256",
  "sha512",
  "type",
  "xxhash128",
  "xxhash3",
  "xxhash64",
].map((name) => `x-amz-checksum-${name}`);

function truncate(s: string, max: number): string {
  if (s.length <= max) return s;
  return `${s.slice(0, max)}… (${s.length - max} more characters)`;
}

function formatSize(bytes: number): string {
  if (bytes < 1024) return `${bytes} bytes`;
  return `${Number((bytes / 1024).toFixed(1))} KB`;
}

function accountId(metadata: unknown): string | null {
  const aws = (metadata as { aws?: { accountId?: unknown } } | null)?.aws;
  return typeof aws?.accountId === "string" ? aws.accountId : null;
}

// Prefix for the operations worth a second look.
function warning(op: AwsOperation, method: string): string {
  const deletes = op.name
    ? /^(Delete|Terminate|Remove|Detach|Untag|Deactivate)/i.test(op.name)
    : method === "DELETE";
  const iamChange =
    op.service.host === "iam" &&
    !/^(Get|List|Simulate|Generate)/.test(op.name ?? "");
  const marks = [iamChange && "IAM CHANGE", deletes && "DELETE"].filter(
    Boolean
  );
  return marks.length ? `⚠️ ${marks.join(", ")}: ` : "";
}

const S3_VERBS: Record<string, string> = {
  PutObject: "upload",
  GetObject: "download",
  DeleteObject: "delete",
};

function summarize(
  op: AwsOperation,
  input: ProxyInterpretInput,
  size: number
): string {
  const { label } = op.service;
  const method = input.method.toUpperCase();
  if (!op.name) {
    return `${label}: unrecognized request ${method} ${input.url.pathname}${input.url.search}`;
  }
  if (op.s3) {
    const action = S3_VERBS[op.name] ?? op.name;
    const suffix = op.name === "PutObject" ? ` (${formatSize(size)})` : "";
    return [`${label}: ${action}`, ...op.resources].join(" ") + suffix;
  }
  return `${label}: ${op.name}${op.service.globalRegion ? "" : ` in ${op.region}`}`;
}

function interpretAws(input: ProxyInterpretInput): InterpretedRequest | null {
  let op: AwsOperation;
  try {
    op = readAwsRequest({
      method: input.method,
      url: input.url,
      headers: input.headers ?? {},
      bodyBytes: input.bodyBytes ?? null,
    });
  } catch (err) {
    if (err instanceof AwsRequestError) return null;
    throw err;
  }
  const size = input.bodyBytes?.byteLength ?? 0;
  const account = `AWS account: ${accountId(input.accountMetadata) ?? "not linked"}`;
  const region = `region: ${op.service.globalRegion ? "global" : op.region}`;
  const resources = op.resources.map((r) => truncate(r, 300));
  const details = [
    account,
    region,
    `service: ${op.service.label}`,
    `operation: ${op.name ?? "not recognized; check the request line and body"}`,
    ...resources.map((r) => (op.s3 ? `object: ${r}` : r)),
  ];
  if (op.name === "CreateMicrovmAuthToken") {
    details.push(
      "Returns a token for the MicroVM's endpoint. The agent can use it without the vault until it expires."
    );
  }
  if (op.name === "CreateMicrovmShellAuthToken") {
    details.push(
      "Returns a token for a shell in the MicroVM. The agent can use it, and the MicroVM's execution role, without the vault until it expires."
    );
  }
  for (const [k, v] of op.fields) {
    if (k !== "Action" && k !== "Version") {
      details.push(`field ${k}: ${truncate(printable(v), 3000)}`);
    }
  }
  for (const [k, v] of Object.entries(input.headers ?? {})) {
    details.push(`header ${k}: ${truncate(v, 300)}`);
  }
  if (size) details.push(`body: ${formatSize(size)}`);
  return {
    summary: `${warning(op, input.method.toUpperCase())}${summarize(op, input, size)}`,
    details,
    notificationLines: [
      `${account}, ${region}`,
      ...(op.s3 ? [] : resources.slice(0, 3).map((r) => truncate(r, 120))),
    ],
  };
}

export const awsProxyProvider: ProxyProvider = {
  id: "aws",

  // Any AWS host, so unsupported ones get an explanation. isAllowedUpstreamUrl
  // decides.
  matchesUrl: (url) => url.hostname.endsWith(".amazonaws.com"),

  async isAllowedUpstreamUrl({ url }) {
    if (resolveAwsHost(url)) return { allowed: true };
    return {
      allowed: false,
      message: `AWS host not allowed. Allowed: ${allowedAwsHosts().join(", ")}`,
    };
  },

  allowedMethods: new Set(["GET", "POST", "PUT", "PATCH", "DELETE"]),

  extraAllowedRequestHeaders: new Set([
    "x-amz-target",
    "content-md5",
    "range",
    ...CHECKSUM_HEADERS,
  ]),

  applyUpstreamRequestHeaderDefaults() {},

  canonicalizeUrl: canonicalizeAwsUrl,

  checkRequest(request) {
    try {
      readAwsRequest(request);
      return null;
    } catch (err) {
      if (err instanceof AwsRequestError) return err.message;
      throw err;
    }
  },

  approvalScope(request) {
    let op: AwsOperation;
    try {
      op = readAwsRequest(request);
    } catch (err) {
      if (err instanceof AwsRequestError) return null;
      throw err;
    }
    if (!op.name) return null;
    const { label, globalRegion } = op.service;
    const where = globalRegion ? "" : ` in ${op.region}`;
    return {
      // "#" cannot occur in a URL path, so this never equals a plain endpoint.
      key: `${request.url.pathname}#${op.name}`,
      label: `${label}: ${op.name}${where}, ${
        op.resourceInPath
          ? `path ${request.url.pathname}`
          : "with any parameters and on any resource"
      }`,
    };
  },

  async signRequest(params) {
    const credential = parseAwsCredential(params.storedCredential);
    if (!credential) throw new Error("invalid AWS credential");
    const host = resolveAwsHost(params.url);
    if (!host) throw new Error("AWS host not allowed");

    const { roleArn } = credential;
    const keys: AwsKeys = roleArn
      ? await assumeRole({
          credential: { ...credential, roleArn },
          sessionName: `vault-${params.requestId}`,
        })
      : {
          accessKeyId: credential.accessKeyId,
          secretAccessKey: credential.secretAccessKey,
        };

    const signed = await signV4({
      method: params.method,
      url: params.url,
      headers: params.headers,
      bodyBytes: params.bodyBytes,
      service: host.service.signingName,
      region: host.region,
      keys,
    });

    const secrets = [
      signed.signature,
      credential.secretAccessKey,
      keys.secretAccessKey,
      ...(keys.sessionToken ? [keys.sessionToken] : []),
    ];
    return {
      url: signed.url,
      headers: signed.headers,
      // AWS explains a bad signature by echoing the canonical request, which
      // holds the session token (S3 also repeats it as hex).
      withholdResponse({ status, body }) {
        const text = Buffer.from(body).toString("latin1");
        const echoes =
          secrets.some((s) => text.includes(s)) ||
          (status >= 300 &&
            /SignatureDoesNotMatch|IncompleteSignature|InvalidSignature/.test(
              text
            ));
        return echoes
          ? "AWS rejected the broker's signature. Its response is withheld because it can repeat signing data."
          : null;
      },
    };
  },

  responseHeaders: [
    "x-amzn-requestid",
    "x-amz-request-id",
    "x-amzn-errortype",
    "etag",
  ],

  interpretRequest: interpretAws,
};
