import { bodyKind } from "../../proxy/contentType";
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
import { AWS_HOST_HELP, resolveAwsHost } from "./services";
import { type AwsKeys, canonicalizeAwsUrl, signV4 } from "./sigv4";
import { assumeRole } from "./sts";

// AWS through /v1/proxy. The broker signs each approved request (SigV4); see
// docs/AWS.md.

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

// Percent-encoded paths are hard to read (ARNs), so decode what stays unambiguous.
function readablePath(url: URL): string {
  return url.pathname
    .split("/")
    .map((segment) => {
      const decoded = decodeURIComponent(segment);
      return /[/?#%]/.test(decoded) ? segment : printable(decoded);
    })
    .join("/");
}

// Marks what deserves a second look.
function warning(op: AwsOperation, method: string): string {
  const deletes = op.name
    ? /^(Delete|Terminate|Remove|Detach|Untag|Deactivate)/i.test(op.name)
    : method === "DELETE";
  const iamChange =
    op.host.signingName === "iam" &&
    !/^(Get|List|Simulate|Generate)/.test(op.name ?? "");
  const marks = [iamChange && "IAM CHANGE", deletes && "DELETE"].filter(
    Boolean
  );
  return marks.length ? `⚠️ ${marks.join(", ")}: ` : "";
}

const S3_VERBS: Record<string, string> = {
  PUT: "upload",
  GET: "download",
  DELETE: "delete",
};

function summarize(
  op: AwsOperation,
  input: ProxyInterpretInput,
  size: number
): string {
  const { service, region, global } = op.host;
  const path = readablePath(input.url);
  if (
    service === "s3" &&
    /^\/[^/]+\/./.test(path) &&
    !input.url.search &&
    !input.headers?.["x-amz-copy-source"] &&
    S3_VERBS[input.method]
  ) {
    const suffix = input.method === "PUT" ? ` (${formatSize(size)})` : "";
    return `S3: ${S3_VERBS[input.method]} ${path.slice(1)}${suffix}`;
  }
  const what = op.name ?? `${input.method} ${path}${input.url.search}`;
  return `AWS ${service}: ${what}${global ? "" : ` in ${region}`}`;
}

function interpretAws(raw: ProxyInterpretInput): InterpretedRequest | null {
  const input = { ...raw, method: raw.method.toUpperCase() };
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
  const region = `region: ${op.host.global ? "global" : op.host.region}`;
  const details = [
    account,
    region,
    `service: ${op.host.service}`,
    `operation: ${op.name ?? (op.unclear ? "not named in the request" : `${input.method} ${readablePath(input.url)}`)}`,
  ];
  if (
    /(token|credential|password|secret|session|access-?key)/i.test(
      op.name ?? `${input.url.pathname}${input.url.search}`
    )
  ) {
    details.push(
      "This may return a secret or token that the agent can then use without the vault."
    );
  }
  if (op.fields.length) {
    for (const [k, v] of op.fields) {
      details.push(`field ${printable(k)}: ${truncate(printable(v), 3000)}`);
    }
  } else {
    details.push(...op.resources.map((r) => truncate(r, 300)));
  }
  for (const [k, v] of Object.entries(input.headers ?? {})) {
    details.push(`header ${k}: ${truncate(v, 300)}`);
  }
  if (size) {
    const hidden = bodyKind(input.headers?.["content-type"]) === "binary";
    details.push(
      `body: ${formatSize(size)}${hidden ? ", binary (content not shown)" : ""}`
    );
  }
  return {
    summary: `${warning(op, input.method)}${summarize(op, input, size)}`,
    details,
    notificationLines: [
      `${account}, ${region}`,
      ...op.resources.slice(0, 3).map((r) => truncate(r, 120)),
    ],
  };
}

// Set by the broker, or changed on the way so they can't be signed.
const DROPPED_HEADERS = new Set([
  "x-amz-date",
  "x-amz-security-token",
  "x-amz-content-sha256",
  "x-amz-user-agent",
  "x-amzn-trace-id",
]);

export const awsProxyProvider: ProxyProvider = {
  id: "aws",

  // Any AWS host, so unsupported ones get an explanation. isAllowedUpstreamUrl
  // decides.
  matchesUrl: (url) => /\.(amazonaws\.com|api\.aws)$/.test(url.hostname),

  async isAllowedUpstreamUrl({ url }) {
    if (resolveAwsHost(url)) return { allowed: true };
    return {
      allowed: false,
      message: `AWS host not allowed: ${AWS_HOST_HELP}`,
    };
  },

  allowedMethods: new Set(["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"]),

  extraAllowedRequestHeaders: new Set([
    "cache-control",
    "content-disposition",
    "content-encoding",
    "content-language",
    "content-md5",
    "expires",
    "if-modified-since",
    "if-unmodified-since",
    "range",
  ]),

  // AWS parameters travel in x-amz-* headers. All are signed and shown.
  allowsRequestHeader: (name) =>
    /^x-amzn?-[a-z0-9-]+$/.test(name) && !DROPPED_HEADERS.has(name),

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
    if (op.unclear) return null;
    const { service, region, global } = op.host;
    const where = global ? "" : ` in ${region}`;
    const { pathname, searchParams } = request.url;
    // "#" cannot occur in a URL path, so keys never equal a plain endpoint.
    if (op.name) {
      return {
        key: `${pathname}#${op.name}`,
        label: `AWS ${service}: ${op.name}${where}${pathname === "/" ? "" : ` at ${readablePath(request.url)}`}, with any parameters and on any resource`,
      };
    }
    // REST: for writes, the names of query parameters and x-amz-* headers can
    // choose the operation (S3 ?policy, x-amz-copy-source), so they must match.
    const names = ["GET", "HEAD"].includes(request.method)
      ? []
      : [
          ...new Set([
            ...searchParams.keys(),
            ...Object.keys(request.headers).filter((h) => /^x-amz/.test(h)),
          ]),
        ].sort();
    return {
      key: `${pathname}#${names.map(encodeURIComponent).join("&")}`,
      label: `AWS ${service}: ${request.method} ${readablePath(request.url)}${where}, with any ${names.length ? `body and any values for ${printable(names.join(", "))}` : "parameters"}`,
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
      service: host.signingName,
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
