import { bodyKind, mediaType } from "../../proxy/contentType";
import type { ProxyUpstreamRequest } from "../../proxy/provider";
import { AWS_HOST_HELP, type AwsHost, resolveAwsHost } from "./services";

// Reads what an AWS request does, for any service, from how AWS protocols name
// operations: X-Amz-Target, Action= in a form body, a /service/../operation/.. path,
// or else the method and path. The user approves every request, so this only refuses
// what would make the approval page wrong, and calls that hand out AWS keys.

export class AwsRequestError extends Error {}

export type AwsOperation = {
  host: AwsHost;
  // The operation AWS is told to run. Null for REST requests, which are described
  // by method and path, and for unclear ones.
  name: string | null;
  // POST / without an operation name: nothing says what it does.
  unclear: boolean;
  // Body fields that name what the operation acts on.
  resources: string[];
  // Decoded form fields, for the approval page.
  fields: Array<[string, string]>;
};

// These would let the agent keep using AWS without the vault. STS exists to hand
// out credentials, so only its identity check is allowed.
const BLOCKED_IAM_OPERATIONS = [
  "createaccesskey",
  "createloginprofile",
  "updateloginprofile",
  "createservicespecificcredential",
  "resetservicespecificcredential",
];

// Escapes characters that could make text on the approval page look different
// from what it is (controls, bidirectional overrides, invisible characters).
export function printable(s: string): string {
  return s.replace(
    /[\p{C}\p{Zl}\p{Zp}]/gu,
    (c) => `\\u{${(c.codePointAt(0) ?? 0).toString(16)}}`
  );
}

function fail(message: string): never {
  throw new AwsRequestError(message);
}

// JSON.parse keeps the last of two equal keys; AWS may keep the first.
// `text` must already be valid JSON.
function hasDuplicateKeys(text: string): boolean {
  const open: Array<Set<string> | null> = [];
  let last = "";
  for (const [token] of text.matchAll(/"[^"\\]*(?:\\.[^"\\]*)*"|[{}[\]:]/g)) {
    if (token === "{") open.push(new Set());
    else if (token === "[") open.push(null);
    else if (token === "}" || token === "]") open.pop();
    else if (token === ":") {
      const keys = open.at(-1);
      const key = JSON.parse(last) as string;
      if (keys?.has(key)) return true;
      keys?.add(key);
    } else last = token;
  }
  return false;
}

function parseJsonBody(text: string): unknown {
  let json: unknown;
  try {
    json = JSON.parse(text);
  } catch {
    fail("the body must be valid JSON");
  }
  if (hasDuplicateKeys(text)) {
    fail("the JSON body repeats a key, so its meaning is ambiguous");
  }
  return json;
}

function parseFormBody(text: string): Array<[string, string]> {
  if (!/^[A-Za-z0-9\-._~%+*=&:/,@!$'()]*$/.test(text)) {
    fail("percent-encode the form body (RFC 3986)");
  }
  const seen = new Set<string>();
  return text
    .split("&")
    .filter(Boolean)
    .map((pair) => {
      const [rawName] = pair.split("=", 1);
      let name: string;
      let value: string;
      try {
        name = decodeURIComponent(rawName.replace(/\+/g, " "));
        value = decodeURIComponent(
          pair.slice(rawName.length + 1).replace(/\+/g, " ")
        );
      } catch {
        fail("the form body must be percent-encoded UTF-8");
      }
      if (seen.has(name.toLowerCase())) {
        fail(
          `form field ${printable(name).slice(0, 100)} is given more than once`
        );
      }
      seen.add(name.toLowerCase());
      return [name, value] as [string, string];
    });
}

// Fields such as logGroupName, FunctionName, RoleArn, InstanceId.1, QuotaCode.
function pickResources(fields: Array<[string, unknown]>): string[] {
  return fields
    .filter(
      ([k, v]) =>
        /(name|arn|id|identifier|code|bucket|key)s?(\.member)?(\.\d+)?$/i.test(
          k
        ) &&
        v != null &&
        v !== ""
    )
    .map(
      ([k, v]) =>
        `${printable(k)}: ${printable(typeof v === "string" ? v : JSON.stringify(v))}`
    );
}

export function readAwsRequest(req: ProxyUpstreamRequest): AwsOperation {
  const { url } = req;
  const host = resolveAwsHost(url);
  if (!host) fail(`AWS host not allowed: ${AWS_HOST_HELP}`);

  for (const [k, v] of Object.entries(req.headers)) {
    if (!/^[\x20-\x7e]*$/.test(v)) fail(`header ${k} must be printable ASCII`);
  }
  const contentType = req.headers["content-type"];
  const charset = contentType?.match(/charset\s*=\s*"?([^";]*)/i);
  if (charset && charset[1].trim().toLowerCase() !== "utf-8") {
    fail("the content-type charset must be utf-8");
  }
  for (const k of url.searchParams.keys()) {
    if (
      /^(x-amz-(algorithm|credential|date|expires|security-token|signature|signedheaders)|awsaccesskeyid)$/i.test(
        k
      )
    ) {
      fail("signing parameters are not allowed; the broker signs requests");
    }
    if (/^action$/i.test(k)) fail("send Action in a form body, not the query");
  }

  const text = req.bodyBytes?.byteLength
    ? new TextDecoder().decode(req.bodyBytes)
    : "";
  const names: string[] = [];
  let resources: string[] = [];
  let fields: Array<[string, string]> = [];

  const target = req.headers["x-amz-target"];
  if (target != null) {
    const name = target.match(/^[\w.]+\.([A-Za-z]\w*)$/)?.[1];
    if (!name) fail("x-amz-target must be <Service>.<Operation>");
    names.push(name);
  }
  const inPath = url.pathname.match(
    /^\/service\/[\w.]+\/operation\/([A-Za-z]\w*)\/?$/
  )?.[1];
  if (inPath) names.push(inPath);

  // S3 bodies are the caller's own files, not parameters.
  if (text && host.signingName !== "s3") {
    if (mediaType(contentType) === "application/x-www-form-urlencoded") {
      fields = parseFormBody(text);
      const action = fields.find(([k]) => k.toLowerCase() === "action")?.[1];
      if (action != null) {
        if (!/^[A-Za-z]\w*$/.test(action)) fail("invalid Action");
        names.push(action);
      }
      resources = pickResources(fields);
    } else if (bodyKind(contentType) === "json") {
      const json = parseJsonBody(text);
      if (json && typeof json === "object" && !Array.isArray(json)) {
        resources = pickResources(Object.entries(json));
      }
    }
  }
  if (names.length > 1) fail("the request names more than one operation");
  const name = names[0] ?? null;

  if (host.signingName === "sts" || host.signingName === "iam") {
    if (!name) fail(`${host.service} requests need Action=<Operation>`);
    const lower = name.toLowerCase();
    if (host.signingName === "sts" && lower !== "getcalleridentity") {
      fail(
        `STS ${name} is blocked: only GetCallerIdentity is allowed, because other calls return AWS credentials`
      );
    }
    if (BLOCKED_IAM_OPERATIONS.includes(lower)) {
      fail(
        `IAM ${name} is blocked: it hands out credentials that would work without the vault`
      );
    }
  }

  return {
    host,
    name,
    unclear: !name && req.method === "POST" && url.pathname === "/",
    resources,
    fields,
  };
}
