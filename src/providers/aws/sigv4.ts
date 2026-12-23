import { bufferSource } from "../../crypto/bytes";

// AWS Signature Version 4 on WebCrypto (Workers and Bun). Checked against
// botocore's signer in tests/aws_sigv4.test.ts.

export type AwsKeys = {
  accessKeyId: string;
  secretAccessKey: string;
  sessionToken?: string;
};

export function encodeRfc3986(s: string): string {
  return encodeURIComponent(s).replace(
    /[!'()*]/g,
    (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`
  );
}

function compareBytes(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

// The one spelling of a URL that is shown, signed and sent: RFC 3986 escapes
// (space is %20, a literal plus is %2B) and query pairs in byte order. A "+"
// in the query means a space, as in canonicalizeUrl; in the path it is a plus.
export function canonicalizeAwsUrl(url: URL): string {
  let path: string;
  try {
    path = url.pathname
      .split("/")
      .map((segment) => encodeRfc3986(decodeURIComponent(segment)))
      .join("/");
  } catch {
    throw new Error("upstream_url path must be percent-encoded UTF-8");
  }
  const query = [...url.searchParams.entries()]
    .map(([k, v]) => [encodeRfc3986(k), encodeRfc3986(v)])
    .sort((a, b) => compareBytes(a[0], b[0]) || compareBytes(a[1], b[1]))
    .map(([k, v]) => `${k}=${v}`)
    .join("&");
  return `https://${url.host}${path}${query ? `?${query}` : ""}`;
}

function hex(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString("hex");
}

async function sha256(bytes: Uint8Array): Promise<string> {
  return hex(
    new Uint8Array(await crypto.subtle.digest("SHA-256", bufferSource(bytes)))
  );
}

async function hmac(key: Uint8Array, message: string): Promise<Uint8Array> {
  const k = await crypto.subtle.importKey(
    "raw",
    bufferSource(key),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  return new Uint8Array(
    await crypto.subtle.sign("HMAC", k, new TextEncoder().encode(message))
  );
}

// Signs every header it is given. Returns the exact URL and headers to send;
// the signature covers both, so neither may be changed afterwards.
export async function signV4(params: {
  method: string;
  url: URL;
  headers: Record<string, string>;
  bodyBytes: Uint8Array | null;
  service: string;
  region: string;
  keys: AwsKeys;
  now?: Date;
}): Promise<{
  url: string;
  headers: Record<string, string>;
  signature: string;
}> {
  const url = canonicalizeAwsUrl(params.url);
  const sent = new URL(url);
  const utf8 = new TextEncoder();
  const amzDate = (params.now ?? new Date())
    .toISOString()
    .replace(/[-:]|\.\d{3}/g, "");
  const date = amzDate.slice(0, 8);
  const payloadHash = await sha256(params.bodyBytes ?? new Uint8Array());

  const headers: Record<string, string> = {};
  for (const [k, v] of Object.entries(params.headers)) {
    headers[k.toLowerCase()] = v;
  }
  headers["x-amz-date"] = amzDate;
  if (params.keys.sessionToken) {
    headers["x-amz-security-token"] = params.keys.sessionToken;
  }
  if (params.service === "s3") headers["x-amz-content-sha256"] = payloadHash;

  const signed = Object.entries({ ...headers, host: sent.host }).sort((a, b) =>
    compareBytes(a[0], b[0])
  );
  const signedNames = signed.map(([k]) => k).join(";");
  // Every service but S3 signs the path escaped a second time.
  const canonicalPath =
    params.service === "s3"
      ? sent.pathname
      : sent.pathname.split("/").map(encodeRfc3986).join("/");
  const canonicalRequest = [
    params.method,
    canonicalPath,
    sent.search.slice(1),
    ...signed.map(([k, v]) => `${k}:${v.trim().replace(/\s+/g, " ")}`),
    "",
    signedNames,
    payloadHash,
  ].join("\n");

  const scope = `${date}/${params.region}/${params.service}/aws4_request`;
  const stringToSign = [
    "AWS4-HMAC-SHA256",
    amzDate,
    scope,
    await sha256(utf8.encode(canonicalRequest)),
  ].join("\n");
  let key = utf8.encode(`AWS4${params.keys.secretAccessKey}`) as Uint8Array;
  for (const part of scope.split("/")) key = await hmac(key, part);
  const signature = hex(await hmac(key, stringToSign));

  headers.authorization = `AWS4-HMAC-SHA256 Credential=${params.keys.accessKeyId}/${scope}, SignedHeaders=${signedNames}, Signature=${signature}`;
  return { url, headers, signature };
}
