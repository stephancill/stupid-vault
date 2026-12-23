import type { AwsCredential } from "./credential";
import { type AwsKeys, encodeRfc3986, signV4 } from "./sigv4";

// The broker's own STS calls: checking a new credential and assuming the role
// for each execution. Errors carry only the AWS error code, never the response
// text, which can echo what was signed.

const ROLE_SESSION_SECONDS = 900;

export class AwsStsError extends Error {
  code: string;

  constructor(action: string, code: string) {
    super(`AWS STS ${action} failed: ${code}`);
    this.name = "AwsStsError";
    this.code = code;
  }
}

function tag(xml: string, name: string): string | null {
  return xml.match(new RegExp(`<${name}>([^<]+)</${name}>`))?.[1] ?? null;
}

async function callSts(params: {
  region: string;
  keys: AwsKeys;
  action: string;
  fields?: Record<string, string>;
}): Promise<string> {
  const body = Object.entries({
    Action: params.action,
    Version: "2011-06-15",
    ...params.fields,
  })
    .map(([k, v]) => `${k}=${encodeRfc3986(v)}`)
    .join("&");
  const bodyBytes = new TextEncoder().encode(body);
  const signed = await signV4({
    method: "POST",
    url: new URL(`https://sts.${params.region}.amazonaws.com/`),
    headers: { "content-type": "application/x-www-form-urlencoded" },
    bodyBytes,
    service: "sts",
    region: params.region,
    keys: params.keys,
  });
  let res: Response;
  let text: string;
  try {
    res = await fetch(signed.url, {
      method: "POST",
      headers: signed.headers,
      body: bodyBytes,
      redirect: "manual",
      signal: AbortSignal.timeout(15_000),
    });
    text = await res.text();
  } catch {
    throw new AwsStsError(params.action, "Unreachable");
  }
  if (res.status !== 200) {
    const code = tag(text, "Code");
    throw new AwsStsError(
      params.action,
      code && /^[A-Za-z.]{1,64}$/.test(code) ? code : `HTTP${res.status}`
    );
  }
  return text;
}

export async function getCallerIdentity(params: {
  region: string;
  keys: AwsKeys;
}): Promise<{ accountId: string; arn: string }> {
  const xml = await callSts({ ...params, action: "GetCallerIdentity" });
  const accountId = tag(xml, "Account");
  const arn = tag(xml, "Arn");
  if (!accountId || !arn) {
    throw new AwsStsError("GetCallerIdentity", "InvalidResponse");
  }
  return { accountId, arn };
}

export async function assumeRole(params: {
  credential: Pick<
    AwsCredential,
    "accessKeyId" | "secretAccessKey" | "region" | "externalId"
  > & { roleArn: string };
  sessionName: string;
}): Promise<AwsKeys> {
  const { credential } = params;
  const xml = await callSts({
    region: credential.region,
    keys: {
      accessKeyId: credential.accessKeyId,
      secretAccessKey: credential.secretAccessKey,
    },
    action: "AssumeRole",
    fields: {
      RoleArn: credential.roleArn,
      RoleSessionName: params.sessionName,
      DurationSeconds: String(ROLE_SESSION_SECONDS),
      ...(credential.externalId ? { ExternalId: credential.externalId } : {}),
    },
  });
  const accessKeyId = tag(xml, "AccessKeyId");
  const secretAccessKey = tag(xml, "SecretAccessKey");
  const sessionToken = tag(xml, "SessionToken");
  if (!accessKeyId || !secretAccessKey || !sessionToken) {
    throw new AwsStsError("AssumeRole", "InvalidResponse");
  }
  return { accessKeyId, secretAccessKey, sessionToken };
}
