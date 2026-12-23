import {
  afterAll,
  beforeAll,
  beforeEach,
  describe,
  expect,
  spyOn,
  test,
} from "bun:test";

import { createApp } from "../src/app";
import { createConnectState } from "../src/connect/state";
import { db } from "../src/db/client";
import { migrate } from "../src/db/migrate";
import { configureEnv, type Env, env } from "../src/env";
import { awsProxyProvider } from "../src/providers/aws/proxy";
import { resolveAwsHost } from "../src/providers/aws/services";
import { signV4 } from "../src/providers/aws/sigv4";
import { interpretProxyRequest } from "../src/proxy/interpret";
import { getProxyProviderForUrl } from "../src/proxy/providerRegistry";
import * as notify from "../src/push/notify";
import { createApprovalFlow } from "./helpers/approvalFlow";

type JsonRecord = Record<string, unknown>;

const ORIGIN = "https://broker.test";
const KEY = "pb_aws_key";
const USER_KEY_ID = "AKIAIOSFODNN7EXAMPLE";
const USER_SECRET = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";
const ROLE_KEYS = {
  accessKeyId: "ASIAROLEEXAMPLE12345",
  secretAccessKey: "roleSecretEXAMPLE/roleSecretEXAMPLE+1234",
  sessionToken: "IQoJb3JpZ2luSESSIONTOKENexample//abc+def==",
};
const ROLE_ARN = "arn:aws:iam::123456789012:role/stupid-vault";
const LAMBDA = "https://lambda.us-east-1.amazonaws.com";
const LOGS = "https://logs.us-east-1.amazonaws.com/";
const JSON11 = "application/x-amz-json-1.1";
const FORM = "application/x-www-form-urlencoded";

type Sent = {
  url: string;
  method: string;
  headers: Record<string, string>;
  body: string;
  redirect?: string;
};

let prevEnv: Env;
const realFetch = globalThis.fetch;
let sts: Sent[] = [];
let upstream: Sent[] = [];
let callerArn = "arn:aws:iam::123456789012:user/vault";
let assumeRoleError: string | null = null;
let respond: (req: Sent) => Response = () => new Response("{}");

await migrate();
const app = createApp();
const flow = createApprovalFlow({ app, origin: ORIGIN });

function record(url: URL, init?: RequestInit): Sent {
  return {
    url: url.toString(),
    method: init?.method ?? "GET",
    headers: Object.fromEntries(new Headers(init?.headers)),
    body: init?.body
      ? Buffer.from(init.body as Uint8Array).toString("utf8")
      : "",
    redirect: init?.redirect,
  };
}

beforeAll(() => {
  prevEnv = env;
  configureEnv({
    ...env,
    APP_BASE_URL: ORIGIN,
    APP_SECRET: "test-app-secret",
    PB_TEST_BYPASS_OAUTH: false,
    ALLOW_SIGNUP: true,
  });
  globalThis.fetch = (async (
    input: string | URL | Request,
    init?: RequestInit
  ) => {
    const url = new URL(
      input instanceof Request ? input.url : input.toString()
    );
    if (!url.hostname.endsWith(".amazonaws.com")) return realFetch(input, init);
    const req = record(url, init);
    const action = new URLSearchParams(req.body).get("Action");
    if (url.hostname.startsWith("sts.") && action === "AssumeRole") {
      sts.push(req);
      if (assumeRoleError) {
        return new Response(
          `<ErrorResponse><Error><Code>${assumeRoleError}</Code><Message>signed ${req.headers.authorization}</Message></Error></ErrorResponse>`,
          { status: 403 }
        );
      }
      return new Response(
        `<AssumeRoleResponse><Credentials><AccessKeyId>${ROLE_KEYS.accessKeyId}</AccessKeyId><SecretAccessKey>${ROLE_KEYS.secretAccessKey}</SecretAccessKey><SessionToken>${ROLE_KEYS.sessionToken}</SessionToken></Credentials></AssumeRoleResponse>`
      );
    }
    if (url.hostname.startsWith("sts.") && action === "GetCallerIdentity") {
      sts.push(req);
      return new Response(
        `<GetCallerIdentityResponse><Arn>${callerArn}</Arn><UserId>X</UserId><Account>123456789012</Account></GetCallerIdentityResponse>`
      );
    }
    upstream.push(req);
    return respond(req);
  }) as typeof fetch;
});

afterAll(() => {
  configureEnv(prevEnv);
  globalThis.fetch = realFetch;
});

beforeEach(async () => {
  const database = await db();
  for (const table of [
    "credential_grants",
    "approval_windows",
    "webauthn_challenges",
    "auth_challenges",
    "web_sessions",
    "proxy_requests",
    "linked_accounts",
    "user_passkeys",
    "user_keys",
    "connect_states",
    "api_keys",
    "audit_events",
    "users",
  ]) {
    await database.exec(`DELETE FROM ${table};`);
  }
  sts = [];
  upstream = [];
  callerArn = "arn:aws:iam::123456789012:user/vault";
  assumeRoleError = null;
  respond = () =>
    new Response('{"ok":true}', {
      headers: { "content-type": "application/json" },
    });
});

async function connect(userId: string, fields: Record<string, string> = {}) {
  const { state } = await createConnectState({
    userId,
    provider: "aws",
    ttlMs: 60_000,
  });
  const res = await app.request("/v1/accounts/connect/aws", {
    method: "POST",
    headers: { "content-type": FORM },
    body: new URLSearchParams({
      state,
      access_key_id: USER_KEY_ID,
      secret_access_key: USER_SECRET,
      region: "us-east-1",
      ...fields,
    }).toString(),
  });
  return { status: res.status, html: await res.text() };
}

async function linkedUser(fields: Record<string, string> = {}) {
  const userId = await flow.signUp(KEY);
  expect((await connect(userId, fields)).status).toBe(200);
  sts = [];
  return userId;
}

async function create(body: JsonRecord) {
  const res = await app.request("/v1/proxy/request", {
    method: "POST",
    headers: {
      "content-type": "application/json",
      authorization: `Bearer ${KEY}`,
      "x-forwarded-for": "203.0.113.7",
    },
    body: JSON.stringify(body),
  });
  const json = (await res.json()) as JsonRecord;
  return { status: res.status, json, id: json.request_id as string };
}

function execute(id: string) {
  return app.request(`/v1/proxy/requests/${id}/execute`, {
    method: "POST",
    headers: { authorization: `Bearer ${KEY}` },
  });
}

function logsRequest(operation: string, body: unknown = {}) {
  return {
    upstream_url: LOGS,
    method: "POST",
    headers: {
      "content-type": JSON11,
      "x-amz-target": `Logs_20140328.${operation}`,
    },
    body,
  };
}

function formRequest(host: string, body: string) {
  return {
    upstream_url: `https://${host}/`,
    method: "POST",
    headers: { "content-type": FORM },
    body,
  };
}

describe("AWS hosts", () => {
  const allowed = async (host: string) =>
    (
      await awsProxyProvider.isAllowedUpstreamUrl({
        userId: "u",
        url: new URL(`https://${host}/`),
      })
    ).allowed;

  test.each([
    ["lambda.us-east-1.amazonaws.com", "lambda"],
    ["s3.ap-southeast-7.amazonaws.com", "s3"],
    ["ec2.us-east-1.amazonaws.com", "ec2"],
    ["dynamodb.eu-central-1.amazonaws.com", "dynamodb"],
    ["some-future-service.us-west-2.amazonaws.com", "some-future-service"],
    ["dsql.us-west-2.api.aws", "dsql"],
    ["bedrock-runtime.us-west-2.amazonaws.com", "bedrock"],
    ["api.ecr.us-west-2.amazonaws.com", "ecr"],
    ["123456789012.s3-control.us-west-2.amazonaws.com", "s3"],
    ["iam.amazonaws.com", "iam"],
    ["route53.amazonaws.com", "route53"],
  ])("allows %s, signed as %s", async (host, signingName) => {
    expect(await allowed(host)).toBe(true);
    expect(resolveAwsHost(new URL(`https://${host}/`))?.signingName).toBe(
      signingName
    );
  });

  // Names customers can choose or be given, and other partitions.
  test.each([
    "abc123.execute-api.us-east-1.amazonaws.com",
    "abc123.execute-api.us-east-1.api.aws",
    "my-lb.us-east-1.elb.amazonaws.com",
    "ec2-1-2-3-4.compute-1.amazonaws.com",
    "ec2-1-2-3-4.us-west-2.compute.amazonaws.com",
    "abc.lambda-url.us-east-1.on.aws",
    "my-bucket.s3.us-east-1.amazonaws.com",
    "api.s3.us-east-1.amazonaws.com",
    "my-bucket.s3.amazonaws.com",
    "constructor.amazonaws.com",
    "constructor.x.us-east-1.amazonaws.com",
    "lambda.us-gov-west-1.amazonaws.com",
    "lambda.cn-north-1.amazonaws.com",
    "lambda.evil.amazonaws.com",
    "lambda.us-east-1.amazonaws.com:8443",
    "lambda.us-east-1.amazonaws.com.",
    "lambda.us-east-1.amazonaws.com.evil.com",
  ])("rejects %s", async (host) => {
    expect(await allowed(host)).toBe(false);
  });

  test("look-alikes outside amazonaws.com select no provider", () => {
    for (const host of [
      "lambda.us-east-1.amazonaws.com.evil.com",
      "evilamazonaws.com",
    ]) {
      expect(() => getProxyProviderForUrl(new URL(`https://${host}/`))).toThrow(
        "disallowed upstream host"
      );
    }
  });
});

describe("AWS request rules", () => {
  function check(params: {
    url: string;
    method?: string;
    headers?: Record<string, string>;
    body?: string;
  }) {
    return awsProxyProvider.checkRequest?.({
      method: params.method ?? "GET",
      url: new URL(params.url),
      headers: params.headers ?? {},
      bodyBytes: params.body ? new TextEncoder().encode(params.body) : null,
    });
  }
  const form = (host: string, body: string, url = `https://${host}/`) =>
    check({ url, method: "POST", headers: { "content-type": FORM }, body });
  const logs = (target: string, body = "{}", contentType = JSON11) =>
    check({
      url: LOGS,
      method: "POST",
      headers: { "content-type": contentType, "x-amz-target": target },
      body,
    });
  const STS = "sts.us-east-1.amazonaws.com";

  test("accepts the supported shapes", () => {
    expect(check({ url: `${LAMBDA}/2025-09-09/microvm-images` })).toBeNull();
    expect(logs("Logs_20140328.FilterLogEvents")).toBeNull();
    expect(form(STS, "Action=GetCallerIdentity&Version=2011-06-15")).toBeNull();
    expect(form("iam.amazonaws.com", "Action=GetRole&RoleName=x")).toBeNull();
  });

  test.each([
    "AssumeRole",
    "GetSessionToken",
    "GetFederationToken",
    "GetWebIdentityToken",
    "assumerole",
  ])("blocks STS %s", (action) => {
    expect(form(STS, `Action=${action}`)).toContain("blocked");
  });

  test.each([
    "CreateAccessKey",
    "createaccesskey",
    "CreateLoginProfile",
    "UpdateLoginProfile",
    "CreateServiceSpecificCredential",
    "ResetServiceSpecificCredential",
  ])("blocks IAM %s", (action) => {
    expect(form("iam.amazonaws.com", `Action=${action}&UserName=x`)).toContain(
      "blocked"
    );
  });

  test("the blocks can't be avoided with another protocol", () => {
    const cbor = (service: string, op: string, target?: string) =>
      check({
        url: `https://${service}/service/X/operation/${op}`,
        method: "POST",
        headers: target ? { "x-amz-target": target } : {},
      });
    expect(cbor("iam.amazonaws.com", "CreateAccessKey")).toContain("blocked");
    expect(cbor(STS, "AssumeRole")).toContain("blocked");
    expect(cbor("iam.amazonaws.com", "GetUser", "X.CreateAccessKey")).toContain(
      "more than one operation"
    );
    expect(form("iam.amazonaws.com", "UserName=x")).toContain("need Action");
  });

  test("refuses ambiguous form bodies", () => {
    const iam = "iam.amazonaws.com";
    expect(form(iam, "Action=ListUsers&Action=CreateUser")).toContain(
      "more than once"
    );
    expect(form(iam, "Action=ListUsers&%41ction=CreateUser")).toContain(
      "more than once"
    );
    expect(form(iam, "Action=ListUsers;Action=CreateUser")).toContain(
      "percent-encode"
    );
    expect(form(iam, "?Action=ListUsers")).toContain("percent-encode");
    expect(
      form(iam, "Action=ListUsers", `https://${iam}/?Action=CreateUser`)
    ).toContain("not the query");
  });

  test("refuses JSON calls the page would show wrongly", () => {
    expect(logs("FilterLogEvents")).toContain("x-amz-target");
    expect(
      logs("Logs_20140328.X", "{}", `${JSON11}; charset=utf-16`)
    ).toContain("charset");
    expect(
      logs(
        "Logs_20140328.DeleteLogGroup",
        '{"logGroupName":"a","x":{"logGroupName":"ok"},"logGroup\\u004eame":"b"}'
      )
    ).toContain("repeats a key");
    expect(
      logs("Logs_20140328.X", '{"a":[{"k":":{"},{"k":"\\"k\\":"}],"b":"a"}')
    ).toBeNull();
  });

  test("refuses signing parameters in the query", () => {
    expect(
      check({ url: `${LAMBDA}/2015-03-31/functions?X-Amz-Signature=abc` })
    ).toContain("signing parameters");
  });

  test("REST windows tell apart writes that parameters turn into others", () => {
    const key = (
      method: string,
      path: string,
      headers: Record<string, string> = {}
    ) =>
      awsProxyProvider.approvalScope?.({
        method,
        url: new URL(`https://s3.us-east-1.amazonaws.com${path}`),
        headers,
        bodyBytes: null,
      })?.key;
    expect(key("DELETE", "/b-1")).not.toBe(key("DELETE", "/b-1?policy="));
    expect(key("PUT", "/b-1/k")).not.toBe(
      key("PUT", "/b-1/k", { "x-amz-copy-source": "/x/y" })
    );
    // Reading the next page needs no new approval.
    expect(key("GET", "/b-1")).toBe(key("GET", "/b-1?continuation-token=x"));
  });
});

describe("AWS approval text", () => {
  const show = (
    method: string,
    url: string,
    headers: Record<string, string> = {},
    body?: string | Uint8Array
  ) =>
    interpretProxyRequest({
      method,
      url: new URL(url),
      headers,
      bodyBytes:
        typeof body === "string" ? new TextEncoder().encode(body) : body,
      accountMetadata: { aws: { accountId: "123456789012" } },
    });

  test("names the operation, resource, region and account", () => {
    const run = show(
      "POST",
      `${LAMBDA}/2025-09-09/microvms`,
      { "content-type": "application/json" },
      '{"imageIdentifier":"img-1","executionRoleArn":"arn:aws:iam::1:role/x"}'
    );
    expect(run.summary).toBe(
      "AWS lambda: POST /2025-09-09/microvms in us-east-1"
    );
    expect(run.details).toContain("AWS account: 123456789012");
    expect(run.details).toContain("imageIdentifier: img-1");
    expect(run.notificationLines?.[0]).toBe(
      "AWS account: 123456789012, region: us-east-1"
    );

    expect(
      show(
        "PUT",
        "https://s3.us-east-1.amazonaws.com/my-bucket/app.zip",
        { "content-type": "application/octet-stream" },
        new Uint8Array(12 * 1024)
      ).summary
    ).toBe("S3: upload my-bucket/app.zip (12 KB)");
    expect(
      show(
        "POST",
        LOGS,
        {
          "content-type": JSON11,
          "x-amz-target": "Logs_20140328.FilterLogEvents",
        },
        '{"logGroupName":"/a"}'
      ).summary
    ).toBe("AWS logs: FilterLogEvents in us-east-1");
  });

  test("marks deletes and IAM changes, and shows decoded form fields", () => {
    expect(show("DELETE", `${LAMBDA}/2015-03-31/functions/my-fn`).summary).toBe(
      "⚠️ DELETE: AWS lambda: DELETE /2015-03-31/functions/my-fn in us-east-1"
    );
    const iam = show(
      "POST",
      "https://iam.amazonaws.com/",
      { "content-type": FORM },
      "Action=DetachRolePolicy&RoleName=r&PolicyArn=arn%3Aaws%3Aiam%3A%3Aaws%3Apolicy%2FX"
    );
    expect(iam.summary).toBe("⚠️ IAM CHANGE, DELETE: AWS iam: DetachRolePolicy");
    expect(iam.details).toContain("field PolicyArn: arn:aws:iam::aws:policy/X");
    expect(
      show(
        "POST",
        "https://iam.amazonaws.com/",
        { "content-type": FORM },
        "Action=ListRoles"
      ).summary
    ).toBe("AWS iam: ListRoles");
  });

  test("reads services it has no code for", () => {
    const ec2 = show(
      "POST",
      "https://ec2.us-east-1.amazonaws.com/",
      { "content-type": FORM },
      "Action=TerminateInstances&InstanceId.1=i-1&InstanceId.2=i-2&Version=2016-11-15"
    );
    expect(ec2.summary).toBe(
      "⚠️ DELETE: AWS ec2: TerminateInstances in us-east-1"
    );
    expect(ec2.notificationLines).toContain("InstanceId.2: i-2");
    const ecr = show(
      "POST",
      "https://api.ecr.us-east-1.amazonaws.com/",
      {
        "content-type": JSON11,
        "x-amz-target":
          "AmazonEC2ContainerRegistry_V20150921.GetAuthorizationToken",
      },
      "{}"
    );
    expect(ecr.summary).toBe("AWS api.ecr: GetAuthorizationToken in us-east-1");
    expect(ecr.details.join()).toContain("without the vault");
    expect(
      show(
        "POST",
        `${LAMBDA}/2025-09-09/microvms/arn%3Aaws%3Ax/shell-auth-token`
      ).summary
    ).toBe(
      "AWS lambda: POST /2025-09-09/microvms/arn:aws:x/shell-auth-token in us-east-1"
    );
  });

  test("says copy, not upload, and escapes misleading characters", () => {
    const s3 = "https://s3.us-east-1.amazonaws.com/my-bucket";
    const copy = show("PUT", `${s3}/k`, { "x-amz-copy-source": "/other/k" });
    expect(copy.summary).toBe("AWS s3: PUT /my-bucket/k in us-east-1");
    expect(copy.details).toContain("header x-amz-copy-source: /other/k");
    expect(show("GET", `${s3}/a%E2%80%AEb`).summary).toBe(
      "S3: download my-bucket/a\\u{202e}b"
    );
  });
});

describe("connecting AWS", () => {
  test("stores the account without the secret in metadata", async () => {
    const userId = await flow.signUp(KEY);
    const res = await connect(userId, {
      role_arn: ROLE_ARN,
      external_id: "ext-1",
    });
    expect(res.status).toBe(200);
    expect(sts.map((r) => new URLSearchParams(r.body).get("Action"))).toEqual([
      "GetCallerIdentity",
      "AssumeRole",
    ]);
    expect(new URLSearchParams(sts[1].body).get("ExternalId")).toBe("ext-1");

    const database = await db();
    const row = (await database
      .query(
        "SELECT provider_user_id, metadata_json FROM linked_accounts WHERE user_id = ?;"
      )
      .get(userId)) as { provider_user_id: string; metadata_json: string };
    expect(row.provider_user_id).toBe("123456789012");
    expect(JSON.parse(row.metadata_json)).toEqual({
      aws: { accountId: "123456789012", arn: ROLE_ARN, region: "us-east-1" },
    });
    expect((await flow.getPage("/app/accounts")).html).toContain(ROLE_ARN);
  });

  test("shows the form and recommends a role", async () => {
    const userId = await flow.signUp(KEY);
    const { state } = await createConnectState({
      userId,
      provider: "aws",
      ttlMs: 60_000,
    });
    const page = await flow.getPage(`/v1/accounts/connect/aws?state=${state}`);
    expect(page.status).toBe(200);
    expect(page.html).toContain("Role ARN (recommended)");
    expect(page.html).toContain("sts:AssumeRole");
  });

  test("refuses root, temporary and invalid keys and saves nothing", async () => {
    const userId = await flow.signUp(KEY);
    const temporary = await connect(userId, {
      access_key_id: "ASIAIOSFODNN7EXAMPLE",
    });
    expect(temporary.status).toBe(400);
    expect(temporary.html).toContain("temporary");
    expect((await connect(userId, { region: "us-gov-west-1" })).html).toContain(
      "default region"
    );
    expect(sts).toHaveLength(0);

    callerArn = "arn:aws:iam::123456789012:root";
    const root = await connect(userId);
    expect(root.status).toBe(400);
    expect(root.html).toContain("root user");

    callerArn = "arn:aws:iam::123456789012:user/vault";
    assumeRoleError = "AccessDenied";
    const role = await connect(userId, { role_arn: ROLE_ARN });
    expect(role.status).toBe(400);
    expect(role.html).toContain("AccessDenied");
    expect(role.html).not.toContain("Signature=");

    const database = await db();
    expect(
      await database.query("SELECT id FROM linked_accounts;").all()
    ).toHaveLength(0);
  });
});

describe("AWS through the proxy", () => {
  test("signs and sends x-amz-* parameters but no caller signing headers", async () => {
    await linkedUser();
    respond = () =>
      new Response('{"items":[]}', {
        headers: {
          "content-type": "application/json",
          "x-amzn-requestid": "req-1",
          "x-other": "no",
        },
      });
    const req = await create({
      upstream_url: `${LAMBDA}/2025-09-09/microvm-images?nameFilter=a b&maxResults=5`,
      headers: {
        Authorization: "AWS4-HMAC-SHA256 evil",
        "X-Amz-Date": "20200101T000000Z",
        "X-Amz-Security-Token": "evil",
        "X-Amz-Content-Sha256": "evil",
        accept: "application/json",
        "X-Amz-Invocation-Type": "Event",
      },
    });
    expect(req.json.status).toBe("PENDING_APPROVAL");
    expect((await flow.approve(req.id, { mode: "once" })).status).toBe(200);
    const res = await execute(req.id);
    expect(res.status).toBe(200);
    expect(await res.text()).toBe('{"items":[]}');
    expect(res.headers.get("x-amzn-requestid")).toBe("req-1");
    expect(res.headers.get("x-other")).toBeNull();

    // No role: signed with the user's key, no extra STS call.
    expect(sts).toHaveLength(0);
    const [sent] = upstream;
    expect(sent.url).toBe(
      `${LAMBDA}/2025-09-09/microvm-images?maxResults=5&nameFilter=a%20b`
    );
    expect(sent.redirect).toBe("manual");
    expect(Object.keys(sent.headers).sort()).toEqual([
      "accept",
      "authorization",
      "x-amz-date",
      "x-amz-invocation-type",
    ]);
    const d = sent.headers["x-amz-date"];
    const expected = await signV4({
      method: "GET",
      url: new URL(sent.url),
      headers: {
        accept: "application/json",
        "x-amz-invocation-type": "Event",
      },
      bodyBytes: null,
      service: "lambda",
      region: "us-east-1",
      keys: { accessKeyId: USER_KEY_ID, secretAccessKey: USER_SECRET },
      now: new Date(
        d.replace(/(....)(..)(..)T(..)(..)(..)Z/, "$1-$2-$3T$4:$5:$6Z")
      ),
    });
    expect(sent.headers.authorization).toBe(expected.headers.authorization);
  });

  test("a role is assumed for each execution", async () => {
    await linkedUser({ role_arn: ROLE_ARN, external_id: "ext-1" });
    const bytes = Buffer.from([0, 1, 2, 255]);
    respond = () =>
      new Response(null, { status: 200, headers: { etag: '"abc"' } });
    const req = await create({
      upstream_url: "https://s3.us-east-1.amazonaws.com/my-bucket/a b.bin",
      method: "PUT",
      headers: { "content-type": "application/octet-stream" },
      body: bytes.toString("base64"),
    });
    await flow.approve(req.id, { mode: "once" });
    const res = await execute(req.id);
    expect(res.status).toBe(200);
    expect(res.headers.get("etag")).toBe('"abc"');

    const assume = new URLSearchParams(sts[0].body);
    expect(assume.get("RoleSessionName")).toBe(`vault-${req.id}`);
    expect(assume.get("DurationSeconds")).toBe("900");
    const [sent] = upstream;
    expect(sent.headers["x-amz-security-token"]).toBe(ROLE_KEYS.sessionToken);
    expect(sent.headers.authorization).toContain(
      `Credential=${ROLE_KEYS.accessKeyId}/`
    );
    expect(sent.headers["x-amz-content-sha256"]).toBe(
      new Bun.CryptoHasher("sha256").update(bytes).digest("hex")
    );
  });

  test("an endpoint window covers one operation only", async () => {
    await linkedUser();
    const first = await create(
      logsRequest("FilterLogEvents", { logGroupName: "/a" })
    );
    const page = await flow.getPage(`/approve/proxy/${first.id}`);
    expect(page.html).toContain(
      "Approve AWS logs: FilterLogEvents in us-east-1, with any parameters and on any resource for 15 minutes"
    );
    expect(page.html).toContain("AWS account: 123456789012");
    const approved = await flow.approve(first.id, {
      mode: "window",
      scope: "endpoint",
      minutes: 15,
    });
    expect(approved.status).toBe(200);
    expect(approved.json.message).toContain("FilterLogEvents");

    const again = await create(logsRequest("FilterLogEvents"));
    expect(again.json.status).toBe("APPROVED");
    expect((await execute(again.id)).status).toBe(200);
    const other = await create(
      logsRequest("DeleteLogGroup", { logGroupName: "/a" })
    );
    expect(other.json.status).toBe("PENDING_APPROVAL");
  });

  test("a window does not approve an earlier request through its idempotency key", async () => {
    await linkedUser();
    const first = await create(logsRequest("FilterLogEvents"));
    await flow.approve(first.id, {
      mode: "window",
      scope: "endpoint",
      minutes: 15,
    });
    const del = await create({
      ...logsRequest("DeleteLogGroup", { logGroupName: "/a" }),
      idempotency_key: "k",
    });
    const reuse = await create({
      ...logsRequest("FilterLogEvents"),
      idempotency_key: "k",
    });
    expect(reuse.id).toBe(del.id);
    expect(reuse.json.status).toBe("PENDING_APPROVAL");
  });

  test("a request that names no operation can only be approved once", async () => {
    await linkedUser();
    const known = await create(logsRequest("FilterLogEvents"));
    await flow.approve(known.id, {
      mode: "window",
      scope: "provider",
      minutes: 15,
    });
    expect((await create(logsRequest("DeleteLogGroup"))).json.status).toBe(
      "APPROVED"
    );

    // Not even the provider-wide window covers it.
    const unknown = await create({
      upstream_url: LOGS,
      method: "POST",
      headers: { "content-type": JSON11 },
      body: {},
    });
    expect(unknown.json.status).toBe("PENDING_APPROVAL");
    const { html } = await flow.getPage(`/approve/proxy/${unknown.id}`);
    expect(html).toContain("can only be approved once");
    expect(html).not.toContain('value="window:');
    for (const scope of ["endpoint", "provider"]) {
      const res = await flow.approve(unknown.id, {
        mode: "window",
        scope,
        minutes: 15,
      });
      expect(res.status).toBe(400);
    }
    expect((await flow.approve(unknown.id, { mode: "once" })).status).toBe(200);
  });

  test("blocked and ambiguous requests are refused at creation", async () => {
    await linkedUser();
    for (const body of [
      formRequest("iam.amazonaws.com", "Action=CreateAccessKey"),
      formRequest("sts.us-east-1.amazonaws.com", "Action=AssumeRole"),
      formRequest("iam.amazonaws.com", "Action=ListUsers&Action=CreateUser"),
    ]) {
      const res = await create(body);
      expect(res.status).toBe(400);
      expect(res.json.message).toBeString();
    }
    const database = await db();
    expect(
      await database.query("SELECT id FROM proxy_requests;").all()
    ).toHaveLength(0);
  });

  test("the rules are checked again at execution", async () => {
    await linkedUser();
    const req = await create(
      formRequest("iam.amazonaws.com", "Action=ListUsers")
    );
    await flow.approve(req.id, { mode: "once" });
    const database = await db();
    await database
      .query("UPDATE proxy_requests SET request_body_base64 = ? WHERE id = ?;")
      .run(Buffer.from("Action=CreateAccessKey").toString("base64"), req.id);
    const res = await execute(req.id);
    expect(res.status).toBe(400);
    expect(((await res.json()) as JsonRecord).message).toContain("blocked");
    expect(upstream).toHaveLength(0);
  });

  test("redirects are returned, not followed", async () => {
    await linkedUser();
    respond = () =>
      new Response("<Error><Code>PermanentRedirect</Code></Error>", {
        status: 301,
        headers: {
          "content-type": "application/xml",
          location: "https://s3.eu-west-1.amazonaws.com/my-bucket/k",
        },
      });
    const req = await create({
      upstream_url: "https://s3.us-east-1.amazonaws.com/my-bucket/k",
    });
    await flow.approve(req.id, { mode: "once" });
    const res = await execute(req.id);
    expect(res.status).toBe(301);
    expect(await res.text()).toContain("PermanentRedirect");
    expect(upstream).toHaveLength(1);
  });

  test("a 204 is passed on", async () => {
    await linkedUser();
    respond = () => new Response(null, { status: 204 });
    const req = await create({
      upstream_url: "https://s3.us-east-1.amazonaws.com/my-bucket/k",
      method: "DELETE",
    });
    await flow.approve(req.id, { mode: "once" });
    expect((await execute(req.id)).status).toBe(204);
  });

  test("secrets and signatures stay out of rows, audit, logs, pushes and responses", async () => {
    const logged: string[] = [];
    const spies = (["log", "error", "warn", "info"] as const).map((m) =>
      spyOn(console, m).mockImplementation((...args: unknown[]) => {
        logged.push(args.map(String).join(" "));
      })
    );
    const pushes = spyOn(notify, "notifyUser");
    const seen: string[] = [];
    try {
      await linkedUser({ role_arn: ROLE_ARN });

      // S3 answers a bad signature by echoing the canonical request.
      respond = (r) =>
        new Response(
          `<Error><Code>SignatureDoesNotMatch</Code><CanonicalRequest>x-amz-security-token:${r.headers["x-amz-security-token"]}</CanonicalRequest><SignatureProvided>${r.headers.authorization}</SignatureProvided></Error>`,
          { status: 403, headers: { "content-type": "application/xml" } }
        );
      const echoed = await create({
        upstream_url: "https://s3.us-east-1.amazonaws.com/my-bucket/k",
      });
      await flow.approve(echoed.id, { mode: "once" });
      const res = await execute(echoed.id);
      expect(res.status).toBe(502);
      const text = await res.text();
      expect(text).toContain("upstream_response_withheld");
      seen.push(text);

      // STS refusing the role, with the Authorization header in its message.
      assumeRoleError = "AccessDenied";
      const refused = await create({
        upstream_url: `${LAMBDA}/2015-03-31/functions`,
      });
      await flow.approve(refused.id, { mode: "once" });
      const failed = await execute(refused.id);
      expect(failed.status).toBe(502);
      seen.push(await failed.text());
      const status = await app.request(`/v1/proxy/requests/${refused.id}`, {
        headers: { authorization: `Bearer ${KEY}` },
      });
      const statusText = await status.text();
      expect(statusText).toContain("AssumeRole failed: AccessDenied");
      seen.push(statusText);

      const accounts = await app.request("/v1/accounts/", {
        headers: { authorization: `Bearer ${KEY}` },
      });
      seen.push(await accounts.text());
      expect(pushes.mock.calls.length).toBeGreaterThan(0);
      seen.push(JSON.stringify(pushes.mock.calls));
    } finally {
      for (const s of spies) s.mockRestore();
      pushes.mockRestore();
    }

    const database = await db();
    const tables = (await database
      .query("SELECT name FROM sqlite_master WHERE type = 'table';")
      .all()) as { name: string }[];
    for (const { name } of tables) {
      for (const row of await database.query(`SELECT * FROM ${name};`).all()) {
        for (const v of Object.values(row as JsonRecord)) {
          seen.push(
            v instanceof Uint8Array
              ? Buffer.from(v).toString("latin1")
              : String(v)
          );
        }
      }
    }
    const signatures = [...sts, ...upstream].map(
      (r) => r.headers.authorization.split("Signature=")[1]
    );
    expect(signatures.length).toBeGreaterThan(2);
    const all = [...seen, ...logged].join("\n");
    for (const secret of [
      USER_SECRET,
      ROLE_KEYS.secretAccessKey,
      ROLE_KEYS.sessionToken,
      ...signatures,
    ]) {
      expect(all.includes(secret)).toBe(false);
    }
  });
});
