// Finished requests and sessions must not keep payloads or secrets around.

import { afterAll, expect, test } from "bun:test";
import { Hono } from "hono";
import { ulid } from "ulid";

import { disconnectProvider } from "../src/connect/links";
import { sha256Hex } from "../src/crypto/sha256";
import { db } from "../src/db/client";
import { migrate } from "../src/db/migrate";
import { configureEnv, env } from "../src/env";
import { createGitSession } from "../src/git/sessions";
import { sweepGitSessions } from "../src/git/sweeper";
import { scrubFinishedProxyPayloads } from "../src/proxy/sweeper";
import {
  createReleaseSession,
  setReleaseSessionStatus,
  storeAscJwt,
  sweepReleaseState,
} from "../src/release/store";
import { proxyRouter } from "../src/web/proxy";

const prevEnv = env;
configureEnv({
  ...env,
  APP_SECRET: "test-app-secret",
  PB_TEST_BYPASS_OAUTH: true,
});
afterAll(() => configureEnv(prevEnv));

await migrate();

function nowIso(): string {
  return new Date().toISOString();
}

async function insertUser(): Promise<string> {
  const id = ulid();
  const database = await db();
  await database
    .query(
      "INSERT INTO users (id, telegram_user_id, created_at, status) VALUES (?, ?, ?, 'active');"
    )
    .run(id, -Math.floor(Math.random() * 1e12), nowIso());
  return id;
}

async function insertApiKey(params: {
  userId: string;
  keyPlain: string;
}): Promise<string> {
  const id = ulid();
  const database = await db();
  await database
    .query(
      "INSERT INTO api_keys (id, user_id, label, key_hash, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?);"
    )
    .run(
      id,
      params.userId,
      `key-${id}`,
      await sha256Hex(params.keyPlain),
      nowIso(),
      nowIso()
    );
  return id;
}

async function insertProxyRequest(params: {
  userId: string;
  apiKeyId: string;
  status: string;
  upstreamUrl: string;
}): Promise<string> {
  const id = ulid();
  const database = await db();
  await database
    .query(
      "INSERT INTO proxy_requests (id, user_id, api_key_id, api_key_label_snapshot, upstream_url, method, request_headers_json, request_body_base64, request_hash, status, created_at, updated_at, approval_expires_at, result_state) " +
        "VALUES (?, ?, ?, 'k', ?, 'POST', ?, ?, 'hash', ?, ?, ?, ?, 'NONE');"
    )
    .run(
      id,
      params.userId,
      params.apiKeyId,
      params.upstreamUrl,
      JSON.stringify({ "content-type": "text/plain" }),
      Buffer.from("private user content").toString("base64"),
      params.status,
      nowIso(),
      nowIso(),
      new Date(Date.now() + 120_000).toISOString()
    );
  return id;
}

async function proxyPayload(id: string) {
  const database = await db();
  return (await database
    .query(
      "SELECT status, request_headers_json, request_body_base64 FROM proxy_requests WHERE id = ?;"
    )
    .get(id)) as {
    status: string;
    request_headers_json: string | null;
    request_body_base64: string | null;
  };
}

test("executing a proxy request wipes its stored payload", async () => {
  // The body reaching upstream is covered in passkey_flow.test.ts (the test
  // bypass used here always sends a bare GET).
  const upstream = Bun.serve({
    port: 0,
    fetch() {
      return new Response("ok", { status: 200 });
    },
  });
  try {
    const userId = await insertUser();
    const apiKeyId = await insertApiKey({ userId, keyPlain: "pb_scrub_exec" });
    const id = await insertProxyRequest({
      userId,
      apiKeyId,
      status: "APPROVED",
      upstreamUrl: `http://127.0.0.1:${upstream.port}/`,
    });

    const app = new Hono();
    app.route("/v1/proxy", proxyRouter);
    const res = await app.request(`/v1/proxy/requests/${id}/execute`, {
      method: "POST",
      headers: { authorization: "Bearer pb_scrub_exec" },
    });
    expect(res.status).toBe(200);

    const row = await proxyPayload(id);
    expect(row.status).toBe("SUCCEEDED");
    expect(row.request_headers_json).toBeNull();
    expect(row.request_body_base64).toBeNull();
  } finally {
    upstream.stop();
  }
});

test("the sweeper wipes payloads of finished proxy requests only", async () => {
  const userId = await insertUser();
  const apiKeyId = await insertApiKey({ userId, keyPlain: "pb_scrub_sweep" });
  const url = "https://www.googleapis.com/drive/v3/files";
  const finished = await insertProxyRequest({
    userId,
    apiKeyId,
    status: "DENIED",
    upstreamUrl: url,
  });
  const pending = await insertProxyRequest({
    userId,
    apiKeyId,
    status: "PENDING_APPROVAL",
    upstreamUrl: url,
  });

  await scrubFinishedProxyPayloads();

  expect((await proxyPayload(finished)).request_body_base64).toBeNull();
  expect((await proxyPayload(pending)).request_body_base64).not.toBeNull();
});

test("finished git sessions lose their secret ciphertext", async () => {
  const userId = await insertUser();
  const apiKeyId = await insertApiKey({ userId, keyPlain: "pb_scrub_git" });
  const { sessionId } = await createGitSession({
    userId,
    apiKeyId,
    operation: "clone",
    repoOwner: "o",
    repoName: "r",
    approvalTtlMs: -1000,
  });

  await sweepGitSessions();

  const database = await db();
  const row = (await database
    .query(
      "SELECT status, session_secret_ciphertext FROM git_sessions WHERE id = ?;"
    )
    .get(sessionId)) as {
    status: string;
    session_secret_ciphertext: Uint8Array | null;
  };
  expect(row.status).toBe("EXPIRED");
  expect(row.session_secret_ciphertext).toBeNull();
});

test("closing or expiring a release session drops its secret and ASC JWT", async () => {
  const userId = await insertUser();
  const database = await db();
  const policyId = ulid();
  await database
    .query(
      "INSERT INTO release_policies (id, user_id, repository, workflow_path, ref, bundle_ids_json, status, created_at, updated_at, approval_expires_at) VALUES (?, ?, 'o/r', '.github/workflows/release.yml', 'refs/heads/main', '[]', 'ACTIVE', ?, ?, ?);"
    )
    .run(policyId, userId, nowIso(), nowIso(), nowIso());

  const newSession = () =>
    createReleaseSession({
      userId,
      policyId,
      repository: "o/r",
      workflowRef: "o/r/.github/workflows/release.yml@refs/heads/main",
      ref: "refs/heads/main",
      sha: "abc",
      runId: "1",
      runAttempt: "1",
      actor: "a",
      bundleIds: [],
      frameworkIds: [],
      kind: "testflight",
      version: "1.0",
      buildNumber: "1",
    });
  const secrets = async (id: string) =>
    (await database
      .query(
        "SELECT status, session_secret_ciphertext, asc_jwt_ciphertext FROM release_sessions WHERE id = ?;"
      )
      .get(id)) as {
      status: string;
      session_secret_ciphertext: Uint8Array | null;
      asc_jwt_ciphertext: Uint8Array | null;
    };

  // Closed explicitly.
  const closed = await newSession();
  await database
    .query("UPDATE release_sessions SET status = 'ACTIVE' WHERE id = ?;")
    .run(closed.sessionId);
  await storeAscJwt({
    id: closed.sessionId,
    token: "jwt",
    expiresAt: new Date(Date.now() + 600_000).toISOString(),
  });
  expect(
    await setReleaseSessionStatus({
      id: closed.sessionId,
      from: ["ACTIVE"],
      status: "CLOSED",
    })
  ).toBe(true);
  const c = await secrets(closed.sessionId);
  expect(c.asc_jwt_ciphertext).toBeNull();
  expect(c.session_secret_ciphertext).toBeNull();

  // Never approved, expired by the sweeper.
  const expired = await newSession();
  await database
    .query("UPDATE release_sessions SET approval_expires_at = ? WHERE id = ?;")
    .run(new Date(Date.now() - 1000).toISOString(), expired.sessionId);
  await sweepReleaseState();
  const e = await secrets(expired.sessionId);
  expect(e.status).toBe("EXPIRED");
  expect(e.session_secret_ciphertext).toBeNull();
});

test("disconnecting a provider drops the credential ciphertext", async () => {
  const userId = await insertUser();
  const database = await db();
  const id = ulid();
  await database
    .query(
      "INSERT INTO linked_accounts (id, user_id, provider, provider_user_id, scopes, refresh_token_ciphertext, credential_epk, enc_version, status, created_at) VALUES (?, ?, 'github', 'u', 'repo', ?, ?, 1, 'active', ?);"
    )
    .run(id, userId, new Uint8Array([1, 2, 3]), new Uint8Array([4]), nowIso());

  await disconnectProvider({ userId, provider: "github" });

  const row = (await database
    .query(
      "SELECT status, length(refresh_token_ciphertext) AS ct_len, credential_epk FROM linked_accounts WHERE id = ?;"
    )
    .get(id)) as {
    status: string;
    ct_len: number;
    credential_epk: Uint8Array | null;
  };
  expect(row.status).toBe("revoked");
  expect(row.ct_len).toBe(0);
  expect(row.credential_epk).toBeNull();
});
