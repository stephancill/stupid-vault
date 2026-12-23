// Drives the app like a user with a passkey: sign up, open an approval page,
// approve it.
import { expect } from "bun:test";
import { ulid } from "ulid";

import type { createApp } from "../../src/app";
import { fromBase64Url, toBase64Url } from "../../src/crypto/bytes";
import { sha256Hex } from "../../src/crypto/sha256";
import { db } from "../../src/db/client";
import { CLIENT_CRYPTO_JS } from "../../src/passkey/clientCrypto";
import { createVirtualAuthenticator } from "./virtualAuthenticator";

type JsonRecord = Record<string, unknown>;
type ClientCrypto = {
  deriveKek(prf: ArrayBuffer, userId: string): Promise<CryptoKey>;
  generateUserKeypair(): Promise<{
    publicKeyRaw: Uint8Array;
    privateKey: CryptoKey;
  }>;
  wrapPrivateKey(
    kek: CryptoKey,
    key: CryptoKey,
    userId: string
  ): Promise<Uint8Array>;
  unwrapPrivateKey(
    kek: CryptoKey,
    wrapped: Uint8Array,
    userId: string
  ): Promise<CryptoKey>;
  deriveDek(
    key: CryptoKey,
    epk: Uint8Array,
    linkedAccountId: string
  ): Promise<Uint8Array>;
};

export function createApprovalFlow(params: {
  app: ReturnType<typeof createApp>;
  origin: string;
}) {
  new Function(CLIENT_CRYPTO_JS)();
  const PB = (globalThis as unknown as { PB: ClientCrypto }).PB;
  const authenticator = createVirtualAuthenticator({
    rpId: new URL(params.origin).hostname,
    origin: params.origin,
  });
  let cookie = "";

  async function postJson(
    path: string,
    body: unknown,
    headers: Record<string, string> = {}
  ) {
    const res = await params.app.request(path, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        origin: params.origin,
        cookie,
        ...headers,
      },
      body: JSON.stringify(body),
    });
    return { status: res.status, json: (await res.json()) as JsonRecord, res };
  }

  async function signUp(apiKey: string): Promise<string> {
    const o = await postJson("/passkey/signup/options", {});
    expect(o.status).toBe(200);
    const userId = o.json.user_id as string;
    const created = await authenticator.create({
      challenge: (o.json.registration_options as { challenge: string })
        .challenge,
    });
    const prf = await authenticator.prf(
      created.credential.idB64,
      fromBase64Url(o.json.prf_salt as string)
    );
    const pair = await PB.generateUserKeypair();
    const v = await postJson("/passkey/signup/verify", {
      nonce: o.json.nonce,
      registration: created.response,
      public_key: toBase64Url(pair.publicKeyRaw),
      wrapped_private_key: toBase64Url(
        await PB.wrapPrivateKey(
          await PB.deriveKek(prf, userId),
          pair.privateKey,
          userId
        )
      ),
    });
    expect(v.status).toBe(200);
    cookie = (v.res.headers.get("set-cookie") ?? "").split(";", 1)[0];

    const now = new Date().toISOString();
    const database = await db();
    await database
      .query(
        "INSERT INTO api_keys (id, user_id, label, key_hash, created_at, updated_at) VALUES (?, ?, 'agent', ?, ?, ?);"
      )
      .run(ulid(), userId, await sha256Hex(apiKey), now, now);
    return userId;
  }

  async function getPage(path: string) {
    const res = await params.app.request(path, { headers: { cookie } });
    return { status: res.status, html: await res.text() };
  }

  async function approve(id: string, options: unknown) {
    const { html } = await getPage(`/approve/proxy/${id}`);
    const m = html.match(/var DATA = (.*?);\n/);
    if (!m) throw new Error("approval page data not found");
    const data = JSON.parse(m[1]) as {
      user_id: string;
      passkey: {
        credential_id: string;
        prf_salt: string;
        wrapped_private_key: string;
      };
      credential: { linked_account_id: string; epk: string };
    };
    const base = `/approve/proxy/${id}`;
    const ch = await postJson(`${base}/challenge`, { options });
    if (ch.status !== 200) return ch;
    const prf = await authenticator.prf(
      data.passkey.credential_id,
      fromBase64Url(data.passkey.prf_salt)
    );
    const key = await PB.unwrapPrivateKey(
      await PB.deriveKek(prf, data.user_id),
      fromBase64Url(data.passkey.wrapped_private_key),
      data.user_id
    );
    const dek = await PB.deriveDek(
      key,
      fromBase64Url(data.credential.epk),
      data.credential.linked_account_id
    );
    return postJson(base, {
      nonce: ch.json.nonce,
      assertion: await authenticator.get({
        credentialId: data.passkey.credential_id,
        challenge: ch.json.challenge as string,
      }),
      dek: toBase64Url(dek),
    });
  }

  return { signUp, getPage, approve };
}
