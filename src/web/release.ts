import { type Context, Hono } from "hono";
import { z } from "zod";

import {
  type AppleReleaseCredential,
  ASC_API_ORIGIN,
  createAscJwt,
  parseAppleReleaseCredential,
} from "../apple/credential";
import {
  type AppleDeveloperIdCredential,
  NOTARY_API_ORIGIN,
  parseAppleDeveloperIdCredential,
} from "../apple/developerIdCredential";
import {
  SigningRequestError,
  signAttributes,
  validateDeveloperIdSigningRequest,
  validateSigningRequest,
} from "../apple/signing";
import { auditEvent } from "../audit/audit";
import {
  CredentialError,
  deleteGrantsForTarget,
  findGrantId,
  getActiveLinkedAccount,
  unlockCredential,
} from "../credentials/store";
import { decryptUtf8 } from "../crypto/aesgcm";
import { sha256Hex } from "../crypto/sha256";
import { db } from "../db/client";
import { approvalPath, expectedOrigin } from "../passkey/webauthn";
import { notifyUser } from "../push/notify";
import {
  authorizeAscRequest,
  learnFromResponse,
} from "../release/ascAllowlist";
import {
  type GithubOidcClaims,
  OidcError,
  splitWorkflowRef,
  verifyGithubOidcToken,
} from "../release/oidc";
import {
  cachedAscJwt,
  createReleaseSession,
  DEVELOPER_ID_MAX_SIGNATURES,
  findActivePolicy,
  getReleaseSession,
  notarySubmissionAllowed,
  RELEASE_SESSION_APPROVAL_TTL_MS,
  type ReleaseKind,
  type ReleaseSessionRow,
  recordDeveloperIdSignature,
  recordNotarySubmission,
  recordSignedBundle,
  releaseKind,
  saveLearnedScope,
  sessionScope,
  setReleaseSessionStatus,
  storeAscJwt,
  takeSessionSecretCiphertext,
  touchReleaseSession,
} from "../release/store";

export const APPLE_RELEASE_PROVIDER = "apple-release";
export const APPLE_DEVELOPER_ID_PROVIDER = "apple-developer-id";

// The linked credential each kind of release signs with.
export function releaseProvider(kind: ReleaseKind): string {
  return kind === "developer-id"
    ? APPLE_DEVELOPER_ID_PROVIDER
    : APPLE_RELEASE_PROVIDER;
}

// What the approval page and the notification say a kind of release does.
export function releaseKindSummary(kind: ReleaseKind): string {
  return kind === "developer-id"
    ? "sign with your Developer ID and notarize"
    : "sign and upload to TestFlight";
}

const MAX_ASC_REQUEST_BYTES = 64 * 1024;
const MAX_ASC_RESPONSE_BYTES = 8 * 1024 * 1024;
// A CodeDirectory holds a 32-byte hash per 4 KiB page: 8 MiB of base64 covers a
// ~1 GiB executable. The signed attributes are a few hundred bytes.
const MAX_CODE_DIRECTORY_BASE64 = 8 * 1024 * 1024;
const MAX_SIGNED_ATTRIBUTES_BASE64 = 64 * 1024;
const JWT_REFRESH_MARGIN_MS = 2 * 60_000;

const BUNDLE_ID = /^[A-Za-z0-9.-]{1,155}$/;

const CreateSchema = z.object({
  bundle_ids: z.array(z.string().regex(BUNDLE_ID)).min(1).max(10),
  version: z.string().min(1).max(32),
  build_number: z.string().min(1).max(32),
});

const DeveloperIdSignSchema = z.object({
  signedAttributes: z.string().min(1).max(MAX_SIGNED_ATTRIBUTES_BASE64),
});

// Apple's notary API: a submission names the file and its SHA-256, nothing
// else (no notification webhooks).
const NotarySubmissionSchema = z
  .object({
    submissionName: z.string().min(1).max(255),
    sha256: z.string().regex(/^[0-9a-f]{64}$/),
  })
  .strict();
const NOTARY_SUBMISSION_ID = /^[0-9a-f-]{36}$/;

const SignSchema = z.object({
  codeDirectory: z.string().min(1).max(MAX_CODE_DIRECTORY_BASE64),
  signedAttributes: z.string().min(1).max(MAX_SIGNED_ATTRIBUTES_BASE64),
});

function fromBase64(s: string): Uint8Array | null {
  try {
    const raw = atob(s);
    const out = new Uint8Array(raw.length);
    for (let i = 0; i < raw.length; i++) out[i] = raw.charCodeAt(i);
    return out;
  } catch {
    return null;
  }
}

function toBase64(bytes: Uint8Array): string {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s);
}

async function oidcClaims(
  c: Context
): Promise<
  { ok: true; claims: GithubOidcClaims } | { ok: false; res: Response }
> {
  const header = c.req.header("authorization") ?? "";
  const token = header.startsWith("Bearer ") ? header.slice(7).trim() : "";
  if (!token) return { ok: false, res: c.json({ error: "unauthorized" }, 401) };
  try {
    const claims = await verifyGithubOidcToken({
      token,
      audience: expectedOrigin(),
    });
    return { ok: true, claims };
  } catch (err) {
    if (err instanceof OidcError) {
      return {
        ok: false,
        res: c.json({ error: "invalid_oidc_token", message: err.message }, 401),
      };
    }
    throw err;
  }
}

function sessionBaseUrl(params: { id: string; secret: string }): string {
  return `${expectedOrigin()}/v1/release/session/${params.id}/${params.secret}`;
}

export const releaseRouter = new Hono();

// A workflow run asks to release. Its OIDC identity must match an active policy.
releaseRouter.post("/sessions", async (c) => {
  const auth = await oidcClaims(c);
  if (!auth.ok) return auth.res;
  const { claims } = auth;

  const parsed = CreateSchema.safeParse(await c.req.json().catch(() => null));
  if (!parsed.success) return c.json({ error: "invalid_request" }, 400);

  const workflow = splitWorkflowRef(claims.workflow_ref, claims.repository);
  if (!workflow || workflow.ref !== claims.ref) {
    return c.json(
      { error: "invalid_oidc_token", message: "unexpected workflow_ref" },
      401
    );
  }
  const policy = await findActivePolicy({
    repository: claims.repository,
    workflowPath: workflow.path,
    ref: claims.ref,
  });
  if (!policy) {
    return c.json(
      {
        error: "no_release_policy",
        message: `No release policy allows ${claims.repository} ${workflow.path} on ${claims.ref}. Add one under Accounts → apple-release → Release policies in the app.`,
      },
      403
    );
  }
  const allowed = JSON.parse(policy.bundle_ids_json) as string[];
  const bundleIds = [...new Set(parsed.data.bundle_ids)];
  const notAllowed = bundleIds.filter((b) => !allowed.includes(b));
  if (notAllowed.length > 0) {
    return c.json(
      {
        error: "bundle_not_allowed",
        message: `The policy does not allow ${notAllowed.join(", ")}.`,
      },
      403
    );
  }

  const kind = releaseKind(policy.kind);
  const provider = releaseProvider(kind);
  const account = await getActiveLinkedAccount({
    userId: policy.user_id,
    provider,
  });
  if (!account) {
    return c.json(
      {
        error: "no_linked_apple_release",
        message: `Link an ${provider} credential in the app first.`,
      },
      409
    );
  }

  const created = await createReleaseSession({
    userId: policy.user_id,
    policyId: policy.id,
    repository: claims.repository,
    workflowRef: claims.workflow_ref,
    ref: claims.ref,
    sha: claims.sha,
    runId: claims.run_id,
    runAttempt: claims.run_attempt,
    actor: claims.actor,
    bundleIds,
    frameworkIds: JSON.parse(policy.framework_ids_json) as string[],
    kind,
    version: parsed.data.version,
    buildNumber: parsed.data.build_number,
  });

  await auditEvent({
    userId: policy.user_id,
    actorType: "github_oidc",
    actorId: `${claims.repository}#${claims.run_id}`,
    eventType: "release_session_created",
    event: {
      session_id: created.sessionId,
      kind,
      sha: claims.sha,
      bundle_ids: bundleIds,
      version: parsed.data.version,
      build_number: parsed.data.build_number,
    },
  });

  await notifyUser({
    userId: policy.user_id,
    notification: {
      title: `Release ${bundleIds[0]} ${parsed.data.version} (${parsed.data.build_number})`,
      body: `${claims.repository} @ ${claims.sha.slice(0, 7)} by ${claims.actor} wants to ${releaseKindSummary(kind)}.`,
      url: approvalPath({ kind: "release", id: created.sessionId }),
      tag: `release:${created.sessionId}`,
    },
    ttlSeconds: Math.floor(RELEASE_SESSION_APPROVAL_TTL_MS / 1000),
    urgency: "high",
  });

  return c.json({
    session_id: created.sessionId,
    kind,
    status: "PENDING_APPROVAL",
    approval_expires_at: created.approvalExpiresAt,
  });
});

// The same run polls; once approved the session URL is returned exactly once.
releaseRouter.get("/sessions/:id", async (c) => {
  const auth = await oidcClaims(c);
  if (!auth.ok) return auth.res;
  const session = await getReleaseSession(c.req.param("id"));
  if (
    !session ||
    session.repository !== auth.claims.repository ||
    session.run_id !== auth.claims.run_id ||
    session.workflow_ref !== auth.claims.workflow_ref
  ) {
    return c.json({ error: "not_found" }, 404);
  }

  if (
    session.status === "PENDING_APPROVAL" &&
    Date.parse(session.approval_expires_at) < Date.now()
  ) {
    await setReleaseSessionStatus({
      id: session.id,
      from: ["PENDING_APPROVAL"],
      status: "EXPIRED",
    });
    return c.json({ session_id: session.id, status: "EXPIRED" });
  }

  if (session.status === "APPROVED" && !session.secret_delivered_at) {
    const ciphertext = await takeSessionSecretCiphertext(session.id);
    if (ciphertext) {
      const secret = await decryptUtf8(ciphertext);
      return c.json({
        session_id: session.id,
        status: session.status,
        expires_at: session.expires_at,
        session_url: sessionBaseUrl({ id: session.id, secret }),
      });
    }
  }
  return c.json({
    session_id: session.id,
    status: session.status,
    approval_expires_at: session.approval_expires_at,
    expires_at: session.expires_at,
  });
});

type Loaded = { session: ReleaseSessionRow };

async function loadBySecret(
  c: Context
): Promise<{ ok: true; value: Loaded } | { ok: false; res: Response }> {
  const session = await getReleaseSession(c.req.param("id") ?? "");
  const secret = c.req.param("secret") ?? "";
  if (!session || (await sha256Hex(secret)) !== session.session_secret_hash) {
    return { ok: false, res: c.json({ error: "not_found" }, 404) };
  }
  if (session.status !== "APPROVED" && session.status !== "ACTIVE") {
    return {
      ok: false,
      res: c.json({ error: "session_closed", status: session.status }, 410),
    };
  }
  if (session.expires_at && Date.parse(session.expires_at) < Date.now()) {
    await setReleaseSessionStatus({
      id: session.id,
      from: ["APPROVED", "ACTIVE"],
      status: "CLOSED",
    });
    return {
      ok: false,
      res: c.json({ error: "session_closed", status: "CLOSED" }, 410),
    };
  }
  await touchReleaseSession(session.id);
  return { ok: true, value: { session } };
}

type SessionCredential =
  | { kind: "testflight"; credential: AppleReleaseCredential }
  | { kind: "developer-id"; credential: AppleDeveloperIdCredential };

async function unlockSessionCredential(
  c: Context,
  session: ReleaseSessionRow
): Promise<({ ok: true } & SessionCredential) | { ok: false; res: Response }> {
  try {
    const unlocked = await unlockCredential({
      grantId: await findGrantId({
        targetKind: "release",
        targetId: session.id,
      }),
      userId: session.user_id,
    });
    if (releaseKind(session.kind) === "developer-id") {
      const credential = parseAppleDeveloperIdCredential(unlocked.plaintext);
      if (credential) return { ok: true, kind: "developer-id", credential };
    } else {
      const credential = parseAppleReleaseCredential(unlocked.plaintext);
      if (credential) return { ok: true, kind: "testflight", credential };
    }
    return {
      ok: false,
      res: c.json({ error: "invalid_apple_release_credential" }, 500),
    };
  } catch (err) {
    if (err instanceof CredentialError) {
      return {
        ok: false,
        res: c.json(
          {
            error: "credential_unavailable",
            code: err.code,
            message: err.message,
          },
          409
        ),
      };
    }
    throw err;
  }
}

async function unlockAppleCredential(
  c: Context,
  session: ReleaseSessionRow
): Promise<
  | { ok: true; credential: AppleReleaseCredential }
  | { ok: false; res: Response }
> {
  const unlocked = await unlockSessionCredential(c, session);
  if (!unlocked.ok) return unlocked;
  if (unlocked.kind !== "testflight") {
    return {
      ok: false,
      res: c.json({ error: "invalid_apple_release_credential" }, 500),
    };
  }
  return { ok: true, credential: unlocked.credential };
}

async function unlockDeveloperIdCredential(
  c: Context,
  session: ReleaseSessionRow
): Promise<
  | { ok: true; credential: AppleDeveloperIdCredential }
  | { ok: false; res: Response }
> {
  const unlocked = await unlockSessionCredential(c, session);
  if (!unlocked.ok) return unlocked;
  if (unlocked.kind !== "developer-id") {
    return {
      ok: false,
      res: c.json({ error: "invalid_apple_release_credential" }, 500),
    };
  }
  return { ok: true, credential: unlocked.credential };
}

// A session only reaches the endpoints of its own kind.
function requireKind(
  c: Context,
  session: ReleaseSessionRow,
  kind: ReleaseKind
): Response | null {
  if (session.kind === kind) return null;
  return c.json(
    {
      error: "wrong_session_kind",
      message: `This is a ${session.kind} session; the endpoint is for ${kind} sessions.`,
    },
    403
  );
}

async function linkedMetadata(params: {
  userId: string;
  provider: string;
}): Promise<Record<string, unknown> | null> {
  const database = await db();
  const row = (await database
    .query(
      "SELECT metadata_json FROM linked_accounts WHERE user_id = ? AND provider = ? AND status = 'active' LIMIT 1;"
    )
    .get(params.userId, params.provider)) as {
    metadata_json: string | null;
  } | null;
  try {
    const m = JSON.parse(row?.metadata_json ?? "null") as Record<
      string,
      unknown
    > | null;
    return m && typeof m === "object" ? m : null;
  } catch {
    return null;
  }
}

// Team and certificate from the credential's display metadata (no decrypt).
async function accountMetadata(session: ReleaseSessionRow): Promise<{
  teamId: string;
  distributionCertificateId: string;
} | null> {
  const m = await linkedMetadata({
    userId: session.user_id,
    provider: APPLE_RELEASE_PROVIDER,
  });
  const a = m?.apple_release as Record<string, unknown> | undefined;
  if (
    typeof a?.teamId === "string" &&
    typeof a.distributionCertificateId === "string"
  ) {
    return {
      teamId: a.teamId,
      distributionCertificateId: a.distributionCertificateId,
    };
  }
  return null;
}

async function developerIdMetadata(session: ReleaseSessionRow): Promise<{
  teamId: string;
  certificateId: string;
  certificate: string;
} | null> {
  const m = await linkedMetadata({
    userId: session.user_id,
    provider: APPLE_DEVELOPER_ID_PROVIDER,
  });
  const a = m?.apple_developer_id as Record<string, unknown> | undefined;
  if (
    typeof a?.teamId === "string" &&
    typeof a.developerIdCertificateId === "string" &&
    typeof a.developerIdCertificate === "string"
  ) {
    return {
      teamId: a.teamId,
      certificateId: a.developerIdCertificateId,
      certificate: a.developerIdCertificate,
    };
  }
  return null;
}

releaseRouter.get("/session/:id/:secret/info", async (c) => {
  const loaded = await loadBySecret(c);
  if (!loaded.ok) return loaded.res;
  const { session } = loaded.value;
  const bundleIds = JSON.parse(session.bundle_ids_json);
  if (session.kind === "developer-id") {
    const meta = await developerIdMetadata(session);
    if (!meta) return c.json({ error: "no_linked_apple_release" }, 409);
    return c.json({
      kind: session.kind,
      teamId: meta.teamId,
      certificateId: meta.certificateId,
      certificate: meta.certificate,
      bundleIds,
      maxSignatures: DEVELOPER_ID_MAX_SIGNATURES,
    });
  }
  const meta = await accountMetadata(session);
  if (!meta) return c.json({ error: "no_linked_apple_release" }, 409);
  return c.json({
    kind: session.kind,
    teamId: meta.teamId,
    distributionCertificateId: meta.distributionCertificateId,
    bundleIds,
  });
});

async function ascJwt(
  c: Context,
  session: ReleaseSessionRow
): Promise<{ ok: true; token: string } | { ok: false; res: Response }> {
  const cached = await cachedAscJwt({ id: session.id });
  if (
    cached &&
    Date.parse(cached.expiresAt) - JWT_REFRESH_MARGIN_MS > Date.now()
  ) {
    return { ok: true, token: await decryptUtf8(cached.ciphertext) };
  }
  const unlocked = await unlockSessionCredential(c, session);
  if (!unlocked.ok) return unlocked;
  const jwt = await createAscJwt({ credential: unlocked.credential });
  await storeAscJwt({
    id: session.id,
    token: jwt.token,
    expiresAt: new Date(jwt.expiresAt * 1000).toISOString(),
  });
  return { ok: true, token: jwt.token };
}

releaseRouter.all("/session/:id/:secret/asc/v1/*", async (c) => {
  const loaded = await loadBySecret(c);
  if (!loaded.ok) return loaded.res;
  const { session } = loaded.value;
  const wrongKind = requireKind(c, session, "testflight");
  if (wrongKind) return wrongKind;
  const meta = await accountMetadata(session);
  if (!meta) return c.json({ error: "no_linked_apple_release" }, 409);

  const url = new URL(c.req.url);
  const marker = "/asc/v1/";
  const path = url.pathname.slice(url.pathname.indexOf(marker) + marker.length);
  const method = c.req.method.toUpperCase();

  let bodyText: string | null = null;
  let body: unknown = null;
  if (method === "POST" || method === "PATCH") {
    bodyText = await c.req.text();
    if (bodyText.length > MAX_ASC_REQUEST_BYTES) {
      return c.json({ error: "request_too_large" }, 413);
    }
    try {
      body = JSON.parse(bodyText);
    } catch {
      return c.json({ error: "invalid_request" }, 400);
    }
  }

  const scope = sessionScope({
    session,
    certificateId: meta.distributionCertificateId,
  });
  const decision = authorizeAscRequest({
    method,
    path,
    search: url.searchParams,
    body,
    scope,
  });
  if (!decision.ok) {
    await auditEvent({
      userId: session.user_id,
      actorType: "release_session",
      actorId: session.id,
      eventType: "release_asc_refused",
      event: { method, path, reason: decision.reason },
    });
    return c.json(
      {
        errors: [
          {
            status: "403",
            code: "FORBIDDEN_BY_BROKER",
            detail: decision.reason,
          },
        ],
      },
      403
    );
  }

  const jwt = await ascJwt(c, session);
  if (!jwt.ok) return jwt.res;

  const upstream = await fetch(`${ASC_API_ORIGIN}/v1/${path}${url.search}`, {
    method,
    headers: {
      Authorization: `Bearer ${jwt.token}`,
      Accept: "application/json",
      ...(bodyText !== null ? { "Content-Type": "application/json" } : {}),
    },
    body: bodyText ?? undefined,
  });
  const responseBytes = new Uint8Array(await upstream.arrayBuffer());
  if (responseBytes.length > MAX_ASC_RESPONSE_BYTES) {
    return c.json({ error: "response_too_large" }, 502);
  }

  if (upstream.ok && decision.learn) {
    let parsedResponse: unknown = null;
    try {
      parsedResponse = JSON.parse(new TextDecoder().decode(responseBytes));
    } catch {
      parsedResponse = null;
    }
    const learned = learnFromResponse({
      learn: decision.learn,
      body: parsedResponse,
      scope,
    });
    await saveLearnedScope({ id: session.id, learned });
  }

  return new Response(responseBytes, {
    status: upstream.status,
    headers: {
      "Content-Type":
        upstream.headers.get("content-type") ?? "application/json",
    },
  });
});

releaseRouter.post("/session/:id/:secret/sign", async (c) => {
  const loaded = await loadBySecret(c);
  if (!loaded.ok) return loaded.res;
  const { session } = loaded.value;
  const wrongKind = requireKind(c, session, "testflight");
  if (wrongKind) return wrongKind;
  const meta = await accountMetadata(session);
  if (!meta) return c.json({ error: "no_linked_apple_release" }, 409);

  const parsed = SignSchema.safeParse(await c.req.json().catch(() => null));
  if (!parsed.success) {
    return c.json(
      {
        error: "invalid_request",
        message: parsed.error.issues
          .map((i) => `${i.path.join(".")}: ${i.message}`)
          .join("; "),
      },
      400
    );
  }
  const codeDirectory = fromBase64(parsed.data.codeDirectory);
  const signedAttributes = fromBase64(parsed.data.signedAttributes);
  if (!codeDirectory || !signedAttributes) {
    return c.json({ error: "invalid_request" }, 400);
  }

  let validated: { bundleId: string; cdhash: string };
  try {
    validated = await validateSigningRequest({
      codeDirectory,
      signedAttributes,
      teamId: meta.teamId,
      approvedBundleIds: JSON.parse(session.bundle_ids_json) as string[],
      approvedFrameworkIds: JSON.parse(session.framework_ids_json) as string[],
    });
  } catch (err) {
    if (err instanceof SigningRequestError) {
      await auditEvent({
        userId: session.user_id,
        actorType: "release_session",
        actorId: session.id,
        eventType: "release_sign_refused",
        event: { reason: err.message },
      });
      return c.json({ error: "signing_refused", message: err.message }, 403);
    }
    throw err;
  }

  if (!(await recordSignedBundle({ session, bundleId: validated.bundleId }))) {
    return c.json(
      {
        error: "signing_refused",
        message: `${validated.bundleId} was already signed in this session`,
      },
      403
    );
  }

  const unlocked = await unlockAppleCredential(c, session);
  if (!unlocked.ok) return unlocked.res;
  const signature = await signAttributes({
    distributionKeyPem: unlocked.credential.distributionKeyPem,
    signedAttributes,
  });

  await auditEvent({
    userId: session.user_id,
    actorType: "release_session",
    actorId: session.id,
    eventType: "release_signed",
    event: { bundle_id: validated.bundleId, cdhash: validated.cdhash },
  });
  return c.json({ signature: toBase64(signature) });
});

// Developer ID: signs the CMS signed attributes rcodesign built for one
// CodeDirectory. The broker cannot see the CodeDirectory, so it checks the
// attributes' shape and time, caps the signatures per session and audits each
// cdhash (docs/APPLE_RELEASE_SESSIONS.md § Developer ID).
releaseRouter.post("/session/:id/:secret/developer-id/sign", async (c) => {
  const loaded = await loadBySecret(c);
  if (!loaded.ok) return loaded.res;
  const { session } = loaded.value;
  const wrongKind = requireKind(c, session, "developer-id");
  if (wrongKind) return wrongKind;

  const parsed = DeveloperIdSignSchema.safeParse(
    await c.req.json().catch(() => null)
  );
  const signedAttributes = parsed.success
    ? fromBase64(parsed.data.signedAttributes)
    : null;
  if (!signedAttributes) return c.json({ error: "invalid_request" }, 400);

  let validated: { cdhash: string };
  try {
    validated = validateDeveloperIdSigningRequest({ signedAttributes });
  } catch (err) {
    if (err instanceof SigningRequestError) {
      await auditEvent({
        userId: session.user_id,
        actorType: "release_session",
        actorId: session.id,
        eventType: "release_sign_refused",
        event: { kind: session.kind, reason: err.message },
      });
      return c.json({ error: "signing_refused", message: err.message }, 403);
    }
    throw err;
  }

  if (!(await recordDeveloperIdSignature({ id: session.id }))) {
    return c.json(
      {
        error: "signing_refused",
        message: `This session has used its ${DEVELOPER_ID_MAX_SIGNATURES} signatures.`,
      },
      403
    );
  }

  const unlocked = await unlockDeveloperIdCredential(c, session);
  if (!unlocked.ok) return unlocked.res;
  const signature = await signAttributes({
    distributionKeyPem: unlocked.credential.developerIdKeyPem,
    signedAttributes,
  });

  await auditEvent({
    userId: session.user_id,
    actorType: "release_session",
    actorId: session.id,
    eventType: "release_signed",
    event: { kind: session.kind, cdhash: validated.cdhash },
  });
  return c.json({ signature: toBase64(signature) });
});

// Apple's notary API with the broker's App Store Connect JWT: create a
// submission (capped per session), then read back only the submissions this
// session created. The file itself goes straight to Apple's S3 bucket with
// the temporary credentials in the creation response.
releaseRouter.all("/session/:id/:secret/notary/v2/*", async (c) => {
  const loaded = await loadBySecret(c);
  if (!loaded.ok) return loaded.res;
  const { session } = loaded.value;
  const wrongKind = requireKind(c, session, "developer-id");
  if (wrongKind) return wrongKind;

  const url = new URL(c.req.url);
  const marker = "/notary/v2/";
  const path = url.pathname.slice(url.pathname.indexOf(marker) + marker.length);
  const method = c.req.method.toUpperCase();
  const known = JSON.parse(session.notary_submission_ids_json) as string[];

  let bodyText: string | null = null;
  let refusal: string | null = null;
  if (method === "POST" && path === "submissions" && !url.search) {
    bodyText = await c.req.text();
    let body: unknown = null;
    try {
      body = JSON.parse(bodyText);
    } catch {
      body = null;
    }
    if (bodyText.length > MAX_ASC_REQUEST_BYTES) {
      refusal = "request too large";
    } else if (!NotarySubmissionSchema.safeParse(body).success) {
      refusal = "a submission takes only submissionName and sha256";
    } else if (!notarySubmissionAllowed({ session })) {
      refusal = "this session has used its notary submissions";
    }
  } else if (method === "GET" && !url.search) {
    const match = /^submissions\/([^/]+)(\/logs)?$/.exec(path);
    if (!match || !NOTARY_SUBMISSION_ID.test(match[1])) {
      refusal = `GET ${path} is not allowed`;
    } else if (!known.includes(match[1])) {
      refusal = "that submission was not created in this session";
    }
  } else {
    refusal = `${method} ${path} is not allowed`;
  }
  if (refusal) {
    await auditEvent({
      userId: session.user_id,
      actorType: "release_session",
      actorId: session.id,
      eventType: "release_asc_refused",
      event: { kind: session.kind, method, path, reason: refusal },
    });
    return c.json(
      {
        errors: [
          { status: "403", code: "FORBIDDEN_BY_BROKER", detail: refusal },
        ],
      },
      403
    );
  }

  const jwt = await ascJwt(c, session);
  if (!jwt.ok) return jwt.res;

  const upstream = await fetch(`${NOTARY_API_ORIGIN}/notary/v2/${path}`, {
    method,
    headers: {
      Authorization: `Bearer ${jwt.token}`,
      Accept: "application/json",
      ...(bodyText !== null ? { "Content-Type": "application/json" } : {}),
    },
    body: bodyText ?? undefined,
  });
  const responseBytes = new Uint8Array(await upstream.arrayBuffer());
  if (responseBytes.length > MAX_ASC_RESPONSE_BYTES) {
    return c.json({ error: "response_too_large" }, 502);
  }

  if (upstream.ok && method === "POST") {
    let id: unknown = null;
    try {
      id = (
        JSON.parse(new TextDecoder().decode(responseBytes)) as {
          data?: { id?: unknown };
        }
      ).data?.id;
    } catch {
      id = null;
    }
    if (typeof id === "string" && NOTARY_SUBMISSION_ID.test(id)) {
      await recordNotarySubmission({ id: session.id, submissionId: id });
      await auditEvent({
        userId: session.user_id,
        actorType: "release_session",
        actorId: session.id,
        eventType: "release_notary_submitted",
        event: { submission_id: id },
      });
    }
  }

  return new Response(responseBytes, {
    status: upstream.status,
    headers: {
      "Content-Type":
        upstream.headers.get("content-type") ?? "application/json",
    },
  });
});

releaseRouter.delete("/session/:id/:secret", async (c) => {
  const loaded = await loadBySecret(c);
  if (!loaded.ok) return loaded.res;
  await setReleaseSessionStatus({
    id: loaded.value.session.id,
    from: ["APPROVED", "ACTIVE"],
    status: "CLOSED",
  });
  await deleteGrantsForTarget({
    targetKind: "release",
    targetId: loaded.value.session.id,
  });
  return c.json({ ok: true });
});
