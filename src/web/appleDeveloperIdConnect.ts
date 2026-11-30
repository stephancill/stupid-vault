import type { Hono } from "hono";

import { ASC_API_ORIGIN, createAscJwt } from "../apple/credential";
import {
  type AppleDeveloperIdCredential,
  AppleDeveloperIdCredentialSchema,
  DEVELOPER_ID_CERTIFICATE_TYPES,
} from "../apple/developerIdCredential";
import { keyMatchesCertificate } from "../apple/signing";
import { auditEvent } from "../audit/audit";
import { getConnectState, markConnectStateUsed } from "../connect/state";
import { isEnrolled, saveLinkedCredential } from "../credentials/store";

// Form-based connect for the `apple-developer-id` credential: one Apple
// developer team's App Store Connect API key (for notarization) and Developer
// ID Application signing key. The certificate is found in App Store Connect
// by matching the key, so the user never looks up its ID.

const PROVIDER = "apple-developer-id";

function escapeHtml(s: string): string {
  return s
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

const STYLE = `body { font-family: ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, sans-serif; padding: 24px; max-width: 720px; margin: 0 auto; }
      h1 { font-size: 20px; margin: 0 0 12px; }
      p { color: #333; line-height: 1.4; }
      label { display: block; margin: 12px 0 6px; font-weight: 600; }
      input, textarea { width: 100%; padding: 10px; font-size: 14px; box-sizing: border-box; }
      textarea { height: 8em; font-family: ui-monospace, monospace; font-size: 12px; }
      button { margin-top: 16px; padding: 10px 14px; font-size: 14px; }
      .note { font-size: 13px; color: #444; }
      code { background: #f3f3f3; padding: 2px 4px; }`;

function page(title: string, body: string): string {
  return `<!doctype html>
<html lang="en">
  <head>
    <meta charset="utf-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1" />
    <title>${escapeHtml(title)}</title>
    <style>
      ${STYLE}
    </style>
  </head>
  <body>
    ${body}
  </body>
</html>`;
}

function renderForm(state: string): string {
  return page(
    "Connect Apple Developer ID",
    `<h1>Connect Apple Developer ID signing</h1>
    <p>Lets approved CI runs sign macOS apps with your Developer ID and notarize them. Both keys are encrypted to your passkey and never leave the broker: runs get signatures and notary responses, not keys.</p>
    <p class="note">The App Store Connect key can be the team key you use for apple-release (Users and Access &gt; Integrations; the Developer role can notarize). The Developer ID key is the private key of your Developer ID Application certificate as PKCS#8 PEM (<code>BEGIN PRIVATE KEY</code>): export the certificate from Keychain Access as a .p12, then <code>openssl pkcs12 -in developer-id.p12 -nocerts -nodes | openssl pkcs8 -topk8 -nocrypt -out developer-id.key.pem</code>. The certificate is found in App Store Connect by matching the key.</p>
    <form method="post" action="/v1/accounts/connect/${PROVIDER}">
      <input type="hidden" name="state" value="${escapeHtml(state)}" />
      <label>Team ID</label>
      <input name="team_id" autocomplete="off" required />
      <label>App Store Connect key ID</label>
      <input name="asc_key_id" autocomplete="off" required />
      <label>App Store Connect issuer ID</label>
      <input name="asc_issuer_id" autocomplete="off" required />
      <label>App Store Connect key (.p8 contents)</label>
      <textarea name="asc_key_pem" autocomplete="off" spellcheck="false" required></textarea>
      <label>Developer ID private key (PEM)</label>
      <textarea name="developer_id_key_pem" autocomplete="off" spellcheck="false" required></textarea>
      <button type="submit">Check and connect</button>
    </form>`
  );
}

function renderResult(params: { ok: boolean; message: string }): string {
  const title = params.ok ? "Connected" : "Connection failed";
  return page(
    title,
    `<h1>${escapeHtml(title)}</h1>
    <p>${escapeHtml(params.message)}</p>
    <p><a href="/app/accounts">Back to accounts</a></p>`
  );
}

function field(body: Record<string, unknown>, name: string): string {
  const v = body[name];
  return typeof v === "string" ? v.trim() : "";
}

export class AppleDeveloperIdCheckError extends Error {}

type Candidate = { id: string; der: Uint8Array };

// Finds the team's Developer ID Application certificate whose public key
// belongs to the private key. Fails when the key matches none, or when the
// certificate is for another team.
async function findCertificate(params: {
  credential: Omit<
    AppleDeveloperIdCredential,
    "developerIdCertificateId" | "developerIdCertificate"
  >;
}): Promise<Candidate> {
  let jwt: string;
  try {
    jwt = (await createAscJwt({ credential: params.credential })).token;
  } catch {
    throw new AppleDeveloperIdCheckError(
      "The App Store Connect key is not a PKCS#8 P-256 key (.p8)."
    );
  }
  const query = new URLSearchParams({
    "filter[certificateType]": DEVELOPER_ID_CERTIFICATE_TYPES.join(","),
    "fields[certificates]": "certificateType,certificateContent",
    limit: "50",
  });
  const res = await fetch(`${ASC_API_ORIGIN}/v1/certificates?${query}`, {
    headers: { Authorization: `Bearer ${jwt}`, Accept: "application/json" },
  });
  if (res.status === 401) {
    throw new AppleDeveloperIdCheckError(
      "App Store Connect refused the key (check the key ID and issuer ID)."
    );
  }
  if (!res.ok) {
    throw new AppleDeveloperIdCheckError(
      `App Store Connect could not list certificates (HTTP ${res.status}).`
    );
  }
  const body = (await res.json()) as {
    data?: Array<{
      id?: string;
      attributes?: { certificateType?: string; certificateContent?: string };
    }>;
  };
  const candidates: Candidate[] = (body.data ?? [])
    .filter(
      (d) =>
        typeof d.id === "string" &&
        DEVELOPER_ID_CERTIFICATE_TYPES.includes(
          d.attributes?.certificateType ?? ""
        ) &&
        typeof d.attributes?.certificateContent === "string"
    )
    .map((d) => ({
      id: d.id as string,
      der: Uint8Array.from(
        atob(d.attributes?.certificateContent as string),
        (ch) => ch.charCodeAt(0)
      ),
    }));
  if (candidates.length === 0) {
    throw new AppleDeveloperIdCheckError(
      "The team has no Developer ID Application certificate."
    );
  }

  for (const candidate of candidates) {
    let matches = false;
    try {
      matches = await keyMatchesCertificate({
        distributionKeyPem: params.credential.developerIdKeyPem,
        certificateDer: candidate.der,
      });
    } catch {
      throw new AppleDeveloperIdCheckError(
        "The Developer ID key is not a PKCS#8 RSA key (BEGIN PRIVATE KEY)."
      );
    }
    if (!matches) continue;
    // The subject's common name ends in "(TEAMID)"; the signer takes the team
    // from it, so it has to be the team entered here.
    const text = String.fromCharCode(...candidate.der);
    if (!text.includes(`(${params.credential.teamId})`)) {
      throw new AppleDeveloperIdCheckError(
        `The matching certificate is not for team ${params.credential.teamId}.`
      );
    }
    return candidate;
  }
  throw new AppleDeveloperIdCheckError(
    "The Developer ID key does not belong to any of the team's Developer ID Application certificates."
  );
}

function toBase64(bytes: Uint8Array): string {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s);
}

export function registerAppleDeveloperIdConnect(router: Hono): void {
  router.get(`/connect/${PROVIDER}`, async (c) => {
    const state = c.req.query("state");
    if (!state) return c.text("missing state", 400);
    try {
      const { userId } = await getConnectState({ state, provider: PROVIDER });
      if (!(await isEnrolled(userId))) {
        return c.html(
          renderResult({ ok: false, message: "Set up a passkey first." }),
          409
        );
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      return c.html(renderResult({ ok: false, message: msg }), 400);
    }
    return c.html(renderForm(state));
  });

  router.post(`/connect/${PROVIDER}`, async (c) => {
    const body = await c.req.parseBody();
    const state = field(body, "state");
    if (!state) {
      return c.html(renderResult({ ok: false, message: "missing state" }), 400);
    }

    let userId: string;
    try {
      ({ userId } = await getConnectState({ state, provider: PROVIDER }));
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      return c.html(renderResult({ ok: false, message: msg }), 400);
    }

    const entered = AppleDeveloperIdCredentialSchema.omit({
      developerIdCertificateId: true,
      developerIdCertificate: true,
    }).safeParse({
      teamId: field(body, "team_id"),
      ascKeyId: field(body, "asc_key_id"),
      ascIssuerId: field(body, "asc_issuer_id"),
      ascKeyPem: field(body, "asc_key_pem"),
      developerIdKeyPem: field(body, "developer_id_key_pem"),
    });
    if (!entered.success) {
      const fields = [
        ...new Set(entered.error.issues.map((i) => String(i.path[0]))),
      ];
      return c.html(
        renderResult({
          ok: false,
          message: `Check these fields: ${fields.join(", ")}. Keys must be PKCS#8 PEM (BEGIN PRIVATE KEY).`,
        }),
        400
      );
    }

    let certificate: Candidate;
    try {
      certificate = await findCertificate({ credential: entered.data });
    } catch (err) {
      if (err instanceof AppleDeveloperIdCheckError) {
        return c.html(renderResult({ ok: false, message: err.message }), 400);
      }
      throw err;
    }

    const credential: AppleDeveloperIdCredential = {
      ...entered.data,
      developerIdCertificateId: certificate.id,
      developerIdCertificate: toBase64(certificate.der),
    };
    await saveLinkedCredential({
      userId,
      provider: PROVIDER,
      providerUserId: `${credential.teamId}:${credential.ascKeyId}`,
      scopes: "developer_id_release",
      plaintext: JSON.stringify(credential),
    });
    await markConnectStateUsed(state);
    await auditEvent({
      userId,
      actorType: "system",
      actorId: "connect_apple_developer_id",
      eventType: "linked_account_updated",
      event: {
        provider: PROVIDER,
        team_id: credential.teamId,
        certificate_id: credential.developerIdCertificateId,
      },
    });
    return c.html(
      renderResult({
        ok: true,
        message: `Apple Developer ID signing connected for team ${credential.teamId} (certificate ${credential.developerIdCertificateId}).`,
      })
    );
  });
}
