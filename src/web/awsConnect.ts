import type { Context, Hono } from "hono";
import type { z } from "zod";

import { auditEvent } from "../audit/audit";
import { getConnectState, markConnectStateUsed } from "../connect/state";
import { isEnrolled, saveLinkedCredential } from "../credentials/store";
import {
  type AwsCredential,
  AwsCredentialSchema,
} from "../providers/aws/credential";
import {
  AwsStsError,
  assumeRole,
  getCallerIdentity,
} from "../providers/aws/sts";
import { escapeHtml, sendPage } from "./pages";

// Form-based connect for AWS: an IAM user's access key and, preferably, a role
// it can assume. Checked with STS before saving. See docs/AWS.md.

const AwsFormSchema = AwsCredentialSchema.omit({ accountId: true, arn: true });

const FIELD_LABELS: Record<string, string> = {
  accessKeyId: "access key ID",
  secretAccessKey: "secret access key",
  region: "default region",
  roleArn: "role ARN",
  externalId: "external ID",
};

function resultPage(
  c: Context,
  params: { ok: boolean; message: string; status?: number }
): Response {
  const title = params.ok ? "Connected" : "Connection failed";
  return sendPage(c, {
    title,
    nav: null,
    status: params.status ?? (params.ok ? 200 : 400),
    body: `<h1>${escapeHtml(title)}</h1>
    <p${params.ok ? "" : ' class="error"'}>${escapeHtml(params.message)}</p>
    <p><a href="/app/accounts">Back to accounts</a></p>`,
  });
}

function formPage(c: Context, state: string): Response {
  return sendPage(c, {
    title: "Connect AWS",
    nav: null,
    body: `<h1>Connect AWS</h1>
    <p>Agents can call AWS after you approve each request with your passkey. The secret key is encrypted to your passkey and never leaves the broker, which signs the requests itself.</p>
    <p class="note"><b>Recommended:</b> give a role ARN. The IAM user then needs only <code>sts:AssumeRole</code> on that role, and the role holds the permissions. The broker assumes it for 15 minutes for each request. Set an external ID in the role's trust policy too.</p>
    <p class="note">Use the access key of a dedicated IAM user. Root user keys and temporary keys (<code>ASIA…</code>) are refused.</p>
    <form method="post" action="/v1/accounts/connect/aws">
      <input type="hidden" name="state" value="${escapeHtml(state)}" />
      <label>Access key ID <input name="access_key_id" type="text" autocomplete="off" autocapitalize="off" spellcheck="false" placeholder="AKIA…" required /></label>
      <label>Secret access key <input name="secret_access_key" type="password" autocomplete="off" required /></label>
      <label>Default region <input name="region" type="text" autocomplete="off" autocapitalize="off" spellcheck="false" placeholder="us-east-1" required /></label>
      <label>Role ARN (recommended) <input name="role_arn" type="text" autocomplete="off" autocapitalize="off" spellcheck="false" placeholder="arn:aws:iam::123456789012:role/stupid-vault" /></label>
      <label>External ID (optional, with a role) <input name="external_id" type="text" autocomplete="off" autocapitalize="off" spellcheck="false" /></label>
      <button type="submit">Check and connect</button>
    </form>`,
  });
}

class AwsCheckError extends Error {}

// The identity requests will run as. Throws AwsCheckError with a message for
// the user.
async function checkCredential(
  form: z.infer<typeof AwsFormSchema>
): Promise<{ accountId: string; arn: string }> {
  const { roleArn, region } = form;
  let user: { accountId: string; arn: string };
  try {
    user = await getCallerIdentity({ region, keys: form });
  } catch (err) {
    if (!(err instanceof AwsStsError)) throw err;
    throw new AwsCheckError(
      `AWS did not accept the access key (${err.code}). Check the key ID, the secret and that the region is enabled for the account.`
    );
  }
  if (user.arn.endsWith(":root")) {
    throw new AwsCheckError(
      "This is a root user access key. Delete it in AWS and use the key of an IAM user instead."
    );
  }
  if (!/^arn:aws:iam::\d{12}:user\//.test(user.arn)) {
    throw new AwsCheckError("The access key must belong to an IAM user.");
  }
  if (!roleArn) return user;
  try {
    await assumeRole({
      credential: { ...form, roleArn },
      sessionName: "vault-connect-check",
    });
  } catch (err) {
    if (!(err instanceof AwsStsError)) throw err;
    throw new AwsCheckError(
      `The access key works, but assuming the role failed (${err.code}). Check that the user may call sts:AssumeRole on it, that the role's trust policy names the user, and the external ID.`
    );
  }
  return { accountId: roleArn.split(":")[4], arn: roleArn };
}

export function registerAwsConnect(router: Hono): void {
  router.get("/connect/aws", async (c) => {
    const state = c.req.query("state");
    if (!state) return resultPage(c, { ok: false, message: "Missing state." });
    try {
      const { userId } = await getConnectState({ state, provider: "aws" });
      if (!(await isEnrolled(userId))) {
        return resultPage(c, {
          ok: false,
          message: "Set up a passkey first.",
          status: 409,
        });
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      return resultPage(c, { ok: false, message: msg });
    }
    return formPage(c, state);
  });

  router.post("/connect/aws", async (c) => {
    const body = await c.req.parseBody();
    const field = (name: string) => {
      const v = body[name];
      return typeof v === "string" ? v.trim() : "";
    };
    const state = field("state");
    if (!state) return resultPage(c, { ok: false, message: "Missing state." });

    let userId: string;
    try {
      ({ userId } = await getConnectState({ state, provider: "aws" }));
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      return resultPage(c, { ok: false, message: msg });
    }

    if (field("access_key_id").startsWith("ASIA")) {
      return resultPage(c, {
        ok: false,
        message:
          "ASIA… keys are temporary and stop working within hours. Use the long-term access key (AKIA…) of an IAM user.",
      });
    }
    if (field("external_id") && !field("role_arn")) {
      return resultPage(c, {
        ok: false,
        message: "An external ID only applies with a role ARN.",
      });
    }
    const parsed = AwsFormSchema.safeParse({
      accessKeyId: field("access_key_id"),
      secretAccessKey: field("secret_access_key"),
      region: field("region"),
      roleArn: field("role_arn") || undefined,
      externalId: field("external_id") || undefined,
    });
    if (!parsed.success) {
      const fields = new Set(
        parsed.error.issues.map((i) => FIELD_LABELS[String(i.path[0])])
      );
      return resultPage(c, {
        ok: false,
        message: `Check these fields: ${[...fields].join(", ")}.`,
      });
    }

    let credential: AwsCredential;
    try {
      credential = { ...parsed.data, ...(await checkCredential(parsed.data)) };
    } catch (err) {
      if (!(err instanceof AwsCheckError)) throw err;
      return resultPage(c, { ok: false, message: err.message });
    }

    await saveLinkedCredential({
      userId,
      provider: "aws",
      providerUserId: credential.accountId,
      scopes: credential.roleArn ? "assume_role" : "iam_user",
      plaintext: JSON.stringify(credential),
    });
    await markConnectStateUsed(state);
    await auditEvent({
      userId,
      actorType: "system",
      actorId: "connect_aws",
      eventType: "linked_account_updated",
      event: {
        provider: "aws",
        account_id: credential.accountId,
        arn: credential.arn,
        region: credential.region,
      },
    });
    return resultPage(c, {
      ok: true,
      message: `AWS connected: requests run as ${credential.arn}.`,
    });
  });
}
