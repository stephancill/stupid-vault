import { sweepExpiredApiKeys } from "../auth/apiKeyAdmin";
import { sweepDeviceAuthorizations } from "../auth/device";
import { sweepWebSessions } from "../auth/session";
import { sweepCredentialGrants } from "../credentials/store";
import { db } from "../db/client";
import { sweepEmailSessions } from "../email/sweeper";
import { sweepGitSessions } from "../git/sweeper";
import { sweepReleaseState } from "../release/store";

function nowIso(): string {
  return new Date().toISOString();
}

export async function sweepApprovalExpirations(): Promise<number> {
  const database = await db();
  const expired = await database
    .query(
      "UPDATE proxy_requests SET status = 'EXPIRED', updated_at = ?, error_code = 'APPROVAL_EXPIRED', request_headers_json = NULL, request_body_base64 = NULL " +
        "WHERE status = 'PENDING_APPROVAL' AND approval_expires_at < ?;"
    )
    .run(nowIso(), nowIso());
  return expired.changes ?? 0;
}

// Request payloads (headers, body) can hold user content and are only needed
// until execution. The execute claim, deny and expiry clear them; this catches
// any finished request a path missed.
export async function scrubFinishedProxyPayloads(): Promise<void> {
  const database = await db();
  await database
    .query(
      "UPDATE proxy_requests SET request_headers_json = NULL, request_body_base64 = NULL " +
        "WHERE status IN ('SUCCEEDED', 'FAILED', 'DENIED', 'EXPIRED') AND (request_headers_json IS NOT NULL OR request_body_base64 IS NOT NULL);"
    )
    .run();
}

export async function sweepExpiredState(): Promise<void> {
  await sweepApprovalExpirations();
  await scrubFinishedProxyPayloads();
  await sweepGitSessions();
  await sweepEmailSessions();
  await sweepReleaseState();
  await sweepWebSessions();
  await sweepDeviceAuthorizations();
  await sweepExpiredApiKeys();
  // After session sweeps so keys of just-expired targets are wiped too.
  await sweepCredentialGrants();
}

export async function startSweeperLoop(): Promise<void> {
  for (;;) {
    await sweepExpiredState();
    await new Promise((r) => setTimeout(r, 1000));
  }
}
