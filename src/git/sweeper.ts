import { db } from "../db/client";

function nowIso(): string {
  return new Date().toISOString();
}

export async function sweepGitSessions(): Promise<void> {
  const now = nowIso();
  const database = await db();

  // Expire pending approvals.
  await database
    .query(
      "UPDATE git_sessions SET status = 'EXPIRED', updated_at = ?, session_secret_ciphertext = NULL WHERE status = 'PENDING_APPROVAL' AND approval_expires_at < ?;"
    )
    .run(now, now);

  // Expire approved/active sessions after short inactivity window.
  // (Sessions are intended to be short-lived for a single clone/push.)
  const inactiveCutoff = new Date(Date.now() - 2 * 60_000).toISOString();
  await database
    .query(
      "UPDATE git_sessions SET status = 'EXPIRED', updated_at = ?, session_secret_ciphertext = NULL WHERE status IN ('APPROVED', 'ACTIVE') AND COALESCE(last_activity_at, updated_at) < ?;"
    )
    .run(now, inactiveCutoff);

  // A finished session's secret can never be used again; drop its ciphertext.
  await database
    .query(
      "UPDATE git_sessions SET session_secret_ciphertext = NULL WHERE status IN ('USED', 'DENIED', 'EXPIRED') AND session_secret_ciphertext IS NOT NULL;"
    )
    .run();
}
