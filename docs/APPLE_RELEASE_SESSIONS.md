# Apple Release Sessions - TestFlight Uploads From CI

Last updated: 2026-11-21

Status: broker side implemented (migration `0017_release_sessions.sql`);
`stupid-app` side released in 0.0.31. The reusable GitHub workflow is next.

A GitHub Actions run builds an iOS app on a Linux runner with `stupid-app`, and
the broker signs it and talks to App Store Connect for it. The App Store Connect
API key and the distribution private key never leave the broker.

## Goals

- Upload a new build to internal TestFlight from a GitHub Actions run, with one
  passkey approval per run.
- Keep the App Store Connect (ASC) `.p8` key and the distribution private key in
  the broker. The runner never receives either key or a token derived from them.
- Serve many apps from one team-wide credential, with each repository limited to
  the bundle ids the user registered for it.
- Authenticate workflows with GitHub OIDC, so no long-lived broker secret is
  stored in GitHub.

## Non-goals (first version)

- External TestFlight submission, beta groups, "What to Test" notes, App Store
  review submission, or any change to the app's listing.
- Creating certificates, profiles, bundle ids or devices. Those stay on the
  user's Mac (`stupid-app signing setup`).
- Development signing or device installs.

## Why this works

`stupid-app` uses a private key in exactly two places:

1. `NativeCMS.sign`: one RSA PKCS#1 v1.5 SHA-256 signature over the CMS signed
   attributes per signed bundle (an app with one extension needs two). Everything
   else in signing needs only the public certificate.
2. `ASCClient`: an ES256 JWT per App Store Connect request. The IPA itself goes
   to Apple's presigned upload URLs (no auth), so build bytes never pass through
   the broker.

So the broker offers a signing endpoint and an ASC proxy that adds the JWT.

## Credential: `apple-release`

One linked credential per Apple developer team (`src/apple/credential.ts`),
linked through the form at `/v1/accounts/connect/apple-release`
(`src/web/appleReleaseConnect.ts`) and ECIES-encrypted to the user's passkey key
like the other credentials:

```json
{
  "teamId": "...",
  "ascKeyId": "...",
  "ascIssuerId": "...",
  "ascKeyPem": "-----BEGIN PRIVATE KEY-----...",
  "distributionKeyPem": "-----BEGIN PRIVATE KEY-----...",
  "distributionCertificateId": "..."
}
```

Before saving, the form makes a JWT with the key, reads the certificate
(`GET /v1/certificates/:id`), requires a distribution certificate, and checks the
private key belongs to it (a test signature verifies with the certificate's
public key). Both keys must be PKCS#8 PEM. `metadata_json` holds
`apple_release: { teamId, ascKeyId, distributionCertificateId }`, which the
session endpoints read without decrypting.

Use a dedicated ASC team key with the Developer role (enough for internal
uploads), so it can be revoked on its own. Team keys and the distribution
certificate are team-wide: Apple cannot limit them to one app, so per-app limits
are enforced by the broker.

## Release policies

`release_policies`: which workflow may release which bundle ids. The user adds
one on the **Releases** page (`/app/releases`, linked from the apple-release
row under Accounts once it is connected): repository, workflow file, full
ref (default `refs/heads/main`) and exact bundle ids (app and extensions, at most
ten, no wildcards). Adding creates a `PENDING_APPROVAL` policy and opens
`/approve/release_policy/:id`, where a passkey assertion activates it: the
session cookie alone cannot widen what CI may release. An active policy for the
same workflow is replaced. Removing a policy needs only the session.

A policy may also list embedded frameworks (optional, at most twenty, exact, no
wildcards, none of them one of its bundle ids): the `CFBundleIdentifier` of each
dynamic framework in the app's `Frameworks/`, such as
`org.nativescript.NativeScript`. `stupid-app` signs each one as its own leaf
(no profile, no entitlements) under that identifier and the team id before the
bundle that seals it, so without the list the broker refuses the first framework
(`CodeDirectory identifier … is not approved for this session`). Frameworks get
no provisioning profile and are never App Store Connect bundles: they widen only
what `/sign` accepts. A session copies the policy's list when it is created
(`release_sessions.framework_ids_json`), so the release approval shows, and
covers, exactly the frameworks it may sign; both approval pages list them.

## Authentication: GitHub OIDC

`src/release/oidc.ts`. The workflow requests an OIDC token
(`permissions: id-token: write`) with the broker's origin (`APP_BASE_URL`) as
audience and sends it as `Authorization: Bearer <jwt>` to the session API. The
broker verifies the RS256 signature against GitHub's JWKS (cached 10 minutes,
refetched once for an unknown `kid`), the issuer, the audience, `exp` and
`nbf`/`iat` (60 s skew), and requires the claims it uses.

The audience is exactly the `APP_BASE_URL` origin (`https://vault.stupidtech.net`),
even when the run calls the legacy host, which still serves `/v1`
(`docs/DOMAIN_MIGRATION.md`); session URLs always use `APP_BASE_URL`.

The policy is matched on `repository`, the path in `workflow_ref` and `ref`.
`workflow_ref` names the caller's workflow, so a repository that calls a reusable
workflow registers its own workflow file. OIDC tokens are accepted only by the
two session API routes below; they are never an identity for the proxy.

## Session lifecycle

`src/web/release.ts`, `src/release/store.ts`.

1. `POST /v1/release/sessions` with `{ bundle_ids, version, build_number }`.
   Without a matching active policy: 403 `no_release_policy`. Bundle ids outside
   the policy: 403 `bundle_not_allowed`. Without a linked `apple-release`
   credential: 409. Otherwise the broker records the run (repository,
   workflow_ref, ref, sha, run id and attempt, actor), sends a Web Push
   (`Urgency: high`, tag `release:<id>`), lists it in the app inbox and returns
   `{ session_id, status, approval_expires_at }`. Approval expires after
   6 hours, as long as a GitHub-hosted job can run, so a run can wait unattended
   until the user gets to it; the workflow's own `approval-timeout-minutes`
   decides when it gives up. It asks after the unsigned build, so the prompt
   arrives when the build is ready. (Policy approvals still expire after 10
   minutes.)
2. The user approves on `/approve/release/:id` (run URL, commit, bundles,
   version) with their passkey, which releases the credential's DEK as a grant
   (target kind `release`) expiring with the session, or denies there.
3. `GET /v1/release/sessions/:id` with an OIDC token from the same repository,
   workflow and run polls. The first poll after approval returns `session_url`
   (`<origin>/v1/release/session/:id/rs_<secret>`); the secret's ciphertext is
   then deleted and only its hash remains.
4. The run uses the session endpoints below.
5. `DELETE <session_url>` closes the session and deletes its grant. The sweeper
   closes sessions 45 minutes after approval or after 15 minutes without
   requests, expires unapproved sessions and policies, and deletes grants of
   closed, expired and denied sessions.

## Session endpoints

`stupid-app` reads the session URL from `STUPID_APP_RELEASE_SESSION`. A wrong
secret is 404; a closed or expired session is 410.

### `GET <session_url>/info`

`{ teamId, distributionCertificateId, bundleIds }`: the team for CodeDirectories,
the certificate `signing fetch` downloads, the approved bundles.

### `<session_url>/asc/v1/...`

Forwards to `https://api.appstoreconnect.apple.com/v1/...` with a broker-made
ES256 JWT (`aud = appstoreconnect-v1`, 15 minute lifetime). The JWT is stored
APP_SECRET-encrypted on the session and reused until two minutes before it
expires, so most requests do not unlock the credential. Caller `Authorization`
headers are never forwarded. Request bodies are limited to 64 KB, responses to
8 MB.

`src/release/ascAllowlist.ts` decides each request against the session's scope.
The scope starts with the approved bundle ids and the credential's certificate,
and learns App Store Connect ids only from responses to requests it allowed:

| Method | Path | Allowed when | Learns |
|---|---|---|---|
| GET | `apps?filter[bundleId]=` | an approved bundle id | app ids whose `bundleId` is approved |
| GET | `bundleIds?filter[identifier]=` | an approved bundle id | resource ids whose `identifier` is approved |
| GET | `bundleIds/:id/profiles` | `:id` was learned | |
| GET | `certificates/:id` | the credential's certificate | |
| GET | `builds?filter[app]=` | a learned app id | build ids |
| GET | `builds/:id`, `builds/:id/buildBetaDetail` | a learned build id | |
| POST | `buildUploads` | body's `app` relationship is a learned app id | the upload id |
| GET | `buildUploads/:id` | created in this session | |
| POST | `buildUploadFiles` | body's `buildUpload` was created in this session | the file id |
| PATCH | `buildUploadFiles/:id` | created in this session | |

Filters take one value (no comma lists), only `limit`, `include`, `sort` and
`fields[...]` are allowed besides the listed filters, and POST/PATCH take no
query. Everything else is refused with 403 (`FORBIDDEN_BY_BROKER`) and audited
(`release_asc_refused`). This covers `stupid-app signing fetch`,
`release new-build`, `release archive` and `release upload --wait`.

### `POST <session_url>/sign`

Request `{ codeDirectory, signedAttributes }` (base64; the DER SET the signature
covers), response `{ signature }` (base64). `src/apple/signing.ts`:

1. Parses the CodeDirectory (SHA-256 only) and requires its identifier to be an
   approved bundle id or one of the session's embedded framework identifiers,
   and its team id to be the credential's team.
2. Requires the signed attributes to be exactly content type (id-data), message
   digest, the Apple cdhash plist (one `cdhashes` entry: the first 20 bytes) and
   the Apple cdhashes attribute, all naming that CodeDirectory's SHA-256, in DER
   order, with nothing else (no signing time or timestamp).
3. Allows one signature per bundle id or framework identifier per session
   (`stupid-app` settles the signature size with a placeholder and signs once
   per bundle). A framework embedded in two bundles of one release would need
   two signatures and is refused the second time.
4. Signs with the distribution key (RSASSA-PKCS1-v1_5, SHA-256). The bundle id and
   cdhash are audited (`release_signed`); refusals too (`release_sign_refused`).

So the endpoint only ever signs a code signature for an approved bundle or a
framework the policy lists.

## GitHub workflow (next)

A reusable workflow in stupid-app's repository, versioned with the CLI, which an
app repository calls with `permissions: { id-token: write, contents: write }`:

1. Install Swift, `stupid-app` and `stupid-app-macros`; download the device SDK
   from stupid simulator's runtime store (the only place SDK bundles are
   published), cached with `actions/cache`.
2. Write app-specific files from the repository's own secrets, then
   `stupid-app build`.
3. Create a release session and poll until approved.
4. `stupid-app signing fetch`, `release new-build`, commit the build number,
   `release archive`, `release upload --wait`, all through the session.
5. Close the session in an `always()` step.

Manual trigger only (`workflow_dispatch`).

## Threat model additions

| Scenario | Exposure |
|---|---|
| Runner compromised during a session | Code signatures and allowlisted ASC requests for that session's bundles until it closes, and one code signature per listed framework identifier (for any code under that identifier); no keys |
| Repository compromised | A release session request; still needs the user's passkey approval |
| Another of the user's repositories compromised | Nothing for bundles outside its policy |
| GitHub OIDC signing key compromised | Session requests for any policy; still need passkey approval |
| Session URL leaked | The same as a compromised runner, until the session closes |

## Developer ID: signing and notarizing macOS apps

A second kind of release (`kind = 'developer-id'`, migration
`0021_developer_id_release.sql`) signs a macOS app with the team's Developer ID
Application certificate and notarizes it, for apps shipped outside the App
Store. Policies and sessions carry the kind; a policy's kind decides its
sessions', and a session only reaches the endpoints of its kind (other ones
answer 403 `wrong_session_kind`).

### Credential: `apple-developer-id`

`src/apple/developerIdCredential.ts`, linked through
`/v1/accounts/connect/apple-developer-id` (`src/web/appleDeveloperIdConnect.ts`):

```json
{
  "teamId": "...",
  "ascKeyId": "...",
  "ascIssuerId": "...",
  "ascKeyPem": "-----BEGIN PRIVATE KEY-----...",
  "developerIdKeyPem": "-----BEGIN PRIVATE KEY-----...",
  "developerIdCertificateId": "...",
  "developerIdCertificate": "<base64 DER>"
}
```

The form asks only for the team, the App Store Connect key and the Developer
ID private key. It lists the team's `DEVELOPER_ID_APPLICATION` and
`DEVELOPER_ID_APPLICATION_G2` certificates in App Store Connect, keeps the one
whose public key the private key matches, and checks that its subject names the
team. The certificate is public, so its DER is also in `metadata_json`
(`apple_developer_id`), which `info` returns without a decrypt. The App Store
Connect key can be the apple-release one; the Developer role can notarize.

### Why the broker cannot check the bundle

The signer is rcodesign (`tools/vault-codesign`, on the `apple-codesign`
crate), not stupid-app: it already handles universal binaries, nested
frameworks, XPC services and helper apps, the hardened runtime, secure
timestamps and disk images. Its signing key interface hands over only the
bytes to sign, the CMS signed attributes, not the CodeDirectory. So unlike
TestFlight sessions, the broker cannot read the identifier or team being
signed. That matters less than it seems: anyone who can request a signature
could put the app's own bundle id in a CodeDirectory anyway, so a bundle check
would not stop a malicious binary signed as the app. The passkey approval of
each run is the gate; the checks below keep the key from signing anything but
current code signatures, in a bounded number.

### `POST <session_url>/developer-id/sign`

Request `{ signedAttributes }` (base64 DER SET), response `{ signature }`
(RSASSA-PKCS1-v1_5, SHA-256, with the Developer ID key).
`validateDeveloperIdSigningRequest` in `src/apple/signing.ts` requires exactly
content type (id-data), message digest (a SHA-256 digest), the cdhash plist and
the cdhashes attribute, plus optionally a signing time within 10 minutes of
now, single-valued and in DER order. The cdhashes attribute must name the
message digest and the plist its first 20 bytes. Arbitrary bytes (a JWT, a
hash) never pass. Because the broker cannot see the bundle, `vault-codesign`
itself refuses to sign a bundle whose `CFBundleIdentifier` is not among the
session's `bundleIds`, which catches mistakes, not attacks. A session signs at most 32 times (one per architecture of each
nested binary: stupid simulator with Sparkle takes 12, its disk image one); each cdhash is audited
(`release_signed`, with the kind), refusals too (`release_sign_refused`). The
secure timestamp is an unsigned attribute the signer gets from Apple's
timestamp server afterwards, so it needs no key.

### `<session_url>/notary/v2/...`

Forwards to `https://appstoreconnect.apple.com/notary/v2/...` with the
session's App Store Connect JWT (the same one TestFlight sessions use, from
the apple-developer-id key):

| Method | Path | Allowed when |
|---|---|---|
| POST | `submissions` | the body is exactly `{ submissionName, sha256 }` (no notification webhooks) and the session has made fewer than 4 submissions |
| GET | `submissions/:id` | `:id` was created in this session |
| GET | `submissions/:id/logs` | `:id` was created in this session |

The creation response carries temporary S3 credentials for that one upload;
the file goes straight to Apple's bucket, not through the broker. Created ids
are recorded on the session (`notary_submission_ids_json`) and audited
(`release_notary_submitted`). Stapling needs no credentials.

### `GET <session_url>/info`

`{ kind: "developer-id", teamId, certificateId, certificate, bundleIds,
maxSignatures }`. TestFlight sessions now also return `kind: "testflight"`.

### Policy refs

A policy's ref may end in `*` to match a prefix, so a workflow that releases
on a tag push can be registered as `refs/tags/v*`. An exact ref wins over a
pattern, and a longer pattern over a shorter one. This applies to both kinds.

### Approval

The approval page and the notification name the kind ("Developer ID release
request", "wants to sign with your Developer ID and notarize") and say that
the broker cannot check which app a Developer ID signature is for.

## Deploying

Apply migrations `0017_release_sessions.sql` and `0021_developer_id_release.sql` to D1 before the Worker code that
uses it reaches production: migrations are applied manually
(`wrangler d1 migrations apply permissions-broker --remote`), while pushes to
`main` deploy the code.

Migration `0020_release_framework_ids.sql` (embedded frameworks) likewise goes to
D1 before its code reaches `main`.

## Verification (2026-11-21)

- `tests/release_sessions.test.ts`: allowlist allows and refuses, scope learning,
  signing checks (other bundle, team, digest, extra attribute, arbitrary bytes),
  OIDC (signature, audience, expiry), and a session end to end with a real
  passkey-encrypted credential and grant: policy and bundle refusal, the session
  URL returned once and only to the same run, `info`, an ASC request carrying a
  JWT that verifies with the stored key, a refused request never reaching Apple,
  one signature per bundle that verifies with the certificate's key, and close.
- Embedded frameworks (2026-11-30): a listed framework's CodeDirectory is signed
  once per session and an unlisted one or another team's is refused; the
  Releases page stores the list, refuses wildcards, and both approval pages show
  it. Found when stupid agent's first CI release (NativeScript and llama.cpp
  frameworks) was refused at `org.nativescript.NativeScript`.
- A signing request captured from `stupid-app` 0.0.31 (`release archive` through
  a local stand-in) passes the signing checks and is refused for another bundle.
- A JWT from `createAscJwt` with a real team key reads a distribution certificate
  from App Store Connect, and the key-certificate check accepts the real key and
  refuses another.
