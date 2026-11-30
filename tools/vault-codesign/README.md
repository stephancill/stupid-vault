# vault-codesign

Signs macOS apps and disk images with a Developer ID Application certificate, notarizes them, and
staples the ticket, while the Developer ID private key and the App Store Connect key stay in
stupid vault. It is meant for CI: a GitHub Actions run gets an approved release session from the
vault (see `docs/APPLE_RELEASE_SESSIONS.md`) and runs this tool with the session URL.

Signing is done by the [apple-codesign](https://github.com/indygreg/apple-platform-rs) library
(rcodesign) with a custom signer. apple-codesign builds every code signature, and for each CMS
signature it hands the signed attributes to the signer, which posts them to the vault and embeds the
RSA signature the vault returns. Nothing else about signing leaves the runner, and no key reaches it.

## Commands

The session URL is read from `VAULT_RELEASE_SESSION`. It carries the session's secret, so keep it
out of logs; the tool never prints it.

```sh
export VAULT_RELEASE_SESSION=<session_url from the vault>

vault-codesign sign "build/My App.app"     # the bundle and everything nested in it, in place
vault-codesign sign build/MyApp.dmg        # a disk image, in place
vault-codesign notarize "build/My App.app" --staple
vault-codesign notarize build/MyApp.dmg --staple
vault-codesign staple build/MyApp.dmg      # no session needed
```

`sign` always:

- puts the hardened runtime flag on every Mach-O it signs, nested code included (apple-codesign's
  notarization mode, a global setting, so it reaches Sparkle's XPC services, helper apps and
  executables as well as the main executable);
- gets a secure timestamp from Apple's time-stamp server (`http://timestamp.apple.com/ts01`);
- embeds Apple's intermediate and root certificates (`chain_apple_certificates`);
- uses SHA-256 CodeDirectories only;
- refuses a certificate that does not chain to Apple, is not Developer ID, or names a different
  team than the session, and refuses a bundle whose `CFBundleIdentifier` is not among the
  session's approved bundle ids. The vault cannot see which bundle a signature is for, so this
  check lives here.

`--entitlements <plist>` applies entitlements to the main executable. Nested code keeps the
entitlements it already had: apple-codesign reads them from the existing signature.

`notarize` zips a bundle the way rcodesign does (a DMG is sent as is), asks the vault for a
submission, uploads to the S3 object Apple names with the temporary credentials it returns, and
polls every 15 seconds for up to 30 minutes. On `Invalid` or `Rejected` it prints Apple's log and
exits non-zero. `--staple` then staples the ticket, retrying for up to a minute while Apple's ticket
service catches up.

Every failure exits 1 with a message on stderr.

## Session contract

Paths are relative to the session URL.

| Method | Path | Body | Answer |
|---|---|---|---|
| GET | `info` | | `{ "kind": "developer-id", "teamId", "certificate": <base64 DER>, "bundleIds": [...] }` |
| POST | `developer-id/sign` | `{ "signedAttributes": <base64 DER SET> }` | `{ "signature": <base64 RSASSA-PKCS1-v1_5 SHA-256> }` |
| POST | `notary/v2/submissions` | `{ "submissionName", "sha256" }` | Apple's notary response: `data.id`, `data.attributes.{awsAccessKeyId, awsSecretAccessKey, awsSessionToken, bucket, object}` |
| GET | `notary/v2/submissions/:id` | | Apple's: `data.attributes.status` (`Accepted`, `In Progress`, `Invalid`, `Rejected`) |
| GET | `notary/v2/submissions/:id/logs` | | Apple's: `data.attributes.developerLogUrl` |

An error answer is non-2xx JSON with `error` and `message` (or Apple's `errors[0].detail`), which
the tool prints.

The signed attributes apple-codesign asks the vault to sign are, in DER SET order (verified with
apple-codesign 0.29.0, for a thin and a universal Mach-O and a DMG):

| OID | Attribute | Value |
|---|---|---|
| 1.2.840.113549.1.9.3 | content type | id-data (1.2.840.113549.1.7.1) |
| 1.2.840.113549.1.9.5 | signing time | UTCTime, now |
| 1.2.840.113549.1.9.4 | message digest | SHA-256 of the CodeDirectory (32 bytes) |
| 1.2.840.113635.100.9.2 | Apple cdhashes | SEQUENCE { sha256 OID, the same 32 bytes } |
| 1.2.840.113635.100.9.1 | Apple cdhash plist | XML plist `{ cdhashes: [ <first 20 bytes> ] }` |

A universal binary is signed once per architecture, so the Sparkle framework in a typical app takes
two signatures per binary. The secure timestamp is an unsigned attribute added afterwards, over the
signature, and needs no key.

## Testing against a mock vault

`dev/mock_vault.py` stands in for a session. It makes a self-signed RSA "Developer ID Application"
certificate on first run, signs whatever it is sent, prints the OIDs of each signed-attributes SET,
and answers the notary endpoints with fake data (so `notarize` stops at the S3 upload).

```sh
uv run --with cryptography dev/mock_vault.py --state /tmp/mock-vault --port 8787 &
export VAULT_RELEASE_SESSION=http://localhost:8787/v1/release/session/mock/rs_mock
cargo run -- sign --allow-untrusted-certificate "/tmp/copy/Some.app"
codesign --verify --deep --strict --verbose=2 "/tmp/copy/Some.app"   # valid on disk
codesign -dv --verbose=4 "/tmp/copy/Some.app"                         # flags=0x10000(runtime), Timestamp=
```

`--allow-untrusted-certificate` (hidden) skips the Apple-chain and Developer ID checks so the mock
certificate can be used. Apple rejects anything signed that way. Set
`VAULT_CODESIGN_DUMP_SIGNED_ATTRIBUTES=<prefix>` to write each signed-attributes SET to
`<prefix>.<n>.der`.

## Building

```sh
cargo build --release   # about 3 minutes from clean on an 8-core Apple silicon Mac
```
