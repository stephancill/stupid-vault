import { z } from "zod";

// The `apple-developer-id` linked credential: one Apple developer team's App
// Store Connect API key (for notarization) and Developer ID Application signing
// key, with the certificate the connect form found for that key. Encrypted to
// the user's passkey key like every other credential; display metadata
// (including the public certificate) lives in metadata_json.
export const AppleDeveloperIdCredentialSchema = z.object({
  teamId: z.string().regex(/^[A-Z0-9]{10}$/),
  ascKeyId: z.string().regex(/^[A-Z0-9]{8,16}$/),
  ascIssuerId: z.string().uuid(),
  ascKeyPem: z.string().includes("-----BEGIN PRIVATE KEY-----"),
  developerIdKeyPem: z.string().includes("-----BEGIN PRIVATE KEY-----"),
  developerIdCertificateId: z.string().regex(/^[A-Z0-9]{6,20}$/),
  // Base64 DER, from App Store Connect. Public; kept so sessions can hand it to
  // the signer without a request to Apple.
  developerIdCertificate: z.string().min(1),
});

export type AppleDeveloperIdCredential = z.infer<
  typeof AppleDeveloperIdCredentialSchema
>;

export function parseAppleDeveloperIdCredential(
  stored: string
): AppleDeveloperIdCredential | null {
  try {
    const parsed = AppleDeveloperIdCredentialSchema.safeParse(
      JSON.parse(stored)
    );
    return parsed.success ? parsed.data : null;
  } catch {
    return null;
  }
}

// Developer ID Application certificates as App Store Connect names them.
export const DEVELOPER_ID_CERTIFICATE_TYPES = [
  "DEVELOPER_ID_APPLICATION",
  "DEVELOPER_ID_APPLICATION_G2",
];

export const NOTARY_API_ORIGIN = "https://appstoreconnect.apple.com";
