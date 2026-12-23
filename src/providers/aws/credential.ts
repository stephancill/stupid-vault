import { z } from "zod";
import { isAwsRegion } from "./services";

// Stored credential (JSON, encrypted to the user's passkey). accountId and arn
// describe the identity requests run as: the role when there is one.
export const AwsCredentialSchema = z.object({
  accessKeyId: z.string().regex(/^AKIA[A-Z0-9]{12,124}$/),
  secretAccessKey: z.string().regex(/^[A-Za-z0-9/+=]{16,128}$/),
  region: z.string().refine(isAwsRegion),
  roleArn: z
    .string()
    .regex(/^arn:aws:iam::\d{12}:role\/[\w+=,.@/-]{1,576}$/)
    .optional(),
  externalId: z
    .string()
    .regex(/^[\w+=,.@:/-]{2,1224}$/)
    .optional(),
  accountId: z.string().regex(/^\d{12}$/),
  arn: z.string(),
});

export type AwsCredential = z.infer<typeof AwsCredentialSchema>;

export function parseAwsCredential(plaintext: string): AwsCredential | null {
  try {
    const parsed = AwsCredentialSchema.safeParse(JSON.parse(plaintext));
    return parsed.success ? parsed.data : null;
  } catch {
    return null;
  }
}
