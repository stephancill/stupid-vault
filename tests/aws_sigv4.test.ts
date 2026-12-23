import { expect, test } from "bun:test";

import { canonicalizeAwsUrl, signV4 } from "../src/providers/aws/sigv4";
import fixture from "./fixtures/aws_sigv4.json";

// Expected headers come from botocore: tests/fixtures/generate_aws_sigv4.py.
for (const v of fixture.vectors) {
  test(`SigV4 matches botocore: ${v.name}`, async () => {
    const signed = await signV4({
      method: v.method,
      url: new URL(v.url),
      headers: v.headers as unknown as Record<string, string>,
      bodyBytes: v.body ? new TextEncoder().encode(v.body) : null,
      service: v.service,
      region: v.region,
      keys: {
        accessKeyId: fixture.accessKeyId,
        secretAccessKey: fixture.secretAccessKey,
        sessionToken: v.sessionToken ?? undefined,
      },
      now: new Date(fixture.now),
    });
    expect(signed.url).toBe(v.sent);
    expect(signed.headers).toEqual(
      v.expected as unknown as Record<string, string>
    );
    // fetch() must not rewrite the URL that was signed.
    expect(new URL(signed.url).toString()).toBe(signed.url);
  });
}

test("the AWS canonical URL is stable and drops fragments", () => {
  const once = canonicalizeAwsUrl(
    new URL("https://s3.us-east-1.amazonaws.com/b/a+b%2Bc d?z=1&y#frag")
  );
  expect(once).toBe(
    "https://s3.us-east-1.amazonaws.com/b/a%2Bb%2Bc%20d?y=&z=1"
  );
  expect(canonicalizeAwsUrl(new URL(once))).toBe(once);
  expect(() =>
    canonicalizeAwsUrl(new URL("https://s3.us-east-1.amazonaws.com/b/%ff"))
  ).toThrow("percent-encoded UTF-8");
});
