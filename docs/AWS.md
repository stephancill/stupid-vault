# AWS

Agents call AWS APIs through `/v1/proxy` like any other provider. AWS has no
bearer token: every request carries a signature over its method, host, path,
query, headers and body (Signature Version 4). The broker holds the key and signs
each request after you approve it, so the secret key never leaves the broker.

## How a request runs

1. **Create.** `src/providers/aws/operations.ts` works out which operation the
   request runs and refuses it if the host isn't allowed, the operation is blocked
   or AWS might read the request differently from the approval page.
2. **Approve.** The page and the notification show the operation, service, region,
   account ID and main resource. The page also shows all forwarded headers and the
   decoded form fields. Deletes and IAM changes are marked.
3. **Execute.** The rules run again. With a role, the broker calls `sts:AssumeRole`
   for this one request (900 seconds, session name `vault-<request id>`), then signs
   and sends it. Approval delay can't expire a signature, because signing is last.

The URL is stored in the exact form that is shown, signed and sent (RFC 3986
escapes, query in byte order). In a query `+` means a space; in a path it is a
literal plus. Redirects are returned, not followed: a signature is for one host.

## Create the IAM user and role

The access key should be able to do nothing except assume one role.

1. Pick an external ID, for example the output of `openssl rand -hex 16`.
2. Create an IAM user, for example `stupid-vault`, without console access.
3. Create a role, for example `stupid-vault`, with this trust policy:

   ```json
   {
     "Version": "2012-10-17",
     "Statement": [
       {
         "Effect": "Allow",
         "Principal": { "AWS": "arn:aws:iam::123456789012:user/stupid-vault" },
         "Action": "sts:AssumeRole",
         "Condition": { "StringEquals": { "sts:ExternalId": "YOUR_EXTERNAL_ID" } }
       }
     ]
   }
   ```

4. Give the user only this inline policy:

   ```json
   {
     "Version": "2012-10-17",
     "Statement": [
       {
         "Effect": "Allow",
         "Action": "sts:AssumeRole",
         "Resource": "arn:aws:iam::123456789012:role/stupid-vault"
       }
     ]
   }
   ```

5. Attach the permissions agents may use to the role. Keep them narrow: they are
   the limit if you approve something by mistake. For testing Lambda MicroVMs that
   means the Lambda MicroVM actions, `s3:PutObject` and `s3:GetObject` on one
   bucket, `logs:FilterLogEvents`, `logs:DescribeLogGroups`,
   `servicequotas:ListServiceQuotas`, and `iam:PassRole` limited to the specific
   build and execution roles.
6. Create an access key for the user. In the app, open **Accounts → aws → Connect**
   and enter the key, your default region, the role ARN and the external ID.

The broker checks the key with `sts:GetCallerIdentity` (it needs no permission) and
assumes the role once before saving. It refuses root keys and temporary keys
(`ASIA…`). Only the account ID, ARN and default region are stored unencrypted. The
default region is also where the broker calls STS. A user has one AWS account;
connecting again replaces it. To rotate the key, connect again with the new one and
then delete the old one in AWS.

## What is allowed

| Host | Service | Style |
| --- | --- | --- |
| `lambda.<region>.amazonaws.com` | Lambda, incl. MicroVMs (`/2025-09-09/`) | REST JSON |
| `s3.<region>.amazonaws.com` | S3 | REST, path-style only |
| `logs.<region>.amazonaws.com` | CloudWatch Logs | `X-Amz-Target: Logs_20140328.*` |
| `servicequotas.<region>.amazonaws.com` | Service Quotas | `X-Amz-Target: ServiceQuotasV20190624.*` |
| `sts.<region>.amazonaws.com` | STS, `GetCallerIdentity` only | Form body with `Action=` |
| `iam.amazonaws.com` | IAM | Form body with `Action=` |

Regions are those of the standard partition. China, GovCloud and multipart uploads
are not supported.

**Blocked operations.** Calls that return, set or register credentials would bypass
the vault, so they are refused before you are asked: everything on STS except
`GetCallerIdentity`, S3 `CreateSession`, and on IAM `CreateAccessKey`,
`CreateLoginProfile`, `UpdateLoginProfile`, `ChangePassword`,
`CreateServiceSpecificCredential`, `ResetServiceSpecificCredential`,
`CreateVirtualMFADevice`, `UploadSigningCertificate`, `UploadSSHPublicKey`,
`AcceptDelegationRequest` and `SendDelegationToken`.

**Headers.** `accept`, `content-type`, `if-match`, `if-none-match`, `x-amz-target`,
`content-md5`, `range` and the `x-amz-checksum-*` headers are signed and forwarded.
Signing headers from the caller are dropped. Any other `x-amz-*` header is refused,
because dropping it silently would change the request (without `x-amz-copy-source`,
a copy becomes an empty upload).

**Approval windows.** A window covers one operation: method + host + path +
operation, stored in `approval_windows.upstream_path` as `<path>#<operation>`. For
services that send everything to `POST /`, it covers that operation with any
parameters, on any resource in the region. An operation the broker doesn't recognize
can only be approved once, and a provider-wide window doesn't cover it.

## Threat model

- **A malicious or confused agent** can only ask. Requests that could mean two things
  are refused: repeated form fields or JSON keys, operations in the query, signing
  parameters, encoded slashes in S3 keys, other charsets. Invisible and
  bidirectional characters in names are escaped on the page.
- **A database leak** exposes no keys: the credential is encrypted to your passkey
  key. Role credentials exist only in memory during an execution.
- **Look-alike hosts.** `execute-api`, `elb`, `compute`, `lambda-url` and bucket hosts
  can belong to anyone, and a role request carries a session token. Only the hosts in
  the table are signed.
- **Signature errors.** AWS explains a bad signature by repeating the canonical
  request, session token included. The broker withholds such responses
  (`upstream_response_withheld`) and reports only the error code of its own STS calls.

What approvals can't prevent:

- **IAM changes** can grant access that outlives the approval (a role trust policy, an
  identity provider, a policy on another user). Read them carefully, avoid windows
  for them, and leave IAM write actions out of the role unless you need them.
- **Code you let the agent run** has the permissions of its execution role, and can
  read that role's credentials. Limit `iam:PassRole` to specific roles.
- **MicroVM tokens.** `CreateMicrovmAuthToken` and `CreateMicrovmShellAuthToken` are
  allowed, since testing a MicroVM needs them. Their tokens work without the vault
  until they expire. The approval page says so.
- **Data in responses** goes to the agent, for example environment variables from
  `GetFunction`.

## Adding a service

1. Add a row to `AWS_SERVICES` in `src/providers/aws/services.ts`: host, signing
   name, label, style, and `targetPrefix` for the JSON style. The style, signing name
   and target prefix are in botocore's `service-2.json` (`protocol`, `signingName` or
   `endpointPrefix`, `targetPrefix`).
2. List the body fields that name its resources in `resourceFields`; the approval page
   shows them.
3. For a REST JSON service, add its routes, like `lambdaRoutes.ts`.
4. Look for operations that return credentials (`sts`-like calls, passwords, tokens)
   and put them in `blockedOperations`.
5. Add the host to the tests in `tests/aws_provider.test.ts` and to the tables here and
   in `skills/stupid-vault/`.

Never add a host whose name a customer can choose.

Signatures are tested against vectors from botocore; regenerate them with
`tests/fixtures/generate_aws_sigv4.py`.

## Possible later steps

- **Temporary credentials for agents**, for example through `credential_process` for
  the AWS CLI. It would be more convenient, but the keys would leave the broker and
  one approval would cover every call made with them.
- S3 multipart uploads, which would allow objects over the 256 KiB request limit.

Signing in to AWS with the broker as an OIDC provider is ruled out: the broker could
then get AWS access without a passkey approval.
