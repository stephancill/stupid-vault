# AWS

Agents call AWS APIs through `/v1/proxy` like any other provider. AWS has no
bearer token: every request carries a signature over its method, host, path,
query, headers and body (Signature Version 4). The broker holds the key and signs
each request after you approve it, so the secret key never leaves the broker.

## How a request runs

1. **Create.** `src/providers/aws/operations.ts` reads which operation the request
   runs. It works for any service, because it follows how AWS protocols name
   operations: `X-Amz-Target`, `Action=` in a form body, a
   `/service/…/operation/…` path, or else the method and path.
2. **Approve.** The page and the notification show the operation, service, region,
   account ID and main resource. The page also shows all forwarded headers and the
   decoded form fields. Deletes and IAM changes are marked.
3. **Execute.** The checks run again. With a role, the broker calls `sts:AssumeRole`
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

5. Attach the permissions agents may use to the role. The role is the hard limit;
   your approval decides within it. For control of the whole account attach
   `AdministratorAccess`, or `PowerUserAccess` to leave out most IAM changes. For a
   narrow use, attach only what it needs.
6. Create an access key for the user. In the app, open **Accounts → aws → Connect**
   and enter the key, your default region, the role ARN and the external ID.

The broker checks the key with `sts:GetCallerIdentity` (it needs no permission) and
assumes the role once before saving. It refuses root keys and temporary keys
(`ASIA…`). Only the account ID, ARN and default region are stored unencrypted. The
default region is also where the broker calls STS. A user has one AWS account;
connecting again replaces it. To rotate the key, connect again with the new one and
then delete the old one in AWS.

## What is allowed

Any AWS service and any operation, if the role permits it and you approve it. There is
no list of services or operations to extend.

**Hosts.** `https://<service>.<region>.amazonaws.com` (or `.api.aws`) for any service in
the standard partition, plus global services such as `iam.amazonaws.com` and
`route53.amazonaws.com`. S3 is path-style only, so the bucket shows in the path. Hosts
that customers can get (`execute-api`, `elb`, `compute`, `lambda-url`, bucket hosts)
have a different shape and are rejected: a role request carries a session token, which
must only go to AWS.

**Blocked operations.** Only calls that hand out AWS credentials, which would work
without the vault: everything on STS except `GetCallerIdentity`, and on IAM
`CreateAccessKey`, `CreateLoginProfile`, `UpdateLoginProfile`,
`CreateServiceSpecificCredential` and `ResetServiceSpecificCredential`.

**Refused requests.** Only those AWS could read differently from the approval page:
repeated form fields or JSON keys, two operation names, `Action` in the query.

**Headers.** All `x-amz-*` and `x-amzn-*` headers and the usual S3 object headers are
forwarded, signed and shown on the approval page. Signing headers from the caller are
dropped, because the broker sets them.

**Approval windows.** A window covers one operation, stored in
`approval_windows.upstream_path` as `<path>#<operation>`. For REST services that is the
method and path, and for writes also which query parameters and `x-amz-*` headers are
present, since those can select another operation (S3 `?policy`). A `POST /` that names
no operation can only be approved once. The provider-wide window under **Advanced**
approves everything else for 15 or 60 minutes, for an agent you trust with a longer task.

## Threat model

- **A malicious or confused agent** can only ask. The page shows what AWS will run;
  invisible and bidirectional characters in names are escaped.
- **A database leak** exposes no keys: the credential is encrypted to your passkey
  key. Role credentials exist only in memory during an execution.
- **Look-alike hosts** never get a signed request (see Hosts above).
- **Signature errors.** AWS explains a bad signature by repeating the canonical
  request, session token included. The broker withholds such responses
  (`upstream_response_withheld`) and reports only the error code of its own STS calls.

What approvals can't prevent:

- **IAM changes** can grant access that outlives the approval (a role trust policy, an
  identity provider, a policy on another user). They are marked on the approval page.
- **Code you let the agent run** has the permissions of its execution role, and can
  read that role's credentials. Limit `iam:PassRole` to specific roles.
- **Other tokens.** Some operations return tokens that work without the vault until they
  expire, such as ECR logins, S3 `CreateSession` or MicroVM access tokens. The approval page says so when the
  operation's name suggests it.
- **Data in responses** goes to the agent, for example environment variables from
  `GetFunction`.

## When a service doesn't work

New services normally need no change. If AWS answers that the credential should be
scoped to another service, the host signs under a different name: add it to
`SIGNING_NAMES` in `src/providers/aws/services.ts`. An AWS host with more than one label
before the region goes in `MULTI_LABEL_HOSTS`. Never add a host whose name a customer can
choose. Both names are in botocore (`signingName`, `endpointPrefix`). Not supported:
SigV4a (multi-region access points), S3 multipart uploads, China and GovCloud.

Signatures are tested against vectors from botocore; regenerate them with
`tests/fixtures/generate_aws_sigv4.py`.

## Possible later steps

- **Temporary credentials for agents**, for example through `credential_process` for
  the AWS CLI. It would be more convenient, but the keys would leave the broker and
  one approval would cover every call made with them.
- S3 multipart uploads, which would allow objects over the 256 KiB request limit.

Signing in to AWS with the broker as an OIDC provider is ruled out: the broker could
then get AWS access without a passkey approval.
