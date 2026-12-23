// S3 names an operation by method, whether the path has a key, and a
// sub-resource in the query (?policy, ?tagging). Multipart uploads, SELECT and
// other sub-resources missing here are shown raw and can only be approved once.

type Methods = Partial<Record<"GET" | "PUT" | "POST" | "DELETE", string>>;

function crud(name: string, extra: Methods = {}): Methods {
  return {
    GET: `Get${name}`,
    PUT: `Put${name}`,
    DELETE: `Delete${name}`,
    ...extra,
  };
}

function getPut(name: string): Methods {
  return { GET: `Get${name}`, PUT: `Put${name}` };
}

const BUCKET_SUBRESOURCES: Record<string, Methods> = {
  acl: getPut("BucketAcl"),
  accelerate: getPut("BucketAccelerateConfiguration"),
  cors: crud("BucketCors"),
  delete: { POST: "DeleteObjects" },
  encryption: crud("BucketEncryption"),
  lifecycle: crud("BucketLifecycleConfiguration", {
    DELETE: "DeleteBucketLifecycle",
  }),
  location: { GET: "GetBucketLocation" },
  logging: getPut("BucketLogging"),
  notification: getPut("BucketNotificationConfiguration"),
  "object-lock": getPut("ObjectLockConfiguration"),
  ownershipControls: crud("BucketOwnershipControls"),
  policy: crud("BucketPolicy"),
  policyStatus: { GET: "GetBucketPolicyStatus" },
  publicAccessBlock: crud("PublicAccessBlock"),
  replication: crud("BucketReplication"),
  requestPayment: getPut("BucketRequestPayment"),
  tagging: crud("BucketTagging"),
  versioning: getPut("BucketVersioning"),
  versions: { GET: "ListObjectVersions" },
  website: crud("BucketWebsite"),
};

const OBJECT_SUBRESOURCES: Record<string, Methods> = {
  acl: getPut("ObjectAcl"),
  "legal-hold": getPut("ObjectLegalHold"),
  restore: { POST: "RestoreObject" },
  retention: getPut("ObjectRetention"),
  tagging: crud("ObjectTagging"),
};

// Query parameters that refine an operation without changing which one it is.
const LIST_PARAMS = [
  "delimiter",
  "encoding-type",
  "max-keys",
  "prefix",
  "marker",
  "list-type",
  "continuation-token",
  "fetch-owner",
  "start-after",
  "key-marker",
  "version-id-marker",
  "max-buckets",
  "bucket-region",
  "x-id",
];
const OBJECT_PARAMS = [
  "versionId",
  "x-id",
  "response-cache-control",
  "response-content-disposition",
  "response-content-encoding",
  "response-content-language",
  "response-content-type",
  "response-expires",
];

export function s3Operation(params: {
  method: string;
  bucket: string;
  key: string;
  query: string[];
}): string | null {
  const method = params.method as keyof Methods;
  const plain = params.key ? OBJECT_PARAMS : LIST_PARAMS;
  const rest = params.query.filter((q) => !plain.includes(q));
  if (rest.length > 1) return null;
  if (rest.length === 1) {
    const table = params.key ? OBJECT_SUBRESOURCES : BUCKET_SUBRESOURCES;
    if (!params.bucket || !Object.hasOwn(table, rest[0])) return null;
    return table[rest[0]][method] ?? null;
  }
  if (params.key) {
    if (method === "GET") return "GetObject";
    if (method === "PUT") return "PutObject";
    if (method === "DELETE") return "DeleteObject";
    return null;
  }
  if (!params.bucket) return method === "GET" ? "ListBuckets" : null;
  if (method === "GET") {
    return params.query.includes("list-type") ? "ListObjectsV2" : "ListObjects";
  }
  if (method === "PUT") return "CreateBucket";
  if (method === "DELETE") return "DeleteBucket";
  return null;
}
