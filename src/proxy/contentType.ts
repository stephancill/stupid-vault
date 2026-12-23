// How a request body is encoded by the caller and shown to the user.
export type BodyKind = "json" | "text" | "binary";

export function mediaType(contentType: string | undefined): string {
  return contentType?.split(";", 1)[0]?.trim().toLowerCase() ?? "";
}

export function bodyKind(contentType: string | undefined): BodyKind {
  const ct = mediaType(contentType);
  if (
    ct === "application/json" ||
    ct.endsWith("+json") ||
    ct === "application/x-amz-json-1.0" ||
    ct === "application/x-amz-json-1.1"
  ) {
    return "json";
  }
  if (
    ct.startsWith("text/") ||
    ct === "application/x-www-form-urlencoded" ||
    ct.endsWith("+xml") ||
    ct === "application/xml"
  ) {
    return "text";
  }
  return "binary";
}
