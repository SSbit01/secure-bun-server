import { bytesToBase64Length } from "#src/lib/base64";
import { regexBase64Url } from "#src/lib/regex";

export const DEFAULT_ID_LENGTH = 18;

/**
 * This implementation generates a cryptographically secure 144-bit length random value by default.
 *
 * - Unlike UUIDv7 or ULID, this ID is not time-based, mitigating risks of timing attacks and timestamp leakage.
 */
export function generateRandomId(length = DEFAULT_ID_LENGTH): Uint8Array<ArrayBuffer> {
  return crypto.getRandomValues(new Uint8Array(length));
}

export function isBase64UrlIdValid(id: string, length = bytesToBase64Length(DEFAULT_ID_LENGTH)): boolean {
  return id.length === length && regexBase64Url.test(id);
}
