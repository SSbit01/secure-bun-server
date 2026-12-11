export function encodeCredential(credential: string): string {
  return encodeURIComponent(credential);
}

export function decodeCredential(encodedCredential: string): string {
  return decodeURIComponent(encodedCredential).trim();
}
