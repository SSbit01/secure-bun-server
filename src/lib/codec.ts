export const textDecoder = new TextDecoder();
export const textEncoder = new TextEncoder();

export function compressNumber(num: bigint | number): string {
  return num.toString(36);
}

export function decompressNumber(compressedNumber: string): number {
  return parseInt(compressedNumber, 36);
}
