import otpAttributes from "#shared/otp.json";
import { production } from "#src/config";
import { COOKIE_NAME_OTP } from "#src/lib/cookie";
import { decryptTextSymmetrically } from "#src/lib/crypto";
import { ATTEMPTS, OTP, OTP_BLOCK, RESEND_BLOCK } from "#src/lib/otp/codec/token";
import type { OtpToken } from "#src/lib/otp/codec/token";

const regexOtp = new RegExp(otpAttributes.regex);

export const OTP_TOKEN_SEPARATOR = ",";

export function blockOtpToken(otpToken: OtpToken) {
  /**
   * Do not use `delete` because it can break engine optimizations.
   */
  otpToken[OTP] = undefined;
  otpToken[ATTEMPTS] = undefined;
  otpToken[RESEND_BLOCK] = undefined;
  otpToken[OTP_BLOCK] = undefined;
}

export async function getOtpTokenList(key: CryptoKey, ciphertext: string, additionalData: BufferSource): Promise<string[] | undefined> {
  try {
    return (await decryptTextSymmetrically(key, ciphertext, additionalData)).split(OTP_TOKEN_SEPARATOR);
  } catch {
    // It simply returns `undefined`.
  }
}

export function isOtpValid(otp: string): boolean {
  return otp.length === otpAttributes.length && regexOtp.test(otp);
}

export function setOtpCookie(cookies: Bun.CookieMap, otpData: string, expires: Bun.CookieInit["expires"]) {
  cookies.set(COOKIE_NAME_OTP, otpData, {
    expires,
    httpOnly: true,
    partitioned: false,
    path: "/",
    sameSite: "strict",
    secure: production
  });
}
