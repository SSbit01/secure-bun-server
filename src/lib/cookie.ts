import { production } from "#src/config";
import { SESSION_MAX_AGE } from "#src/lib/session/custom";

/**
 * @see {@link https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/Cookies#cookie_prefixes|MDN}
 */
function getCookieName(name: string, prefix = production ? "__Host-Http-" : ""): string {
  return prefix + name
}

export const COOKIE_NAME_OTP = getCookieName("o");
export const COOKIE_NAME_SESSION = getCookieName("s");

export const COOKIE_OPTIONS_SESSION: Bun.CookieInit = Object.freeze({
  httpOnly: true,
  maxAge: SESSION_MAX_AGE,
  partitioned: false,
  path: "/",
  sameSite: "lax",
  secure: production
});
