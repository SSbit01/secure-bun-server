/**
 * `Strict-Transport-Security` HSTS should be handled in the CDN or reverse proxy.
 */

const APP_RES_HEADERS: HeadersInit | undefined = process.env.APP_ORIGIN
  ? Object.freeze({
    "Access-Control-Allow-Credentials": "true",
    // CORS
    "Access-Control-Allow-Origin": process.env.APP_ORIGIN
  })
  : undefined;

export default APP_RES_HEADERS;
