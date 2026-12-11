/**
 * Create responses with the app headers.
 */

import APP_RES_HEADERS from "#src/lib/response/headers/app";

export const APP_RES_INIT_200: Readonly<ResponseInit> = Object.freeze({
  headers: APP_RES_HEADERS
});

export const APP_RES_INIT_204: Readonly<ResponseInit> = Object.freeze({
  headers: APP_RES_HEADERS,
  status: 204
});

export const APP_RES_INIT_403: Readonly<ResponseInit> = Object.freeze({
  headers: APP_RES_HEADERS,
  status: 403
});

export const APP_RES_INIT_404: Readonly<ResponseInit> = Object.freeze({
  headers: APP_RES_HEADERS,
  status: 404
});

export const APP_RES_INIT_409: Readonly<ResponseInit> = Object.freeze({
  headers: APP_RES_HEADERS,
  status: 409
});

export const APP_RES_INIT_500: Readonly<ResponseInit> = Object.freeze({
  headers: APP_RES_HEADERS,
  status: 500
});

/**
 * 404
 */
export const APP_RES_INIT_DEFAULT_BAD = APP_RES_INIT_404;
