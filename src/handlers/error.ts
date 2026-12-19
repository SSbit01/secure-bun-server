import { APP_RES_INIT_500 } from "#src/lib/response/app";

export default function handleError(error: Bun.ErrorLike): Response {
  console.error(error);
  return new Response(null, APP_RES_INIT_500);
}
