import { APP_RES_INIT_DEFAULT_BAD } from "#src/lib/response/app";

export default function handleFetch(req: Bun.BunRequest): Response {
  console.log(req);
  return new Response(null, APP_RES_INIT_DEFAULT_BAD);
}
