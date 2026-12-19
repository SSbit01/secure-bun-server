import { COOKIE_NAME_SESSION } from "#src/lib/cookie";
import { APP_RES_INIT_204 } from "#src/lib/response/app";

export default async function handleUserLogout({ cookies }: Bun.BunRequest): Promise<Response> {
  cookies.delete(COOKIE_NAME_SESSION);

  return new Response(null, APP_RES_INIT_204);
}
