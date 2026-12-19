import { APP_RES_INIT_200, APP_RES_INIT_DEFAULT_BAD } from "#src/lib/response/app";
import { getSession } from "#src/lib/session";

export default async function handleUserDelete(req: Bun.BunRequest): Promise<Response> {
  const session = await getSession(req.cookies);

  /**
   * `deleteAccount()` also removes the session cookie.
   */

  return new Response(null, session && (await session.deleteAccount()) ? APP_RES_INIT_200 : APP_RES_INIT_DEFAULT_BAD);
}
