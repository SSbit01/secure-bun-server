import { isValid as isEmailValid } from "mailchecker";
import normalizeEmail from "validator/es/lib/normalizeEmail";
import generateOtpCreationResponse from "#src/lib/otp/response/create";
import { APP_RES_INIT_DEFAULT_BAD } from "#src/lib/response/app";

export default async function handleOtpEnterCreation(req: Bun.BunRequest): Promise<Response> {
  const email = (await req.text()).trim();

  if (!isEmailValid(email)) {
    return new Response(null, APP_RES_INIT_DEFAULT_BAD);
  }

  const normalizedEmail = normalizeEmail(email);

  if (!normalizedEmail) {
    return new Response(null, APP_RES_INIT_DEFAULT_BAD);
  }

  return await generateOtpCreationResponse(req.cookies, normalizedEmail);
}
