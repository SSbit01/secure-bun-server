import receivesEmail from "#src/lib/email";

/**
 * @returns Whether the sending was successful or not. In case an internal error happened, just throw it.
 */
export default async function sendOtp(email: string, otp: string): Promise<boolean> {
  console.log(otp);

  const hostname = email.split("@")?.[1];

  if (!hostname || !(await receivesEmail(hostname))) {
    return false;
  }

  // TODO: Set logic to send the OTP code to the email address.

  return true;
}
