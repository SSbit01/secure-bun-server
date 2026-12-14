import { BASE64URL_OPTIONS } from "#src/lib/base64";
import { compressNumber, decompressNumber } from "#src/lib/codec";
import { SESSION_MAX_AGE_MS } from "#src/lib/computed";
import { COOKIE_NAME_SESSION, COOKIE_OPTIONS_SESSION } from "#src/lib/cookie";
import { createDek, createKek, decryptTextSymmetrically, encryptTextSymmetrically, wrapKey } from "#src/lib/crypto";
import { generateRandomId, isBase64UrlIdValid } from "#src/lib/id";
import { ENVELOPE_ENCRYPTION_WRAP_LENGTH, KEK_ID_BYTES, KEK_ID_LENGTH, MAX_KMS_STORE_ATTEMPTS } from "#src/lib/kms";
import kmsSession from "#src/lib/session/kms";
import sql from "#src/lib/sql";

const TOKEN_SEPARATOR = ",";

export async function getSession(cookies: Bun.CookieMap): Promise<Session | undefined> {
  const sessionData = cookies.get(COOKIE_NAME_SESSION);

  if (!sessionData) {
    return;
  }

  const envelope = sessionData.substring(0, ENVELOPE_ENCRYPTION_WRAP_LENGTH);

  const kekId = envelope.substring(0, KEK_ID_LENGTH);

  const dek = await kmsSession.getDek(kekId, envelope.substring(KEK_ID_LENGTH));

  if (!dek) {
    cookies.delete(COOKIE_NAME_SESSION);
    return;
  }

  let sessionInfo: string[];

  try {
    /**
     * All dates are compressed.
     * [sessionId: string, dekRotationDateMs: string, lastValidAccessDateMs: string]
     */
    sessionInfo = (
      await decryptTextSymmetrically(
        dek,
        sessionData.substring(ENVELOPE_ENCRYPTION_WRAP_LENGTH),
        Uint8Array.fromBase64(kekId, BASE64URL_OPTIONS)
      )
    ).split(TOKEN_SEPARATOR);
  } catch {
    cookies.delete(COOKIE_NAME_SESSION);
    return;
  }

  const idString = isBase64UrlIdValid(sessionInfo[0] || "") && sessionInfo[0];
  const dekRotationDateMs = decompressNumber(sessionInfo[1] || "");
  const lastValidAccessDateMs = decompressNumber(sessionInfo[2] || "");

  const dateNow = Date.now();

  if (
    sessionInfo.length !== 3 ||
    !idString ||
    !dekRotationDateMs ||
    dekRotationDateMs - dateNow > SESSION_MAX_AGE_MS ||
    !lastValidAccessDateMs ||
    lastValidAccessDateMs > dekRotationDateMs ||
    lastValidAccessDateMs > dateNow
  ) {
    cookies.delete(COOKIE_NAME_SESSION);

    /**
     * Rotate the KEK.
     */
    try {
      await kmsSession.rotate(kekId);
    } catch {
      console.error("Key rotation failed:", kekId);
    }

    if (idString) {
      await sql.begin(async tx => {
        const { affectedRows } =
          await tx<[]>`UPDATE users SET session_id=RANDOM_BYTES(18) WHERE session_id=${Uint8Array.fromBase64(idString, BASE64URL_OPTIONS)}`;

        if (affectedRows > 1) {
          throw new Error(
            `While trying to rotate a compromised session_id (${idString}), ${affectedRows} users were affected. That should not happen.`
          );
        }

        console.log(affectedRows > 0 ? "Compromised session_id successfully rotated." : "Compromised session_id does not exist.");
      });
    }

    return;
  }

  if (Date.now() - lastValidAccessDateMs >= SESSION_MAX_AGE_MS) {
    cookies.delete(COOKIE_NAME_SESSION);
    return;
  }

  return new Session(cookies, idString, dek, dekRotationDateMs, envelope);
}

export default class Session {
  #cookies;
  #dek;
  #dekRotationDateMs;
  #envelope;
  #id;
  #idString;

  constructor(cookies: Bun.CookieMap, idString: string, dek?: CryptoKey, dekRotationDateMs?: number, envelope = "") {
    this.#cookies = cookies;
    this.#dek = dek;
    this.#dekRotationDateMs = dekRotationDateMs;
    this.#envelope = envelope;
    this.#id = Uint8Array.fromBase64(idString, BASE64URL_OPTIONS);
    this.#idString = idString;
  }

  deleteCookie() {
    this.#cookies.delete(COOKIE_NAME_SESSION);
  }

  async deleteAccount(): Promise<boolean> {
    const result = (await sql<[]>`DELETE FROM users WHERE session_id=${this.#id}`).affectedRows > 0;

    /**
     * Delete the cookie only after deleting the user in the database, as it may throw an error.
     */
    this.deleteCookie();

    return result;
  }

  async deleteEmailBackup(): Promise<boolean> {
    return (
      (
        await sql<[]>`DELETE e,ue FROM emails e
INNER JOIN user_emails ue ON e.id=ue.email_id
INNER JOIN users u ON ue.user_id=u.id
WHERE
ue.is_backup=1 AND
u.session_id=${this.#id}`
      ).affectedRows > 0
    );
  }

  async getUserData() {
    interface UserData {
      display_name: string | null
      email: string | null
      email2: string | null
    }

    const [data] = await sql<[UserData?]>`SELECT
u.display_name,ANY_VALUE(CASE WHEN ue.is_backup=FALSE THEN e.email END)
AS email,ANY_VALUE(CASE WHEN ue.is_backup=TRUE THEN e.email END)
AS email2
FROM users u
INNER JOIN user_emails ue ON u.id=ue.user_id
INNER JOIN emails e ON ue.email_id=e.id
WHERE u.session_id=${this.#id}
GROUP BY u.id`;

    if (!data) {
      return;
    }

    const formattedData: {
      display_name?: string
      email?: string
      email2?: string
    } = {}

    for (const key in data) {
      if (Object.hasOwn(data, key)) {
        const value = data[key as keyof UserData];

        if (value) {
          formattedData[key as keyof UserData] = value;
        }
      }
    }

    return formattedData;
  }

  async getUserId() {
    return (await sql<[{ id: bigint | number }?]>`SELECT id FROM users WHERE session_id=${this.#id}`)[0]?.id;
  }

  async isEmailTaken(email: string) {
    const [result] = await sql<[{ r: boolean }?]>`SELECT
EXISTS(SELECT 1 FROM emails e INNER JOIN user_emails ue ON e.id=ue.email_id WHERE e.email=${email}) AS r
FROM users
WHERE session_id=${this.#id}`;

    if (!result) {
      return;
    }

    return Boolean(result.r);
  }

  async save() {
    let additionalData: Uint8Array<ArrayBuffer>;

    let kekId = await kmsSession.getCurrentId();

    if (this.#dek && this.#dekRotationDateMs && this.#dekRotationDateMs >= Date.now() && this.#envelope.startsWith(kekId)) {
      additionalData = Uint8Array.fromBase64(kekId, BASE64URL_OPTIONS);
    } else {
      let kek = await kmsSession.get(kekId);

      if (kek) {
        additionalData = Uint8Array.fromBase64(kekId, BASE64URL_OPTIONS);
      } else {
        let i = 0;

        do {
          additionalData = generateRandomId(KEK_ID_BYTES);
          kekId = additionalData.toBase64(BASE64URL_OPTIONS);
          kek = await createKek();
          i++;
        } while (!(await kmsSession.store(kekId, kek)) && i < MAX_KMS_STORE_ATTEMPTS);

        if (i >= MAX_KMS_STORE_ATTEMPTS) {
          throw new Error("Too many attempts to store a KEK in KMS: SESSION");
        }
      }

      this.#dek = await createDek();
      this.#envelope = kekId + new Uint8Array(await wrapKey(this.#dek, kek)).toBase64(BASE64URL_OPTIONS);
      this.#dekRotationDateMs = Date.now() + 86400000; // Rotate DEK after one day.
    }

    this.#cookies.set(
      COOKIE_NAME_SESSION,
      this.#envelope +
      (await encryptTextSymmetrically(
        this.#dek,
        this.#idString + TOKEN_SEPARATOR + compressNumber(this.#dekRotationDateMs) + TOKEN_SEPARATOR + compressNumber(Date.now()),
        additionalData
      )),
      COOKIE_OPTIONS_SESSION
    );
  }

  async swapEmails(): Promise<boolean> {
    /**
     * Checks if backup email is set too.
     */

    const { affectedRows } = await sql<[]>`UPDATE user_emails ue
INNER JOIN users u ON u.id=ue.user_id
SET ue.is_backup=!ue.is_backup
WHERE
u.session_id=${this.#id} AND
EXISTS(SELECT 1 FROM user_emails ue2 WHERE ue2.user_id=u.id AND ue2.is_backup=TRUE)`;

    return affectedRows > 0;
  }

  async updateDisplayName(newDisplayName: string | null = null): Promise<boolean> {
    interface User {
      id: bigint | number
      display_name: string | null
    }

    const [user] = await sql<[User?]>`SELECT id,display_name FROM users WHERE session_id=${this.#id}`;

    if (!user) {
      return false;
    }

    newDisplayName ||= null;

    if (user.display_name !== newDisplayName) {
      return (await sql<[]>`UPDATE users SET display_name=${newDisplayName} WHERE id=${user.id}`).affectedRows > 0;
    }

    return true;
  }

  async updateEmail(newEmail: string, backup = false): Promise<boolean> {
    /**
     * Old email address will be deleted by the `delete_expired_rows` scheduler, see `setup.sql`.
     */

    interface Data {
      id: bigint | number
      email_id: bigint | number | null
      owned: boolean
      is_backup: boolean | null
    }

    const [data] = await sql<[Data?]>`SELECT u.id,ue.is_backup,e.id AS email_id,ue.user_id=u.id AS owned
FROM users u
LEFT JOIN emails e ON e.email=${newEmail}
LEFT JOIN user_emails ue ON e.id=ue.email_id
WHERE u.session_id=${this.#id}`;

    if (!data || data.owned === false) {
      return false;
    }

    if (
      data.owned &&
      (data.is_backup === backup || (await sql<[]>`UPDATE user_emails SET is_backup=!is_backup WHERE user_id=${data.id}`).affectedRows > 0)
    ) {
      return true;
    }

    let emailId = (await sql<[]>`INSERT INTO emails (email) VALUES (${newEmail})`).lastInsertRowid;

    if (emailId == null) {
      throw new Error("The email address was not saved in the database while trying to update an existing one: " + newEmail);
    }

    if (typeof emailId === "string") {
      emailId = BigInt(emailId);
    }

    interface UserEmail {
      id: bigint | number
      email_id: bigint | number
    }

    const [currentUserEmail] = await sql<[UserEmail?]>`SELECT id,email_id FROM user_emails WHERE user_id=${data.id} AND is_backup=${backup}`;

    if (currentUserEmail) {
      /**
       * In case that multiple concurrent requests from the same user try to set the same email,
       * `currentUserEmail.email_id` might have changed.
       */
      if (emailId === currentUserEmail.email_id) {
        return true;
      }

      return (await sql<[]>`UPDATE user_emails SET email_id=${emailId} WHERE id=${currentUserEmail.id}`).affectedRows > 0;
    }

    return (
      (await sql<[]>`INSERT INTO user_emails (is_backup,email_id,user_id) VALUES (${backup},${data.email_id},${data.id})`).affectedRows > 0
    );
  }

  async updateSessionIdFast(): Promise<boolean> {
    return (await sql<[]>`UPDATE users SET session_id=RANDOM_BYTES(18) WHERE session_id=${this.#id}`).affectedRows > 0;
  }
}
