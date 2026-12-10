/**
 * This server generates Key Encryption Keys (KEKs) with their IDs, and it needs to store them somewhere.
 * This file defines functions for storing KEKs.
 *
 * Therefore, a simple in-memory KMS implementation has been defined using a JavaScript Map.
 *
 * - It is the cheapest and easiest implementation and works fine if the server is always on.
 * - This implementation does not persist KEKs, so all KEKs will be lost when the server restarts.
 * - In-memory implementations do not work well in distributed systems (e.g. multiple server instances behind a load balancer).
 * - In-memory implementations do not work well in serverless environments, because they are constantly closing and opening.
 * - Redis, DynamoDB or similar are the best alternatives.
 *
 * A custom key rotation implementation with envelope encryption with a specialized KMS is recommended.
 */

import { BASE64URL_OPTIONS, bytesToBase64Length } from "#src/lib/base64";
import { createKek, unwrapKey, WRAPPED_DEK_BYTES } from "#src/lib/crypto";
import { generateRandomId, isBase64UrlIdValid } from "#src/lib/id";

type KeyData = [expires: number, rotate: number, key: CryptoKey]

const EXPIRES = 0;
const ROTATE = 1;
const KEY = 2;

const ROTATE_TIME = 7776000000; // 90 days in miliseconds.

export const KEK_ID_BYTES = 12;
export const KEK_ID_LENGTH = bytesToBase64Length(KEK_ID_BYTES);
export const ENVELOPE_ENCRYPTION_WRAP_LENGTH = KEK_ID_LENGTH + bytesToBase64Length(WRAPPED_DEK_BYTES);
export const MAX_KMS_STORE_ATTEMPTS = 3;

/**
 * @param ageMsAfterRotation - In milliseconds.
 * @param name - Give it a name. Useful when displaying warnings.
 */
export default async function getKms(ageMsAfterRotation: number, name: string): Promise<KMS> {
  /**
   * Implement external key retrieval here and pass them in the `Map` storage.
   */

  return new KMS(ageMsAfterRotation, name, new Map());
}

class KMS {
  #ageMsAfterRotation;

  #name;

  /**
   * Remember that looping Maps and deleting the current entry is safe in JavaScript.
   */
  #storage;

  constructor(ageMsAfterRotation: number, name: string, storage: Map<string, KeyData>) {
    this.#ageMsAfterRotation = ageMsAfterRotation;
    this.#name = name;
    this.#storage = storage;
  }

  /**
   * Retrieves an encryption key by its ID.
   *
   * @async
   * @function getCurrentId
   * @return {Promise<string>} A promise that resolves to the `CurrentKey`.
   */
  async getCurrentId() {
    let currentKeyEntry: [string, KeyData] | undefined;

    const dateNow = Date.now();

    /**
     * Manually clean up expired keys, as this implementation cannot automatically delete them.
     */
    for (const keyEntry of this.#storage) {
      const expires = keyEntry[1][EXPIRES];
      if (expires <= dateNow) {
        this.#storage.delete(keyEntry[0]);
      } else if (!currentKeyEntry || expires < currentKeyEntry[1][EXPIRES]) {
        currentKeyEntry = keyEntry;
      }
    }

    if (!currentKeyEntry || currentKeyEntry[1][ROTATE] <= dateNow) {
      return await this.pushNewKey();
    }

    return currentKeyEntry[0];
  }

  /**
   * Retrieves an encryption key by its ID.
   */
  async get(keyId: string): Promise<CryptoKey | undefined> {
    if (!isBase64UrlIdValid(keyId, KEK_ID_LENGTH)) {
      return;
    }

    const keyData = this.#storage.get(keyId);

    if (!keyData) {
      return;
    }

    if (keyData[EXPIRES] <= Date.now()) {
      this.#storage.delete(keyId);
      return;
    }

    return keyData[KEY];
  }

  async getDek(keyId: string, wrappedDekString: string): Promise<CryptoKey | undefined> {
    const kek = await this.get(keyId);

    if (!kek) {
      return;
    }

    let wrappedDek: Uint8Array<ArrayBuffer>;

    try {
      wrappedDek = Uint8Array.fromBase64(wrappedDekString, BASE64URL_OPTIONS);
    } catch {
      return;
    }

    if (wrappedDek.length !== WRAPPED_DEK_BYTES) {
      return;
    }

    return await unwrapKey(wrappedDek, kek);
  }

  /**
   * Pushes a new encryption key to the KMS.
   */
  async pushNewKey(): Promise<string> {
    let newKeyId = "";

    let i = 0;

    do {
      newKeyId = generateRandomId(KEK_ID_BYTES).toBase64(BASE64URL_OPTIONS);
      i++;
    } while (!(await this.store(newKeyId, await createKek())) && i < MAX_KMS_STORE_ATTEMPTS);
    if (i >= MAX_KMS_STORE_ATTEMPTS) {
      throw new Error("Too many attempts to store a KEK in KMS: " + this.#name);
    }

    return newKeyId;
  }

  /**
   * Retrieves an encryption key by its ID.
   */
  async rotate(keyId: string): Promise<string> {
    let newKeyId = "";

    if (keyId === (await this.getCurrentId())) {
      const prefix = this.#name + "/" + keyId + ": ";
      console.warn(prefix + "An emergency rotation of the current KEK has been initiated.");
      newKeyId = await this.pushNewKey();
      console.log(prefix + "KEK rotation completed.");
    }

    /**
     * Get or generate the key first to ensure that when the `keyId` is deleted, there is at least one key in the KMS.
     */
    this.#storage.delete(keyId);

    return newKeyId;
  }

  /**
   * Stores an encryption key with the given ID and expiration time.
   *
   * If the key could not be saved due to a technical error, an error should be thrown.
   */
  async store(keyId: string, key: CryptoKey): Promise<boolean> {
    const dateNow = Date.now();

    /**
     * New keys should not have the same ID as existing ones (including expired ones).
     */
    if (this.#storage.has(keyId)) {
      return false;
    }

    /**
     * Manually clean up expired keys, as this implementation cannot automatically delete them.
     */
    for (const [currentKeyId, [currentExpires]] of this.#storage) {
      if (currentExpires <= dateNow) {
        this.#storage.delete(currentKeyId);
      }
    }

    const rotate = dateNow + ROTATE_TIME;

    this.#storage.set(keyId, [rotate + this.#ageMsAfterRotation, rotate, key]);

    return true;
  }
}
