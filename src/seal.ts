import { createCipheriv, createDecipheriv, createHmac, hkdfSync, randomBytes } from "node:crypto";

const sealKey = (secret: string, label: string) =>
  Buffer.from(hkdfSync("sha256", secret, "simple-oauth seal v1", label, 32));

// Output is nonce || ciphertext || tag.
export function seal(secret: string, label: string, email: string): Buffer {
  const nonce = randomBytes(12);
  const cipher = createCipheriv("aes-256-gcm", sealKey(secret, label), nonce).setAAD(Buffer.from(label));
  return Buffer.concat([nonce, cipher.update(email, "utf8"), cipher.final(), cipher.getAuthTag()]);
}

export function openSeal(secret: string, label: string, blob: Uint8Array | null | undefined): string | null {
  if (!blob || blob.length < 28) return null;
  const b = Buffer.from(blob);
  try {
    const d = createDecipheriv("aes-256-gcm", sealKey(secret, label), b.subarray(0, 12))
      .setAAD(Buffer.from(label))
      .setAuthTag(b.subarray(-16));
    return Buffer.concat([d.update(b.subarray(12, -16)), d.final()]).toString("utf8");
  } catch {
    return null;
  }
}

const hmac = (key: Buffer, data: string) => createHmac("sha256", key).update(data).digest("hex");

export const userHash = (storeSecret: Buffer, email: string): string => hmac(storeSecret, `user\n${email}`);

export const consentHash = (storeSecret: Buffer, email: string, clientId: string, resource: string): string =>
  hmac(storeSecret, `consent\n${email}\n${clientId}\n${resource}`);
