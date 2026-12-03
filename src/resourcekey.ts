import {
  createCipheriv,
  createHash,
  createPrivateKey,
  createPublicKey,
  diffieHellman,
  generateKeyPairSync,
  hkdfSync,
  randomBytes,
} from "node:crypto";
import type { Jwk } from "./keys.ts";

export const deriveResourceKey = (secret: Buffer, aud: string, sub: string): Buffer =>
  Buffer.from(hkdfSync("sha256", secret, "simple-oauth resource key v1", `${aud}\n${sub}`, 32));

const u32 = (n: number) => {
  const b = Buffer.alloc(4);
  b.writeUInt32BE(n);
  return b;
};

// RFC 7518 §4.6.2 Concat KDF for ECDH-ES direct with A256GCM, empty apu and apv.
const concatKdf = (z: Buffer) =>
  createHash("sha256")
    .update(Buffer.concat([u32(1), z, u32(7), Buffer.from("A256GCM"), u32(0), u32(0), u32(256)]))
    .digest();

// `test` pins the ephemeral key and IV so the interop vector is reproducible.
export function wrapResourceKey(
  key: Buffer,
  publicJwk: Jwk,
  test?: { ephemeralPrivateJwk: object; iv: Buffer },
): string {
  const ephemeral = test
    ? createPrivateKey({ key: test.ephemeralPrivateJwk as Jwk, format: "jwk" })
    : generateKeyPairSync("x25519").privateKey;
  const { x } = createPublicKey(ephemeral).export({ format: "jwk" });
  const header = { alg: "ECDH-ES", enc: "A256GCM", kid: publicJwk.kid, epk: { kty: "OKP", crv: "X25519", x } };
  const h = Buffer.from(JSON.stringify(header)).toString("base64url");
  const z = diffieHellman({ privateKey: ephemeral, publicKey: createPublicKey({ key: publicJwk, format: "jwk" }) });
  const iv = test?.iv ?? randomBytes(12);
  const cipher = createCipheriv("aes-256-gcm", concatKdf(z), iv).setAAD(Buffer.from(h));
  const ciphertext = Buffer.concat([cipher.update(key), cipher.final()]);
  return `${h}..${[iv, ciphertext, cipher.getAuthTag()].map((p) => p.toString("base64url")).join(".")}`;
}
