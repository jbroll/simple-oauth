import { appendFile } from "node:fs/promises";
import nodemailer from "nodemailer";
import type { Config } from "./config.ts";

export type Mailer = (to: string, subject: string, text: string) => Promise<void>;

export function createMailer(cfg: Config["mail"]): Mailer {
  if (cfg.transport === "file") {
    return (to, subject, text) =>
      appendFile(cfg.path, `To: ${to}\nSubject: ${subject}\n\n${text}\n\n---\n`);
  }
  const transport = nodemailer.createTransport({
    host: cfg.host,
    port: cfg.port,
    secure: cfg.secure,
    auth: cfg.user ? { user: cfg.user, pass: cfg.pass } : undefined,
  });
  return async (to, subject, text) => {
    await transport.sendMail({ from: cfg.from, to, subject, text });
  };
}
