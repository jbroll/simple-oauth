import { loadConfig } from "./config.ts";
import { openDb } from "./db.ts";
import { activeKey } from "./keys.ts";
import { createMailer } from "./mail.ts";
import { createServer } from "./server.ts";

const cfg = loadConfig();
const db = openDb(cfg.dbPath);
activeKey(db);
createServer(cfg, db, createMailer(cfg.mail)).listen(cfg.port, cfg.host, () => {
  console.log(`simple-oauth listening on ${cfg.host}:${cfg.port}, issuer ${cfg.issuer}`);
});
