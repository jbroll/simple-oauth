import { cleanup, cleanupTick } from "./cleanup.ts";
import { loadConfig } from "./config.ts";
import { now } from "./crypto.ts";
import { openDb } from "./db.ts";
import { activeKey } from "./keys.ts";
import { createMailer } from "./mail.ts";
import { createServer } from "./server.ts";
import { createUserCheck } from "./usercheck.ts";

const cfg = loadConfig(process.argv[2]);
const db = openDb(cfg.dbPath, cfg.storeSecret);
activeKey(db);
cleanup(db, now());
setInterval(() => cleanupTick(db, now(), console.error), 3600_000).unref();
createServer(cfg, db, createMailer(cfg.mail), createUserCheck(db, cfg.issuer)).listen(cfg.port, cfg.host, () => {
  console.log(`simple-oauth listening on ${cfg.host}:${cfg.port}, issuer ${cfg.issuer}`);
});
