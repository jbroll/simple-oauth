import { MAX_CLIENT_NAME } from "./clients.ts";
import type { LinkView } from "./emaillogin.ts";

const esc = (s: string): string => s.replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
// Names registered before the cap may be longer.
const name = (s: string): string => s.slice(0, MAX_CLIENT_NAME);

const page = (title: string, body: string): string => `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>${esc(title)}</title>
<style>body{font:16px/1.5 system-ui,sans-serif;max-width:28rem;margin:3rem auto;padding:0 1rem}
input,button{font:inherit;padding:.4rem .6rem;margin:.25rem 0}input{width:100%;box-sizing:border-box}.error{color:#b00}</style>
</head><body><h1>${esc(title)}</h1>
${body}
</body></html>`;

const form = (action: string, csrf: string, authz: string, fields: string): string =>
  `<form method="post" action="${action}"><input type="hidden" name="csrf" value="${esc(csrf)}">` +
  `<input type="hidden" name="authz" value="${esc(authz)}">${fields}</form>`;

const errorLine = (error?: string) => (error ? `<p class="error">${esc(error)}</p>` : "");

export const errorPage = (message: string): string => page("Sign-in error", `<p>${esc(message)}</p>`);

export const emailPage = (csrf: string, authz: string): string =>
  page("Sign in", form("/login/email", csrf, authz,
    `<label>Email address <input type="email" name="email" required autofocus></label><button>Send sign-in email</button>`));

// /login.js long-polls and submits the /login/complete form on approval; without scripts, Continue does the same.
export const waitPage = (csrf: string, authz: string, error?: string): string =>
  page("Check your email", errorLine(error) +
    "<p>If that address may sign in, an email with a sign-in link and a 6-digit code is on its way. Both expire in 10 minutes.</p>" +
    "<p>Open the link on any device and this window continues on its own. Or enter the code here.</p>" +
    `<p id="wait-status" class="error" hidden></p>` +
    form("/login/code", csrf, authz,
      `<label>Code <input name="code" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9]{6}" required></label>` +
      `<button>Sign in with code</button>`) +
    "<p>Approved the link on another device and this window did not move on?</p>" +
    form("/login/complete", csrf, authz, "<button>Continue</button>") +
    `<script src="/login.js" defer></script>`);

const ago = (seconds: number): string => {
  const m = Math.floor(seconds / 60);
  return m < 1 ? "less than a minute ago" : m === 1 ? "1 minute ago" : `${m} minutes ago`;
};

export const linkPage = (token: string, p: LinkView): string =>
  page("Sign in?",
    `<p>Sign in as ${esc(p.email)} to ${esc(p.resource)}?</p>` +
    `<p>Requested ${ago(p.ageSeconds)} from ${esc(p.ip)}.</p>` +
    `<p>Reported by the browser that asked: app ${esc(name(p.clientName))} (${esc(p.clientHost)}), ` +
    `browser ${esc(p.userAgent || "unknown")}.</p>` +
    "<p>Sign in only if you started this yourself.</p>" +
    `<form method="post" action="/login/link"><input type="hidden" name="t" value="${esc(token)}"><button>Sign in</button></form>`);

export const linkDonePage = (): string =>
  page("Signed in", "<p>Signed in. Go back to the window where you started.</p>");

export const linkGonePage = (): string =>
  page("Link no longer valid", "<p>This sign-in link is no longer valid. Start again from the application.</p>");

export const consentPage = (csrf: string, authz: string, p: {
  clientName: string; clientHost: string; resource: string; email: string; redirectHost: string;
}): string =>
  page("Allow access?",
    `<p>${esc(name(p.clientName))} (${esc(p.clientHost)}) wants to access ${esc(p.resource)} as ${esc(p.email)}. ` +
    `It will return to ${esc(p.redirectHost)}.</p>` +
    form("/consent", csrf, authz,
      `<button name="decision" value="approve">Approve</button> <button name="decision" value="deny">Deny</button>`));
