const esc = (s: string): string => s.replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);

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
    `<label>Email address <input type="email" name="email" required autofocus></label><button>Send code</button>`));

export const codePage = (csrf: string, authz: string, error?: string): string =>
  page("Enter your code", errorLine(error) +
    "<p>If that address may sign in, a 6-digit code is on its way. It expires in 10 minutes.</p>" +
    form("/login/code", csrf, authz,
      `<label>Code <input name="code" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9]{6}" required autofocus></label>` +
      `<button>Sign in</button>`));

export const consentPage = (csrf: string, authz: string, p: {
  clientName: string; clientHost: string; resource: string; email: string; redirectHost: string;
}): string =>
  page("Allow access?",
    `<p>${esc(p.clientName)} (${esc(p.clientHost)}) wants to access ${esc(p.resource)} as ${esc(p.email)}. ` +
    `It will return to ${esc(p.redirectHost)}.</p>` +
    form("/consent", csrf, authz,
      `<button name="decision" value="approve">Approve</button> <button name="decision" value="deny">Deny</button>`));
