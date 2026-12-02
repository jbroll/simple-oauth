import { emailSignIn, PROVIDER_ID } from "./email-sign-in.js";

export function emailSignInAuthOptions({ genericOAuth, issuer, clientName, isAllowed, baseURL }) {
  const origin = new URL(baseURL).origin;
  const { provider, handle } = emailSignIn({
    issuer,
    origin,
    clientName,
    redirectUri: `${origin}/api/auth/oauth2/callback/${PROVIDER_ID}`,
    isAllowed,
  });
  // better-auth marks the user verified right after linking and, on an HTTP request, runs the
  // after hook only once the request is done, so the before hook records who was unverified.
  // Keyed on the hook context (one per request, shared by both hooks) so a link whose insert
  // failed leaves nothing behind for a later request.
  const unverified = new WeakMap();

  return {
    plugin: genericOAuth({ config: [provider] }),
    account: {
      accountLinking: {
        enabled: true,
        trustedProviders: [PROVIDER_ID],
        requireLocalEmailVerified: false,
      },
    },
    onAccountCreating: async (account, ctx) => {
      if (account.providerId === "credential" || !ctx) return;
      const adapter = ctx.context.internalAdapter;
      const user = await adapter.findUserById(account.userId);
      if (!user || user.emailVerified) return;
      if (account.providerId === PROVIDER_ID) {
        unverified.set(ctx, (unverified.get(ctx) ?? new Set()).add(user.id));
        return;
      }
      // requireLocalEmailVerified is global; keep its refusal for every other provider. A user with
      // no account yet is a new signup, not a link.
      if ((await adapter.findAccounts(user.id)).length > 0) return false;
    },
    // The password and sessions on an unverified user predate proof that the mailbox is theirs.
    onAccountCreated: async (account, ctx) => {
      if (account.providerId !== PROVIDER_ID || !ctx) return;
      if (!unverified.get(ctx)?.delete(account.userId)) return;
      const adapter = ctx.context.internalAdapter;
      await adapter.updateUser(account.userId, { emailVerified: true });
      for (const a of await adapter.findAccounts(account.userId)) {
        if (a.providerId === "credential") await adapter.deleteAccount(a.id);
      }
      const keep = ctx.context.newSession?.session.token;
      const stale = (await adapter.listSessions(account.userId)).filter((s) => s.token !== keep);
      if (stale.length > 0) await adapter.deleteSessions(stale.map((s) => s.token));
    },
    handle,
  };
}
