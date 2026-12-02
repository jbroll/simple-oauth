import type { EmailSignInProvider, Handler } from "./email-sign-in.js";

export type AccountRef = { userId: string; providerId: string };

export type AccountHookContext = {
  context: {
    internalAdapter: {
      findUserById(userId: string): Promise<{ id: string; emailVerified: boolean } | null>;
      findAccounts(userId: string): Promise<{ id: string; providerId: string }[]>;
      updateUser(userId: string, data: { emailVerified: true }): Promise<unknown>;
      deleteAccount(accountId: string): Promise<unknown>;
      listSessions(userId: string): Promise<{ token: string }[]>;
      deleteSessions(tokens: string[]): Promise<unknown>;
    };
    newSession?: { session: { token: string } } | null;
  };
} | null;

export function emailSignInAuthOptions<Plugin>(options: {
  genericOAuth: (options: { config: EmailSignInProvider[] }) => Plugin;
  issuer: string;
  clientName: string;
  isAllowed: (email: string) => boolean | Promise<boolean>;
  baseURL: string;
}): {
  plugin: Plugin;
  account: {
    accountLinking: { enabled: true; trustedProviders: ["auth-rkroll"]; requireLocalEmailVerified: false };
  };
  onAccountCreating(account: AccountRef, ctx: AccountHookContext): Promise<false | undefined>;
  onAccountCreated(account: AccountRef, ctx: AccountHookContext): Promise<void>;
  handle: Handler;
};
