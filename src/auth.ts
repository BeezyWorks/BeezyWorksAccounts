import { expo } from '@better-auth/expo'
import { mcp } from '@better-auth/mcp'
import { betterAuth } from 'better-auth'
import { bearer, jwt, oneTimeToken } from 'better-auth/plugins'
import { decodeJwt } from 'jose'
import { deleteUserData } from './data'
import { detachUserFeedback } from './feedback'
import { getAppleClientSecret, getAppleConfig, revokeAppleToken } from './apple'
import { resetMail, sendMail, verificationMail } from './email'
import { parseList, type Env } from './env'
import { displayNameOf } from './names'
import { redirectAllowed } from './redirects'

export const AUTH_BASE_PATH = '/api/auth'

/**
 * The resources (token audiences) this server issues OAuth tokens for: each app's remote MCP endpoint.
 * `MCP_RESOURCE` (Beitecha) is the one the plugin serves protected-resource metadata for; the rest are
 * extra entries in the plugin's `resources` list. Each resource's `allowedScopes` caps what a token for
 * that audience can carry, so a registered client never gets one app's write scope on another app's token.
 */
export const MCP_RESOURCE = 'https://beitecha.baderech.app/mcp'
export const TAVSHIL_RESOURCE = 'https://tavshil.baderech.app/mcp'
export const TIMERS_RESOURCE = 'https://timers.baderech.app/mcp'
export const MCP_RESOURCES = [
  { identifier: MCP_RESOURCE, name: 'Beitecha MCP', allowedScopes: ['openid', 'offline_access', 'beitecha:write'] },
  { identifier: TAVSHIL_RESOURCE, name: 'Tavshil MCP', allowedScopes: ['openid', 'offline_access', 'tavshil:write'] },
  { identifier: TIMERS_RESOURCE, name: 'All the Timers MCP', allowedScopes: ['openid', 'offline_access', 'timers:write'] },
]
/** Every scope a client may register for; the per-resource `allowedScopes` narrow it at token time. */
export const MCP_SCOPES = ['openid', 'offline_access', 'beitecha:write', 'tavshil:write', 'timers:write']
export const OAUTH_SIGN_IN_PAGE = '/oauth/sign-in'
export const OAUTH_CONSENT_PAGE = '/oauth/consent'

const str = (v: unknown) => (typeof v === 'string' && v.trim() ? v.trim() : undefined)

/** Never log tokens; rewrite Better Auth's verify link so it always lands on our page. */
function verificationLink(url: string, baseURL: string): string {
  const u = new URL(url)
  const cb = u.searchParams.get('callbackURL')
  if (!cb || cb === '/') u.searchParams.set('callbackURL', `${baseURL}/verified`)
  return u.toString()
}

/**
 * Build the auth instance for one request. Bindings only exist per request on
 * Workers, so this is called from the fetch handler (and is cheap).
 */
export async function createAuth(env: Env) {
  const baseURL = env.BETTER_AUTH_URL.replace(/\/$/, '')
  const apple = getAppleConfig(env)
  const appleSecret = apple ? await getAppleClientSecret(apple) : undefined
  const googleOn = Boolean(env.GOOGLE_CLIENT_ID && env.GOOGLE_CLIENT_SECRET)
  const cookieDomain = env.COOKIE_DOMAIN?.trim()

  const auth = betterAuth({
    appName: 'BeezyWorks Accounts',
    baseURL,
    basePath: AUTH_BASE_PATH,
    secret: env.BETTER_AUTH_SECRET,
    // D1 is supported natively: pass the binding directly.
    database: env.DB,
    trustedOrigins: [
      ...parseList(env.TRUSTED_ORIGINS),
      ...(apple ? ['https://appleid.apple.com'] : []), // Apple posts the callback (form_post)
    ],
    plugins: [
      expo(),
      bearer(),
      oneTimeToken({ expiresIn: 3 }),
      // OAuth server for the apps' MCP endpoints (Beitecha, Tavshil, All the Timers) (the mcp plugin is the OAuth provider; never add oauthProvider()).
      jwt(),
      mcp({
        loginPage: OAUTH_SIGN_IN_PAGE,
        consentPage: OAUTH_CONSENT_PAGE,
        resource: MCP_RESOURCE,
        // Seeded into the oauthResource table (existing tables; no migration). 'merge' so the scope caps are
        // applied to rows that already exist in production (Beitecha's was seeded without any).
        resources: MCP_RESOURCES,
        resourceSeedMode: 'merge',
        // Clients registered by chat apps may request any of the resources; each token is capped per resource.
        clientRegistrationDefaultResources: MCP_RESOURCES.map((r) => r.identifier),
        scopes: MCP_SCOPES,
        clientRegistrationDefaultScopes: MCP_SCOPES,
        // Chat apps (Claude.ai) register themselves. CIMD was ruled out: Workers can't pin a resolved IP.
        allowDynamicClientRegistration: true,
        allowUnauthenticatedClientRegistration: true,
        clientRegistrationDefaultApplicationType: 'infer',
        // Registration is allowlisted in index.ts; this keeps authorize requests to the same list.
        validateRedirectUri: (uri, _registered, defaultResult) => defaultResult && redirectAllowed(uri, env),
      }),
    ],

    emailAndPassword: {
      enabled: true,
      requireEmailVerification: true,
      minPasswordLength: 8,
      sendResetPassword: async ({ user, token }) => {
        // Always send people to the worker-hosted page, whatever redirectTo the app passed.
        const link = `${baseURL}/reset-password?token=${encodeURIComponent(token)}`
        await sendMail(env, resetMail(user.email, str(user.name), link))
      },
    },
    emailVerification: {
      sendOnSignUp: true,
      // Clicking the link signs the user in, so an app can pass a callbackURL
      // through /handoff and land back in the app already signed in.
      autoSignInAfterVerification: true,
      sendVerificationEmail: async ({ user, url }) => {
        await sendMail(env, verificationMail(user.email, str(user.name), verificationLink(url, baseURL)))
      },
    },

    socialProviders: {
      ...(googleOn
        ? {
            google: {
              clientId: env.GOOGLE_CLIENT_ID!,
              clientSecret: env.GOOGLE_CLIENT_SECRET!,
              mapProfileToUser: (p: { given_name?: string; family_name?: string }) => ({
                firstName: str(p.given_name),
                lastName: str(p.family_name),
              }),
            },
          }
        : {}),
      ...(apple
        ? {
            apple: {
              clientId: apple.clientId,
              clientSecret: appleSecret!,
              // Native expo-apple-authentication tokens carry the bundle id as `aud`.
              audience: apple.audiences,
              // Apple sends the name only on first consent (form_post `user` / native `idToken.user`).
              getUserInfo: async (token: {
                idToken?: string
                user?: { name?: { firstName?: string; lastName?: string } }
              }) => {
                if (!token.idToken) return null
                const profile = decodeJwt(token.idToken) as Record<string, any>
                const firstName = str(token.user?.name?.firstName)
                const lastName = str(token.user?.name?.lastName)
                const name = `${firstName ?? ''} ${lastName ?? ''}`.trim() || str(profile.name) || ''
                return {
                  user: {
                    name,
                    email: profile.email as string,
                    emailVerified: profile.email_verified === true || profile.email_verified === 'true',
                    firstName,
                    lastName,
                  },
                  data: { ...profile, name },
                } as any
              },
            },
          }
        : {}),
    },

    account: {
      accountLinking: { enabled: true, trustedProviders: ['google', 'apple'] },
    },

    user: {
      additionalFields: {
        firstName: { type: 'string', required: false, input: true },
        lastName: { type: 'string', required: false, input: true },
        displayName: { type: 'string', required: false, input: true },
      },
      deleteUser: {
        enabled: true,
        // The FK cascade should already do this; delete explicitly in case D1 does not enforce it.
        afterDelete: async (user) => {
          await deleteUserData(env, user.id)
          await detachUserFeedback(env, user.id)
          await notifyTavshil(env, user.id)
        },
        beforeDelete: async (user) => {
          if (!apple) return
          try {
            const rows = await env.DB.prepare(
              'SELECT accessToken, refreshToken FROM account WHERE userId = ? AND providerId = ?',
            )
              .bind(user.id, 'apple')
              .all<{ accessToken: string | null; refreshToken: string | null }>()
            for (const row of rows.results) {
              if (row.refreshToken) await revokeAppleToken(apple, row.refreshToken, 'refresh_token')
              else if (row.accessToken) await revokeAppleToken(apple, row.accessToken, 'access_token')
            }
          } catch (e) {
            console.error('[apple] revoke lookup failed', e instanceof Error ? e.message : e)
          }
        },
      },
    },

    databaseHooks: {
      user: {
        create: {
          before: async (user) => {
            const name = displayNameOf(user) || user.name
            return { data: { ...user, name: name || user.email.split('@')[0] } }
          },
        },
        update: {
          before: async (data, ctx) => {
            const touched = ['firstName', 'lastName', 'displayName'].some((k) => k in data)
            if (!touched) return
            const existing = (ctx?.context?.session?.user ?? {}) as Record<string, any>
            const merged = { ...existing, ...data }
            const name = displayNameOf(merged)
            return { data: name ? { ...data, name } : data }
          },
        },
      },
    },

    rateLimit: { enabled: true, storage: 'database' },

    advanced: {
      ...(cookieDomain ? { crossSubDomainCookies: { enabled: true, domain: cookieDomain } } : {}),
      // Cloudflare's client IP header, used for rate limiting.
      ipAddress: { ipAddressHeaders: ['cf-connecting-ip'] },
    },
  })
  return auth
}

/** Tells Tavshil to erase the user's data. Never blocks the deletion; the endpoint is idempotent, so a failure can be re-sent. */
async function notifyTavshil(env: Env, userId: string) {
  if (!env.TAVSHIL || !env.TAVSHIL_EVENTS_SECRET) return
  try {
    const res = await env.TAVSHIL.fetch('https://tavshil.baderech.app/internal/account-deleted', {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        authorization: `Bearer ${env.TAVSHIL_EVENTS_SECRET}`,
      },
      body: JSON.stringify({ userId }),
    })
    if (!res.ok) console.error('[tavshil] account-deleted notice failed', res.status)
  } catch (e) {
    console.error('[tavshil] account-deleted notice failed', e instanceof Error ? e.message : e)
  }
}
