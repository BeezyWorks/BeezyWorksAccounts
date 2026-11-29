import { createAuth } from './auth'
import type { Env } from './env'

export const FEEDBACK_BASE_PATH = '/api/feedback'
export const MAX_FEEDBACK_BYTES = 32 * 1024
export const MAX_CONTEXT_BYTES = 16 * 1024
export const MAX_MESSAGE_CHARS = 5000
/** Reports one client IP may send per hour. */
export const FEEDBACK_HOURLY_LIMIT = 20
export const FEEDBACK_STATUSES = ['open', 'triaged', 'resolved', 'wontfix'] as const
type Status = (typeof FEEDBACK_STATUSES)[number]

const APP_RE = /^[a-z][a-z0-9._-]{0,63}$/
const KIND_RE = /^[a-z][a-z0-9_-]{0,31}$/
const ID_RE = /^[A-Za-z0-9_-]{8,64}$/
const HOUR = 60 * 60 * 1000

const fail = (status: number, error: string) => Response.json({ error }, { status, headers: { 'cache-control': 'no-store' } })
const json = (body: unknown, status = 200) => Response.json(body, { status, headers: { 'cache-control': 'no-store' } })

const enc = new TextEncoder()
const hex = (buf: ArrayBuffer) => [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, '0')).join('')
const sha256 = async (s: string) => crypto.subtle.digest('SHA-256', enc.encode(s))

/** Constant-time check of the admin bearer (both sides hashed first so lengths match). */
async function isAdmin(request: Request, env: Env): Promise<boolean> {
  const expected = env.FEEDBACK_ADMIN_TOKEN
  if (!expected) return false
  const header = request.headers.get('authorization') ?? ''
  const given = header.startsWith('Bearer ') ? header.slice(7) : ''
  if (!given) return false
  const [a, b] = await Promise.all([sha256(given), sha256(expected)])
  return crypto.subtle.timingSafeEqual(a, b)
}

const optString = (v: unknown, max: number): string | null | false => {
  if (v === undefined || v === null || v === '') return null
  if (typeof v !== 'string' || v.length > max) return false
  return v.trim() || null
}

interface Row {
  id: string
  app: string
  kind: string
  message: string
  context: string | null
  contact: string | null
  user_id: string | null
  app_version: string | null
  platform: string | null
  locale: string | null
  status: Status
  resolution: string | null
  created_at: number
  updated_at: number
}

const COLUMNS =
  'id, app, kind, message, context, contact, user_id, app_version, platform, locale, status, resolution, created_at, updated_at'

const toItem = (r: Row) => ({
  id: r.id,
  app: r.app,
  kind: r.kind,
  message: r.message,
  context: r.context ? JSON.parse(r.context) : null,
  contact: r.contact,
  userId: r.user_id,
  appVersion: r.app_version,
  platform: r.platform,
  locale: r.locale,
  status: r.status,
  resolution: r.resolution,
  createdAt: r.created_at,
  updatedAt: r.updated_at,
})

/** On account deletion: keep the report, drop who sent it. */
export async function detachUserFeedback(env: Env, userId: string) {
  await env.DB.prepare('UPDATE feedback SET user_id = NULL, contact = NULL WHERE user_id = ?').bind(userId).run()
}

async function submit(request: Request, env: Env): Promise<Response> {
  const declared = Number(request.headers.get('content-length'))
  if (declared > MAX_FEEDBACK_BYTES) return fail(413, 'payload too large')
  const raw = new Uint8Array(await request.arrayBuffer())
  if (raw.byteLength > MAX_FEEDBACK_BYTES) return fail(413, 'payload too large')
  let body: Record<string, unknown>
  try {
    body = JSON.parse(new TextDecoder().decode(raw))
  } catch {
    return fail(400, 'invalid JSON')
  }
  if (!body || typeof body !== 'object' || Array.isArray(body)) return fail(400, 'body must be an object')

  const { app, kind, message } = body
  if (typeof app !== 'string' || !APP_RE.test(app)) return fail(400, 'invalid app')
  if (typeof kind !== 'string' || !KIND_RE.test(kind)) return fail(400, 'invalid kind')
  if (typeof message !== 'string' || !message.trim() || message.length > MAX_MESSAGE_CHARS) {
    return fail(400, `message must be 1-${MAX_MESSAGE_CHARS} characters`)
  }
  if (body.id !== undefined && (typeof body.id !== 'string' || !ID_RE.test(body.id))) return fail(400, 'invalid id')
  let context: string | null = null
  if (body.context !== undefined && body.context !== null) {
    context = JSON.stringify(body.context)
    if (enc.encode(context).byteLength > MAX_CONTEXT_BYTES) return fail(413, 'context too large')
  }
  const contact = optString(body.contact, 200)
  const appVersion = optString(body.appVersion, 64)
  const platform = optString(body.platform, 64)
  const locale = optString(body.locale, 64)
  if (contact === false || appVersion === false || platform === false || locale === false) {
    return fail(400, 'contact, appVersion, platform and locale must be short strings')
  }

  const ip = request.headers.get('cf-connecting-ip') ?? ''
  const ipHash = ip ? hex(await sha256(`${env.BETTER_AUTH_SECRET}:feedback:${ip}`)) : null
  const now = Date.now()
  if (ipHash) {
    const recent = await env.DB.prepare('SELECT count(*) AS n FROM feedback WHERE ip_hash = ? AND created_at > ?')
      .bind(ipHash, now - HOUR)
      .first<{ n: number }>()
    if ((recent?.n ?? 0) >= FEEDBACK_HOURLY_LIMIT) return fail(429, 'too many reports, try again later')
  }

  // A session is optional: a bad or expired token still files the report, anonymously.
  let userId: string | null = null
  if (request.headers.has('authorization') || request.headers.has('cookie')) {
    try {
      const session = await (await createAuth(env)).api.getSession({ headers: request.headers })
      userId = session?.user?.id ?? null
    } catch {
      userId = null
    }
  }

  // The client's id makes retries from an offline outbox idempotent.
  const id = (body.id as string | undefined) ?? crypto.randomUUID()
  await env.DB.prepare(
    `INSERT INTO feedback (id, app, kind, message, context, contact, user_id, app_version, platform, locale, ip_hash, status, created_at, updated_at)
     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, 'open', ?12, ?12)
     ON CONFLICT (id) DO NOTHING`,
  )
    .bind(id, app, kind, message.trim(), context, contact, userId, appVersion, platform, locale, ipHash, now)
    .run()
  return json({ id }, 201)
}

async function list(url: URL, env: Env): Promise<Response> {
  const q = url.searchParams
  const where: string[] = []
  const args: unknown[] = []
  const app = q.get('app')
  if (app) {
    if (!APP_RE.test(app)) return fail(400, 'invalid app')
    where.push('app = ?')
    args.push(app)
  }
  const status = q.get('status') ?? 'open'
  if (status !== 'all') {
    if (!FEEDBACK_STATUSES.includes(status as Status)) return fail(400, 'invalid status')
    where.push('status = ?')
    args.push(status)
  }
  const since = q.get('since')
  if (since) {
    if (!/^\d+$/.test(since)) return fail(400, 'since must be epoch milliseconds')
    where.push('created_at > ?')
    args.push(Number(since))
  }
  const limit = Math.min(Math.max(Number(q.get('limit') ?? 50) || 50, 1), 200)
  const sql = `SELECT ${COLUMNS} FROM feedback ${where.length ? `WHERE ${where.join(' AND ')}` : ''} ORDER BY created_at ASC LIMIT ${limit}`
  const { results } = await env.DB.prepare(sql)
    .bind(...args)
    .all<Row>()
  return json({ items: results.map(toItem) })
}

async function getOne(id: string, env: Env): Promise<Response> {
  const row = await env.DB.prepare(`SELECT ${COLUMNS} FROM feedback WHERE id = ?`).bind(id).first<Row>()
  return row ? json(toItem(row)) : fail(404, 'not found')
}

async function update(id: string, request: Request, env: Env): Promise<Response> {
  let body: Record<string, unknown>
  try {
    body = await request.json()
  } catch {
    return fail(400, 'invalid JSON')
  }
  if (!body || typeof body !== 'object' || Array.isArray(body)) return fail(400, 'body must be an object')
  const { status } = body
  if (status !== undefined && !FEEDBACK_STATUSES.includes(status as Status)) return fail(400, 'invalid status')
  const resolution = optString(body.resolution, MAX_MESSAGE_CHARS)
  if (resolution === false) return fail(400, 'invalid resolution')
  if (status === undefined && body.resolution === undefined) return fail(400, 'nothing to update')
  const row = await env.DB.prepare(
    `UPDATE feedback SET
       status = coalesce(?2, status),
       resolution = CASE WHEN ?3 THEN ?4 ELSE resolution END,
       updated_at = ?5
     WHERE id = ?1 RETURNING ${COLUMNS}`,
  )
    .bind(id, status ?? null, body.resolution !== undefined ? 1 : 0, resolution, Date.now())
    .first<Row>()
  return row ? json(toItem(row)) : fail(404, 'not found')
}

/**
 * POST /api/feedback is open to every app (session optional). Reading and triage
 * (GET /api/feedback, GET/PATCH /api/feedback/:id) need `Authorization: Bearer
 * <FEEDBACK_ADMIN_TOKEN>`; without that secret configured they are always 401.
 */
export async function handleFeedback(request: Request, env: Env): Promise<Response> {
  const url = new URL(request.url)
  const rest = url.pathname.slice(FEEDBACK_BASE_PATH.length).replace(/^\//, '')

  if (!rest && request.method === 'POST') return submit(request, env)
  if (!['GET', 'PATCH', 'POST'].includes(request.method)) {
    return new Response(JSON.stringify({ error: 'method not allowed' }), {
      status: 405,
      headers: { 'content-type': 'application/json', allow: 'GET, POST, PATCH, OPTIONS' },
    })
  }
  if (!(await isAdmin(request, env))) return fail(401, 'unauthorized')
  if (!rest && request.method === 'GET') return list(url, env)
  if (!ID_RE.test(rest)) return fail(404, 'not found')
  if (request.method === 'GET') return getOne(rest, env)
  if (request.method === 'PATCH') return update(rest, request, env)
  return fail(405, 'method not allowed')
}
