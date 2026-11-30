import { describe, expect, it } from 'vitest'
import { baseEnv, call, verifiedSession } from './helpers'

const ADMIN = 'admin-test-token'
const report = (body: Record<string, unknown>, opts: Parameters<typeof call>[3] = {}) =>
  call('POST', '/api/feedback', { app: 'limud', kind: 'definition', message: 'Wrong gloss', ...body }, opts)
const admin = (method: string, path: string, body?: unknown) => call(method, path, body, { token: ADMIN })

describe('feedback', () => {
  it('files an anonymous report with its context, readable by the admin', async () => {
    const context = { daf: { masechet: 'berakhot', amud: '2a', seg: 3 }, settings: { nikud: true } }
    const r = await report({ context, appVersion: '0.14.1', platform: 'ios 18', locale: 'en' })
    expect(r.status).toBe(201)
    expect(typeof r.data.id).toBe('string')

    const one = await admin('GET', `/api/feedback/${r.data.id}`)
    expect(one.status).toBe(200)
    expect(one.data).toMatchObject({
      app: 'limud',
      kind: 'definition',
      message: 'Wrong gloss',
      context,
      userId: null,
      status: 'open',
      appVersion: '0.14.1',
    })
    expect(one.data).not.toHaveProperty('ipHash')
  })

  it('attaches the user when there is a session, and ignores a bad token', async () => {
    const { token, user } = await verifiedSession()
    const mine = await report({}, { token })
    expect((await admin('GET', `/api/feedback/${mine.data.id}`)).data.userId).toBe(user.id)
    const bogus = await report({}, { token: 'bogus' })
    expect(bogus.status).toBe(201)
    expect((await admin('GET', `/api/feedback/${bogus.data.id}`)).data.userId).toBeNull()
  })

  it('is idempotent on the client id', async () => {
    const id = `retry-${Date.now()}`
    expect((await report({ id, message: 'first' })).status).toBe(201)
    expect((await report({ id, message: 'second' })).data.id).toBe(id)
    expect((await admin('GET', `/api/feedback/${id}`)).data.message).toBe('first')
  })

  it('validates input', async () => {
    expect((await report({ app: 'Limud' })).status).toBe(400)
    expect((await report({ kind: '' })).status).toBe(400)
    expect((await report({ message: '   ' })).status).toBe(400)
    expect((await report({ message: 'x'.repeat(5001) })).status).toBe(400)
    expect((await report({ id: 'a/b' })).status).toBe(400)
    expect((await report({ contact: 5 })).status).toBe(400)
    expect((await report({ context: { blob: 'x'.repeat(17 * 1024) } })).status).toBe(413)
  })

  it('rate limits per IP', async () => {
    const ip = '10.250.250.1'
    for (let i = 0; i < 20; i++) expect((await report({}, { ip })).status).toBe(201)
    expect((await report({}, { ip })).status).toBe(429)
    expect((await report({}, { ip: '10.250.250.2' })).status).toBe(201)
  })

  it('guards reading and triage with the admin token', async () => {
    const { token } = await verifiedSession()
    expect((await call('GET', '/api/feedback')).status).toBe(401)
    expect((await call('GET', '/api/feedback', undefined, { token })).status).toBe(401)
    expect((await call('GET', '/api/feedback', undefined, { token: ADMIN, env: { ...baseEnv, FEEDBACK_ADMIN_TOKEN: undefined } })).status).toBe(401)
    expect((await call('DELETE', '/api/feedback', undefined, { token: ADMIN })).status).toBe(405)
  })

  it('lists by app and status, and triages', async () => {
    const app = `t${Date.now()}`
    const a = await report({ app, message: 'one' })
    const b = await report({ app, message: 'two', kind: 'bug' })
    const open = await admin('GET', `/api/feedback?app=${app}`)
    expect(open.data.items.map((i: any) => i.message)).toEqual(['one', 'two'])

    const t = await admin('PATCH', `/api/feedback/${a.data.id}`, { status: 'resolved', resolution: 'Fixed in lexicon' })
    expect(t.data).toMatchObject({ status: 'resolved', resolution: 'Fixed in lexicon' })
    expect((await admin('GET', `/api/feedback?app=${app}`)).data.items.map((i: any) => i.id)).toEqual([b.data.id])
    expect((await admin('GET', `/api/feedback?app=${app}&status=all`)).data.items).toHaveLength(2)
    expect((await admin('GET', `/api/feedback?app=${app}&status=nope`)).status).toBe(400)
    expect((await admin('PATCH', `/api/feedback/${a.data.id}`, { status: 'gone' })).status).toBe(400)
    expect((await admin('PATCH', '/api/feedback/missing-id-123', { status: 'open' })).status).toBe(404)
  })

  it('forgets the sender when the account is deleted', async () => {
    const { token } = await verifiedSession()
    const r = await report({ contact: 'me@example.test' }, { token })
    expect((await call('POST', '/api/auth/delete-user', {}, { token })).status).toBe(200)
    const after = await admin('GET', `/api/feedback/${r.data.id}`)
    expect(after.data).toMatchObject({ userId: null, contact: null, message: 'Wrong gloss' })
  })
})

describe('feedback digest', () => {
  it('emails each new report once, with its context, and nothing when there is none', async () => {
    const { sendFeedbackDigest } = await import('../src/feedbackDigest')
    const { devOutbox } = await import('../src/email')
    const env = { ...baseEnv, FEEDBACK_DIGEST_TO: 'me@example.test' }
    await sendFeedbackDigest(env) // drain whatever earlier tests filed
    const before = devOutbox.length
    expect(await sendFeedbackDigest(env)).toBe(0)
    expect(devOutbox.length).toBe(before)

    await report({ app: 'siddur', kind: 'text', message: 'Missing word in Ashrei', context: { where: { tefila: 'mincha' } }, appVersion: '10.55.0' })
    expect(await sendFeedbackDigest({ ...baseEnv })).toBe(0) // no recipient configured
    expect(await sendFeedbackDigest(env)).toBe(1)
    const mail = devOutbox[devOutbox.length - 1]
    expect(mail.to).toBe('me@example.test')
    expect(mail.text).toContain('Missing word in Ashrei')
    expect(mail.text).toContain('"tefila": "mincha"')
    expect(mail.text).toContain('v10.55.0')
    expect(await sendFeedbackDigest(env)).toBe(0) // already sent
  })
})
