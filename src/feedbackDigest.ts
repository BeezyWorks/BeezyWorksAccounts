import { sendMail } from './email'
import type { Env } from './env'

/** Most reports in one email; the rest go in the next run. */
export const DIGEST_MAX = 50
const MAX_CONTEXT_CHARS = 6000

interface Row {
  id: string
  app: string
  kind: string
  message: string
  context: string | null
  contact: string | null
  app_version: string | null
  platform: string | null
  locale: string | null
  created_at: number
}

const esc = (s: string) => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')

const pretty = (context: string | null) => {
  if (!context) return null
  let text: string
  try {
    text = JSON.stringify(JSON.parse(context), null, 2)
  } catch {
    text = context
  }
  return text.length > MAX_CONTEXT_CHARS ? `${text.slice(0, MAX_CONTEXT_CHARS)}\n… (truncated)` : text
}

/** One report as plain text, written to be pasted whole into a coding session. */
export function formatReport(r: Row): string {
  const when = new Date(r.created_at).toISOString().replace('T', ' ').slice(0, 16)
  const lines = [
    `## ${r.app} · ${r.kind} · ${when} UTC · id ${r.id}`,
    [r.app_version && `v${r.app_version}`, r.platform, r.locale].filter(Boolean).join(' · '),
    r.contact ? `Reply to: ${r.contact}` : '',
    '',
    'Report:',
    r.message,
  ]
  const context = pretty(r.context)
  if (context) lines.push('', 'Context (where they were, their settings):', context)
  return lines.filter((l, i) => l !== '' || i > 0).join('\n')
}

/**
 * Emails every report not yet sent (oldest first, up to DIGEST_MAX) to FEEDBACK_DIGEST_TO, then
 * marks them sent. Nothing to send, or nowhere to send it, does nothing. A failed send leaves
 * them unmarked so the next run tries again. Returns how many went out.
 */
export async function sendFeedbackDigest(env: Env): Promise<number> {
  const to = env.FEEDBACK_DIGEST_TO?.trim()
  if (!to) return 0
  const { results } = await env.DB.prepare(
    `SELECT id, app, kind, message, context, contact, app_version, platform, locale, created_at
     FROM feedback WHERE digested_at IS NULL AND status = 'open' ORDER BY created_at ASC LIMIT ?`,
  )
    .bind(DIGEST_MAX + 1)
    .all<Row>()
  if (results.length === 0) return 0
  const rows = results.slice(0, DIGEST_MAX)
  const more = results.length - rows.length

  const apps = [...new Set(rows.map((r) => r.app))].join(', ')
  const header =
    `${rows.length} new report${rows.length === 1 ? '' : 's'} (${apps}). ` +
    `Paste a block into Claude Code in that app's repo to fix it; ` +
    `mark one done with PATCH /api/feedback/<id> { "status": "resolved", "resolution": "..." }.`
  const body = rows.map(formatReport).join('\n\n----------------------------------------\n\n')
  const footer = more > 0 ? `\n\n(More reports are waiting; they come in the next digest.)` : ''
  const text = `${header}\n\n${body}${footer}\n`
  const html =
    `<div style="font-family:-apple-system,Segoe UI,Roboto,sans-serif;color:#222">` +
    `<p>${esc(header)}</p>` +
    rows
      .map(
        (r) =>
          `<pre style="white-space:pre-wrap;word-break:break-word;font:13px/1.45 ui-monospace,Menlo,monospace;` +
          `background:#f6f6f4;border:1px solid #ddd;border-radius:6px;padding:12px;margin:0 0 14px">${esc(formatReport(r))}</pre>`,
      )
      .join('') +
    (more > 0 ? `<p>${esc(footer.trim())}</p>` : '') +
    `</div>`

  await sendMail(env, {
    to,
    subject: `${rows.length} app report${rows.length === 1 ? '' : 's'}: ${apps}`,
    text,
    html,
    link: '',
  })
  const marks = rows.map(() => '?').join(',')
  await env.DB.prepare(`UPDATE feedback SET digested_at = ? WHERE id IN (${marks})`)
    .bind(Date.now(), ...rows.map((r) => r.id))
    .run()
  return rows.length
}
