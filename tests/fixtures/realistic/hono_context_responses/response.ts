import type { Context } from 'hono'

export function renderPage(context: Context) {
  const title = context.req.query('title') ?? ''
  return context.html(`<main>${title}</main>`)
}

export function renderText(context: Context) {
  const title = context.req.query('title') ?? ''
  return context.text(title)
}

export function renderJson(context: Context) {
  const title = context.req.query('title') ?? ''
  return context.json({ title })
}

export function renderEncoded(context: Context) {
  const title = context.req.query('title') ?? ''
  return context.html(`<main>${encodeURIComponent(title)}</main>`)
}

export async function renderBody(context: Context) {
  const body = await context.req.json<{ title: string }>()
  return context.html(`<main>${body.title}</main>`)
}

export async function replyJson(context: Context) {
  const body = await context.req.json<{ title: string }>()
  return context.json({ title: body.title })
}

export function formatLocally(context: Context, formatter: { html: (s: string) => string }) {
  const title = context.req.query('title') ?? ''
  return formatter.html(title)
}

export function setMetadata(context: Context) {
  const title = context.req.query('title') ?? ''
  return context.html('<main>Welcome</main>', { headers: { 'X-Title': title } })
}
