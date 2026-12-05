interface Context {
  req: { query: (key: string) => string }
  html: (value: string) => { value: string }
}

export function formatLabel(context: Context) {
  const title = context.req.query('title')
  return context.html(title)
}
