// Safe: the response is tainted by the request body it was fetched with, but
// `res.headers.get(..)` only reads a header.  `res.headers` names a header
// write in `res.headers[k] = v`, not in a read accessor call.
export async function check(req: any): Promise<string> {
    const res = await fetch('https://api.example.com/check', { method: 'POST', body: req.query.q });
    const contentType: string = (res.headers.get('content-type') || '').toLowerCase();
    return contentType;
}
