// The analytics endpoint is deployment configuration read from the process
// environment, so the request target is chosen by the operator.
async function register(payload) {
    const base = process.env.ANALYTICS_URL || 'https://analytics.example.com';
    const res = await fetch(`${base}/register`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ event: payload.event }),
    });
    return res.ok;
}

module.exports = { register };
