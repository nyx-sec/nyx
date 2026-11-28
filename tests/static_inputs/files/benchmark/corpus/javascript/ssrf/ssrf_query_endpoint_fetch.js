const express = require('express');
const app = express();

// Twin of safe/safe_env_endpoint_fetch.js: the endpoint base comes from the
// request query instead of the environment.
app.post('/register', async (req, res) => {
    const base = req.query.endpoint;
    const out = await fetch(`${base}/register`, { method: 'POST' });
    res.sendStatus(out.status);
});
