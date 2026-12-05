const express = require('express');
const axios = require('axios');

const app = express();

// A proxy relays the upstream page it fetched: the markup is the
// upstream's own output, not input the program turns into HTML.
app.get('/widget', async (req, res) => {
  const upstream = await axios.get('https://widgets.example.com/latest');
  res.send(upstream.data);
});

app.get('/status', async (req, res) => {
  const r = await fetch('https://status.example.com/summary');
  res.send(await r.text());
});

app.get('/status.json', async (req, res) => {
  const r = await fetch('https://status.example.com/summary.json');
  res.json(await r.json());
});

app.listen(3000);
