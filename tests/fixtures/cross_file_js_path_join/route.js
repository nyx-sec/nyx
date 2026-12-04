const express = require('express');
const docs = require('./docs');
const assets = require('./assets');

const app = express();

app.get('/docs', (req, res) => {
  docs.sendDocument(res, String(req.query.name));
});

app.get('/logo', (req, res) => {
  assets.sendAsset(res, 'logo.png');
});

module.exports = app;
