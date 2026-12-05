const express = require('express');
const docs = require('./docs');
const assets = require('./assets');
const uploads = require('./uploads');

const app = express();

app.get('/docs', (req, res) => {
  docs.sendDocument(res, String(req.query.name));
});

app.get('/logo', (req, res) => {
  assets.sendAsset(res, 'logo.png');
});

app.get('/upload', (req, res) => {
  uploads.sendUpload(res, String(req.query.name));
});

module.exports = app;
