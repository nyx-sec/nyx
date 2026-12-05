const express = require("express");
const pug = require("pug");
const app = express();

app.post("/preview", (req, res) => {
  res.send(pug.render(req.body.src));
});
