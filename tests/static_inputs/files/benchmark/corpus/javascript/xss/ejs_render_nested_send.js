const express = require("express");
const ejs = require("ejs");
const app = express();

app.post("/preview", (req, res) => {
  res.send(ejs.render(req.body.template, { user: req.user }));
});
