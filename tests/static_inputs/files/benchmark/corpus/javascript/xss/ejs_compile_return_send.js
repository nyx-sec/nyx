const express = require("express");
const ejs = require("ejs");
const app = express();

app.post("/preview", (req, res) => {
  return res.send(ejs.compile(req.body.template)({}));
});
