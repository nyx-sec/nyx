const express = require("express");
const ejs = require("ejs");
const outbox = require("./outbox");
const app = express();

app.get("/preview", (req, res) => {
  const name = req.query.name;
  const html = ejs.render("Hello <%= name %>", { name });
  outbox.queue(html);
  res.sendStatus(202);
});
