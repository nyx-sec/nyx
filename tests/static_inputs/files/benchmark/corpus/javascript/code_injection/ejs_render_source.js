const express = require("express");
const ejs = require("ejs");
const outbox = require("./outbox");
const app = express();

app.get("/preview", (req, res) => {
  const tpl = req.query.tpl;
  const html = ejs.render(tpl, { user: "guest" });
  outbox.queue(html);
  res.sendStatus(202);
});
