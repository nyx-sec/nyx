import express from "express";
import pug from "pug";

const app = express();

app.get("/preview", (req, res) => {
  const tpl = String(req.query.tpl);
  const render = pug.compile(tpl);
  res.send(render({ user: "guest" }));
});
