import express from "express";
import pug from "pug";
import { outbox } from "./outbox";

const app = express();

app.get("/preview", (req, res) => {
  const name = String(req.query.name);
  const render = pug.compile("p Hello #{name}");
  outbox.queue(render({ name }));
  res.sendStatus(202);
});
