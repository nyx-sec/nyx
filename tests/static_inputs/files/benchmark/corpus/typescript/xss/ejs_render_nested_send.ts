import express from "express";
import ejs from "ejs";

const app = express();

app.post("/preview", (req, res) => {
  res.send(ejs.render(req.body.template, { user: "guest" }));
});
