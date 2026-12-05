import express from "express";
import ejs from "ejs";

const app = express();

const PAGE = "<p>Page <%= page %></p>";

app.get("/list", (req, res) => {
  const page = parseInt(String(req.query.page), 10);
  res.send(ejs.render(PAGE, { page }));
});
