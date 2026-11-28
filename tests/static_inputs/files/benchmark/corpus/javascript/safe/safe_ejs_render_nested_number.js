const express = require("express");
const ejs = require("ejs");
const app = express();

const PAGE = "<p>Page <%= page %></p>";

app.get("/list", (req, res) => {
  const page = parseInt(req.query.page, 10);
  res.send(ejs.render(PAGE, { page }));
});
