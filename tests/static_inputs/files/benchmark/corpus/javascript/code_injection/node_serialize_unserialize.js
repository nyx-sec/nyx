const express = require("express");
const serialize = require("node-serialize");
const app = express();

app.get("/profile", (req, res) => {
  const cookie = req.cookies.profile;
  const profile = serialize.unserialize(Buffer.from(cookie, "base64").toString());
  res.sendStatus(profile ? 204 : 400);
});
