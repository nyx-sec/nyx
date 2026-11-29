const express = require("express");
const sessions = require("./sessions");
const app = express();

app.get("/profile", (req, res) => {
  const cookie = req.cookies.profile;
  const profile = JSON.parse(Buffer.from(cookie, "base64").toString());
  sessions.save(profile);
  res.sendStatus(204);
});
