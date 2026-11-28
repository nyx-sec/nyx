const express = require('express');
const db = require('./db');
const mailer = require('./mailer');

const router = express.Router();

// The account recovery code comes from Math.random() and is mailed to the user.
router.post('/forgot', async (req, res) => {
  const user = await db.users.findOne({ email: req.body.email });
  if (!user) return res.sendStatus(204);
  const recovery = Math.floor(100000 + Math.random() * 900000).toString();
  await db.users.update({ id: user.id }, { recovery, recoveryExpires: Date.now() + 3600000 });
  await mailer.send(user.email, 'Account recovery', `Use ${recovery} to recover your account`);
  res.sendStatus(204);
});

module.exports = router;
