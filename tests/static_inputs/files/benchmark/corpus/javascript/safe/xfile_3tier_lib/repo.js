const { pool } = require('./db');

async function query(sql) {
  const [rows] = await pool.query(sql);
  return rows;
}

module.exports = { query };
