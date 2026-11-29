const mysql = require('mysql2/promise');
const pool = mysql.createPool({ host: 'db', user: 'app', database: 'app' });
async function query(sql) {
  const [rows] = await pool.query(sql);
  return rows;
}
module.exports = { query };
