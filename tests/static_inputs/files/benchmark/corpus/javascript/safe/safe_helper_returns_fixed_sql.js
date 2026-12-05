const { Pool } = require('pg');

const pool = new Pool();

function invoiceSql() {
  return 'SELECT * FROM invoices WHERE customer = $1';
}

function scopedSql(sql) {
  return sql;
}

// The helpers return fixed text or the caller's own text; no value is
// spliced into SQL here.
async function findInvoices(customer, sql) {
  const { rows } = await pool.query(invoiceSql(), [customer]);
  await pool.query(scopedSql(sql));
  return rows;
}

// The only caller passes fixed values.
async function nightlyInvoices() {
  return findInvoices('c-1', 'SELECT count(*) FROM invoices');
}

module.exports = { nightlyInvoices };
