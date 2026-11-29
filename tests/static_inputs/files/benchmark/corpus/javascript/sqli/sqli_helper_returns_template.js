const { Pool } = require('pg');

const pool = new Pool();

function buildInvoiceSql(customer) {
  return `SELECT * FROM invoices WHERE customer = '${customer}'`;
}

// The SQL text comes back from a helper that splices the customer into it.
async function findInvoices(customer) {
  const { rows } = await pool.query(buildInvoiceSql(customer));
  return rows;
}

module.exports = { findInvoices };
