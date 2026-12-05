// Math.random() only varies how a new table row fades in.
function addRow(table) {
  const row = document.createElement('tr');
  row.style.opacity = String(0.5 + Math.random() / 2);
  table.appendChild(row);
}

module.exports = { addRow };
