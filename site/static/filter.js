const query = document.getElementById("query");
const rows = Array.from(document.querySelectorAll("#packages tbody tr"),
  (row) => [row, row.textContent.toLowerCase()]);

function filter() {
  const words = query.value.toLowerCase().split(/\s+/);
  let matches = 0;
  for (const [row, text] of rows) {
    row.hidden = !words.every((word) => text.includes(word));
    if (!row.hidden) matches++;
  }
  document.getElementById("matches").textContent =
    query.value.trim() ? `${matches} of ${rows.length} packages` : "";
}

query.addEventListener("input", filter);
document.getElementById("filter").hidden = false;
// Browsers may restore what was in there before.
filter();
