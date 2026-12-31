function formatName(first, last) {
  return `${first.trim()} ${last.trim()}`.trim();
}

function sum(values) {
  return values.reduce((total, value) => total + value, 0);
}

module.exports = { formatName, sum };
