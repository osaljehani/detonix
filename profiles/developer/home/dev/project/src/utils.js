'use strict';

// formatAmount turns integer cents into a display string, e.g. 123456 -> "1,234.56".
function formatAmount(cents) {
  const sign = cents < 0 ? '-' : '';
  const abs = Math.abs(cents);
  const whole = Math.floor(abs / 100).toString().replace(/\B(?=(\d{3})+(?!\d))/g, ',');
  const frac = (abs % 100).toString().padStart(2, '0');
  return `${sign}${whole}.${frac}`;
}

// invoiceNumber builds the public invoice number for a customer and a sequence.
function invoiceNumber(customerId, seq, year = new Date().getFullYear()) {
  return `INV-${year}-${String(customerId).padStart(4, '0')}-${String(seq).padStart(5, '0')}`;
}

module.exports = { formatAmount, invoiceNumber };
