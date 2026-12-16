'use strict';

const { formatAmount, invoiceNumber } = require('./utils');

function summarise(invoices) {
  const total = invoices.reduce((sum, inv) => sum + inv.cents, 0);
  return { count: invoices.length, total: formatAmount(total) };
}

module.exports = { summarise, formatAmount, invoiceNumber };
