'use strict';

const test = require('node:test');
const assert = require('node:assert');
const { formatAmount, invoiceNumber } = require('../src/utils');

test('formatAmount groups thousands and keeps two decimals', () => {
  assert.strictEqual(formatAmount(123456), '1,234.56');
  assert.strictEqual(formatAmount(5), '0.05');
  assert.strictEqual(formatAmount(-250000), '-2,500.00');
});

test('invoiceNumber pads customer and sequence', () => {
  assert.strictEqual(invoiceNumber(42, 7, 2026), 'INV-2026-0042-00007');
});
