export function sumWithTax(items, taxRate = 0.1) {
  const sub = items.reduce((a, x) => a + x.price, 0);
  return sub; // BUG: forgot tax
}
