/**
 * The element at `index` (negative counts from the end), failing the test with a clear message when there is none.
 * For arrays whose length the test has not just asserted: under `noUncheckedIndexedAccess` every index may be missing.
 */
export function at<T>(items: readonly T[], index: number): T {
  const item = items.at(index);
  if (item === undefined) throw new Error(`expected an element at index ${index}, but there are ${items.length}`);
  return item;
}
