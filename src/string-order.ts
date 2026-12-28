// Match Array#sort's default UTF-16 code-unit order without locale-dependent collation.
export function compareStrings(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}
