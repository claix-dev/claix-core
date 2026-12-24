/** SQL line comments end at every engine newline, including CR and Unicode separators. */
export function isLineCommentEnd(ch: string | undefined): boolean {
  return ch === "\n" || ch === "\r" || ch === "\u0085" || ch === "\u2028" || ch === "\u2029";
}

export function skipLineComment(sql: string, index: number): number {
  let i = index;
  while (i < sql.length && !isLineCommentEnd(sql[i])) i += 1;
  return i;
}
