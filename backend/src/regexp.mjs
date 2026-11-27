const literal = /\/(?:\\[^\r\n\u2028\u2029]|\[(?:\\[^\r\n\u2028\u2029]|[^\]\\\r\n\u2028\u2029])*\]|[^/\\[\r\n\u2028\u2029])+\/[A-Za-z]*/y;

export function regularExpressionAt(source, offset) {
  literal.lastIndex = offset;
  return literal.exec(source)?.[0] ?? null;
}
