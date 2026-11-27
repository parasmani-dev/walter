import { regularExpressionAt } from './regexp.mjs';

const jsAtom = /\/\/[^\r\n]*|\/\*[\s\S]*?(?:\*\/|$)|"(?:\\[\s\S]|[^"\\])*"|'(?:\\[\s\S]|[^'\\])*'|\x60(?:\\[\s\S]|[^\x60\\])*\x60|[A-Za-z_$][\w$]*|=>|\?\.|\s+|./y;
const name = /[A-Za-z_$][\w$:-]*(?:\.[A-Za-z_$][\w$-]*)*/y;
const starters = new Set(['', '(', '[', '{', '=', '=>', ',', ':', '?', '!', ';', '|', '&', 'return', 'yield', 'default']);
const blank = text => text.replace(/[^\r\n]/g, ' ');

class ProjectionError extends Error {
  constructor(message, offset, certain = false) {
    super(message);
    this.offset = offset;
    this.certain = certain;
  }
}

// Preserve line numbers while projecting the executable parts of JSX into
// JavaScript. Array syntax serves only as a parse surrogate for the rendered element.
export function projectJsx(source, typescript = false) {
  let offset = 0;
  function starts(prefix) { return source.startsWith(prefix, offset); }
  function read(pattern) {
    pattern.lastIndex = offset;
    const match = pattern.exec(source);
    if (!match) return null;
    offset = pattern.lastIndex;
    return match[0];
  }
  function whitespace() {
    const start = offset;
    while (offset < source.length && /\s/.test(source[offset])) offset++;
    return blank(source.slice(start, offset));
  }
  function tagTrivia() {
    const start = offset;
    for (;;) {
      whitespace();
      if (starts('//')) { read(jsAtom); continue; }
      if (!starts('/*')) break;
      const at = offset;
      if (!read(jsAtom).endsWith('*/')) throw new ProjectionError('A JSX tag comment is missing its closing delimiter.', at, true);
    }
    return blank(source.slice(start, offset));
  }
  function genericArrow(at) {
    if (!typescript) return false;
    const prefix = source.slice(at, at + 320);
    return /^<[\w$]+(?:\s*,|\s+extends\b)[^<>\r\n]*>\s*\(/.test(prefix);
  }
  function javascript(depth, expression = false) {
    if (depth > 48) throw new ProjectionError('JSX nesting exceeds the analysis limit.', offset);
    let previous = '', braces = 0;
    const parts = [];
    while (offset < source.length) {
      const start = offset;
      if (expression && source[offset] === '}' && braces === 0) return parts.join('');
      if (source[offset] === '<' && starters.has(previous) && /[A-Za-z_$>]/.test(source[offset+1] ?? '') &&
          !genericArrow(offset)) {
        parts.push(element(depth + 1));
        previous = 'value';
        continue;
      }
      const regex = starters.has(previous) && starts('/') && !starts('//') && !starts('/*') ? regularExpressionAt(source, offset) : null;
      if (regex) offset += regex.length;
      const token = regex ?? read(jsAtom);
      if (!token) throw new ProjectionError('The JSX source contains unsupported characters.', start);
      parts.push(token);
      if (token === '{') braces++;
      if (token === '}') braces--;
      if (token.trim() && !token.startsWith('//') && !token.startsWith('/*'))
        previous = regex ? 'value' : token;
    }
    if (expression) throw new ProjectionError('The JSX expression could not be closed.', offset);
    return parts.join('');
  }
  function slot(depth) {
    offset++;
    const value = javascript(depth, true);
    offset++;
    const stripped = value.replace(/^\s*\.\.\./, blank);
    const onlyTrivia = stripped.trim() === '' || /^(?:\s|\/\*[\s\S]*?\*\/|\/\/[^\r\n]*)*$/.test(stripped);
    return onlyTrivia ? blank(value) : '(' + stripped + '),';
  }
  function element(depth) {
    if (depth > 48) throw new ProjectionError('JSX nesting exceeds the analysis limit.', offset);
    const start = offset++;
    const tag = starts('>') ? '' : read(name);
    if (tag === null) throw new ProjectionError('The opening JSX tag could not be read.', offset);
    const parts = ['([' + blank(source.slice(start, offset))];
    if (tag) {
      for (;;) {
        parts.push(tagTrivia());
        if (starts('/>')) { offset += 2; return parts.join('') + '])'; }
        if (starts('>')) break;
        if (starts('{')) { parts.push(slot(depth)); continue; }
        const attribute = read(name);
        if (!attribute) throw new ProjectionError('The JSX tag uses an unsupported attribute layout.', offset);
        parts.push(blank(attribute), tagTrivia());
        if (!starts('=')) continue;
        offset++;
        parts.push(tagTrivia());
        if (starts('{')) { parts.push(slot(depth)); continue; }
        const quote = source[offset];
        if (quote === '"' || quote === "'") {
          const end = source.indexOf(quote, offset+1);
          if (end < 0) throw new ProjectionError('A JSX attribute is missing its closing quote.', offset, true);
          parts.push(blank(source.slice(offset, end+1)));
          offset = end+1;
        } else if (starts('<')) parts.push(element(depth+1), ',');
        else throw new ProjectionError('The JSX attribute value could not be checked.', offset);
      }
    }
    offset++;
    while (offset < source.length) {
      if (starts('</')) {
        offset += 2;
        const closing = starts('>') ? '' : read(name);
        const space = whitespace();
        if (closing === null || !starts('>')) throw new ProjectionError('The closing JSX tag could not be checked.', offset);
        if (closing !== tag) throw new ProjectionError('The opening and closing JSX tags differ.', offset, true);
        offset++;
        return parts.join('') + space + '])';
      }
      if (starts('<')) { parts.push(element(depth + 1), ','); continue; }
      if (starts('{')) { parts.push(slot(depth)); continue; }
      const startText = offset++;
      while (offset < source.length && source[offset] !== '<' && source[offset] !== '{') offset++;
      parts.push(blank(source.slice(startText, offset)));
    }
    throw new ProjectionError('The JSX element has no closing tag.', start, true);
  }
  try { return { source: javascript(0) }; }
  catch (error) {
    if (!(error instanceof ProjectionError)) throw error;
    return { reason: error.message, certain: error.certain, lineNumber: source.slice(0, error.offset).split('\n').length };
  }
}
