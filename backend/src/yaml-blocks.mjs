const mapping = /^("(?:[^"\\]|\\.)+"|'(?:[^']|'')+'|[\w.$/@-]+)[ \t]*:(?:[ \t]+(.*))?$/;
const generatedMapping = /^("(?:[^"\\]|\\.)+"|'(?:[^']|'')+'|[\w.$/@()^~+!:%*?&=|,-]+)[ \t]*:(?:[ \t]+(.*))?$/;
const blockScalar = /^[|>][1-9+-]{0,2}(?:[ \t]+#.*)?$/;

function scalar(text = '') {
  const raw = text.trim();
  if (!raw || raw.startsWith('#')) return { raw: '', value: '' };
  if (raw[0] === '"' || raw[0] === "'") {
    const quoted = raw[0] === '"' ? /^"((?:[^"\\]|\\.)*)"(?:[ \t]+#.*)?$/ : /^'((?:[^']|'')*)'(?:[ \t]+#.*)?$/;
    const match = quoted.exec(raw);
    return match ? { raw, value: match[1] } : { raw, value: '', multiline: true };
  }
  const value = raw.replace(/[ \t]+#.*$/, '').trimEnd();
  return { raw: value, value };
}

function document() {
  return { entries: [], unsupported: false };
}

// Index locations in ordinary block mappings and sequences. Advanced YAML
// constructs are deliberately outside this source-based check.
export function blockDocuments(text, { generatedLock = false, inlineCollections = generatedLock } = {}) {
  const documents = [document()];
  const keyPattern = generatedLock ? generatedMapping : mapping;
  let current = documents[0], parents = [], seen = new Set(), opaqueIndent = null;
  function add(path, value, line) {
    const key = JSON.stringify(path);
    if (seen.has(key)) current.unsupported = true;
    seen.add(key);
    current.entries.push({ path, line, ...value });
  }
  for (const [index, line] of text.replace(/^\uFEFF/, '').split(/\r?\n/).entries()) {
    let content = line.trimStart(), indent = line.length - content.length;
    if (content === '' || content.startsWith('#')) continue;
    if (opaqueIndent !== null) {
      if (indent > opaqueIndent) continue;
      opaqueIndent = null;
    }
    if (indent === 0 && /^(?:---|\.\.\.)(?:[ \t]+#.*)?[ \t]*$/.test(content)) {
      if (current.entries.length || current.unsupported) documents.push(current = document());
      parents = [];
      seen = new Set();
      continue;
    }
    if (line.slice(0, indent).includes('\t')) { current.unsupported = true; continue; }
    const sequence = /^-(?:[ \t]+|$)/.exec(content);
    if (sequence) {
      while (parents.length && (parents.at(-1).indent > indent ||
        (parents.at(-1).indent === indent && parents.at(-1).item))) parents.pop();
      const owner = parents.at(-1);
      if (!owner) { current.unsupported = true; continue; }
      const path = [...owner.path, owner.items++];
      parents.push({ path, indent, item: true, items: 0 });
      content = content.slice(sequence[0].length);
      indent += sequence[0].length;
      if (!keyPattern.test(content)) {
        add(path, scalar(content), index + 1);
        continue;
      }
    }
    const entry = keyPattern.exec(content);
    if (!entry) { current.unsupported = true; continue; }
    while (parents.length && parents.at(-1).indent >= indent) parents.pop();
    const path = [...(parents.at(-1)?.path ?? []), entry[1].replace(/^["']|["']$/g, '')];
    const value = scalar(entry[2]);
    add(path, value, index + 1);
    if (value.raw === '') parents.push({ path, indent, items: 0 });
    if (blockScalar.test(value.raw)) opaqueIndent = indent;
    const inline = inlineCollections && /^(?:\{.*\}|\[.*\])$/.test(value.raw);
    if (value.multiline || /^\s*(?:[&*!]|<<)/.test(value.raw) ||
        (/^[\[{]/.test(value.raw) && !inline && !/^(?:\[\]|\{\})$/.test(value.raw))) {
      current.unsupported = true;
      // YAML flow and quoted continuations may contain key-shaped text.
      if (value.multiline || /^[\[{]/.test(value.raw)) opaqueIndent = indent;
    }
  }
  return documents.filter(item => item.entries.length || item.unsupported);
}
