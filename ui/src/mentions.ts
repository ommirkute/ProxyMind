// `@handle` mentions in a comment (ADR-0025 section 2). Pure, no imports, so a unit test can load it. The rules are
// the server's (`mention_handles` in pm-service/src/comments.rs): a handle is ASCII letters, digits and `. _ + -`, an
// `@` starts one only at the start of the text or after a character that is not part of a word, trailing punctuation
// is not part of the handle, and the match is case-insensitive. The server decides who is really mentioned; the UI
// only helps to type a handle and shows the ones the server resolved.

const isWord = (c: string | undefined) => c !== undefined && /^[A-Za-z0-9._+-]$/.test(c);

/** The handles a text names, lowercase, in order, each once (what the server would extract). */
export function mentionHandles(body: string): string[] {
  const out: string[] = [];
  const chars = Array.from(body);
  for (let i = 0; i < chars.length; ) {
    if (chars[i] === "@" && (i === 0 || !isWord(chars[i - 1]))) {
      let j = i + 1;
      while (j < chars.length && isWord(chars[j])) j++;
      const h = chars.slice(i + 1, j).join("").replace(/[._+-]+$/, "").toLowerCase();
      if (/^[a-z0-9]/.test(h) && !out.includes(h)) out.push(h);
      i = Math.max(j, i + 1);
    } else i++;
  }
  return out;
}

/** The mention being typed at the caret: where its `@` is and what follows it so far, or null. */
export function mentionQuery(text: string, caret: number): { start: number; query: string } | null {
  let i = caret;
  while (i > 0 && isWord(text[i - 1])) i--;
  if (i === 0 || text[i - 1] !== "@") return null;
  const at = i - 1;
  if (at > 0 && isWord(text[at - 1])) return null;
  return { start: at, query: text.slice(i, caret).toLowerCase() };
}

/** Replaces the mention being typed (from `start` to the caret) with `@handle ` and says where the caret goes. */
export function completeMention(text: string, start: number, caret: number, handle: string): { text: string; caret: number } {
  const insert = `@${handle} `;
  return { text: text.slice(0, start) + insert + text.slice(caret), caret: start + insert.length };
}

/** Members whose handle starts with the query (or contains it, after those), at most `max`. */
export function suggestHandles(handles: string[], query: string, max = 6): string[] {
  const q = query.toLowerCase();
  const starts = handles.filter((h) => h.toLowerCase().startsWith(q));
  const inside = handles.filter((h) => !h.toLowerCase().startsWith(q) && h.toLowerCase().includes(q));
  return [...starts, ...inside].slice(0, max);
}

export interface TextPart {
  text: string;
  /** True for an `@handle` the server resolved to a member. */
  mention: boolean;
}

/** A text cut into plain pieces and the `@handle`s the server resolved (`known`, lowercase). All of it stays text. */
export function splitMentions(body: string, known: readonly string[]): TextPart[] {
  const parts: TextPart[] = [];
  const chars = Array.from(body);
  let plain = "";
  const flush = () => {
    if (plain) parts.push({ text: plain, mention: false });
    plain = "";
  };
  for (let i = 0; i < chars.length; ) {
    if (chars[i] === "@" && (i === 0 || !isWord(chars[i - 1]))) {
      let j = i + 1;
      while (j < chars.length && isWord(chars[j])) j++;
      const word = chars.slice(i + 1, j).join("");
      const handle = word.replace(/[._+-]+$/, "");
      if (known.includes(handle.toLowerCase()) && /^[A-Za-z0-9]/.test(handle)) {
        flush();
        parts.push({ text: `@${handle}`, mention: true });
        plain += word.slice(handle.length);
        i = j;
        continue;
      }
    }
    plain += chars[i];
    i++;
  }
  flush();
  return parts;
}
