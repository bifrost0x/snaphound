import type { ReactNode } from 'react';

// Control, zero-width and direction characters. Left in place they can make
// "invoice<RLO>gnp.exe" look like "invoiceexe.png".
const hidden = /([\u0000-\u001f\u007f-\u009f\u00ad\u061c\u200b-\u200f\u2028-\u202e\u2060-\u206f\ufeff])/;

/** Returns text with every invisible character replaced by its code point. */
export function visible(text: string): ReactNode {
  if (!hidden.test(text)) return text;
  return text.split(hidden).map((part, i) =>
    i % 2 === 1 ? (
      <span key={i} className="codepoint" title="Hidden character in this text">
        U+{part.charCodeAt(0).toString(16).toUpperCase().padStart(4, '0')}
      </span>
    ) : (
      part
    ),
  );
}

/** The same for a sentence that has to be a plain string. */
export const visibleText = (text: string) =>
  text.replace(new RegExp(hidden, 'g'), (c) => `U+${c.charCodeAt(0).toString(16).toUpperCase().padStart(4, '0')}`);

/** Text taken from a backup or rule, isolated from the page's text direction. */
export function PathText({ children, muted }: { children: string; muted?: boolean }) {
  return <span className={muted ? 'path muted' : 'path'}>{visible(children)}</span>;
}
