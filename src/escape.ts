/** Control characters (C0, DEL, C1), bidirectional overrides and isolates, and line/paragraph separators. */
const UNSAFE_CHARACTER_PATTERN = /[\p{Cc}\u200E\u200F\u202A-\u202E\u2066-\u2069\u2028\u2029]/gu;
const HEX_RADIX = 16;
const BYTE_LIMIT = 0x100;
const BYTE_HEX_DIGITS = 2;
const UNICODE_HEX_DIGITS = 4;

/** Escapes one unsafe character as \xNN or \uNNNN. */
function escapeCharacter(character: string): string {
  const codePoint = character.codePointAt(0) ?? 0;
  const hex = codePoint.toString(HEX_RADIX);
  return codePoint < BYTE_LIMIT ? `\\x${hex.padStart(BYTE_HEX_DIGITS, '0')}` : `\\u${hex.padStart(UNICODE_HEX_DIGITS, '0')}`;
}

/** Makes untrusted text safe for a terminal line: characters that could move the cursor or reorder text are escaped. */
export function escapeForTerminal(text: string): string {
  return text.replace(UNSAFE_CHARACTER_PATTERN, escapeCharacter);
}
