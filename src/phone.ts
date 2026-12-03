/**
 * Phone numbers in E.164 (`+59899123456`), as SMS providers take them. What people type is cleaned (spaces, dashes,
 * dots, brackets, a leading `00`), and anything that isn't then `+` and 8 to 15 digits is refused. No country's own
 * rules are checked: the provider's answer says whether a number exists.
 */

export function normalizePhone(input: string): string | null {
  let s = input.trim().replace(/[\s\-.() ]/g, "");
  if (s.startsWith("00")) s = `+${s.slice(2)}`;
  return /^\+[1-9]\d{7,14}$/.test(s) ? s : null;
}

/**
 * The calling code of `phone` among those allowed (`["+598", "+54"]`), or null when none matches. SMS only goes
 * where the project said it may: sending anywhere is how SMS pumping fraud runs up a bill.
 */
export function allowedPrefix(phone: string, prefixes: readonly string[]): string | null {
  return [...prefixes].sort((a, b) => b.length - a.length).find((p) => phone.startsWith(p)) ?? null;
}
