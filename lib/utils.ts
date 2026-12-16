export type ClassValue = string | number | boolean | null | undefined | ClassValue[];

function flattenClasses(input: ClassValue, out: string[]): void {
  if (typeof input === "string" || typeof input === "number") {
    const trimmed = String(input).trim();
    if (trimmed.length > 0) out.push(trimmed);
    return;
  }
  if (Array.isArray(input)) {
    for (const item of input) flattenClasses(item, out);
  }
}

export function cn(...inputs: ClassValue[]): string {
  const out: string[] = [];
  for (const input of inputs) flattenClasses(input, out);
  return out.join(" ");
}
