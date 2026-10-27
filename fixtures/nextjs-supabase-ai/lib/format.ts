export class Formatter {
  format(text: string): string {
    return this.clean(text);
  }

  clean(text: string): string {
    return text.trim();
  }
}

export function get(key: string): string {
  return key;
}
