const browserExceptionChecks = {
  "allow-unpacked": "extensions",
  "allow-all-sites": "extensions",
  "allow-browser": "browser-passwords",
} as const;

const browserIDs = new Set(["chrome", "edge", "brave", "chromium", "vivaldi", "arc", "firefox"]);

export function browserExceptionCheck(kind: string, id: string) {
  if (!Object.hasOwn(browserExceptionChecks, kind)) return;
  const check = browserExceptionChecks[kind as keyof typeof browserExceptionChecks];
  if (kind === "allow-browser" ? browserIDs.has(id) : /^[a-p]{32}$/.test(id)) return check;
}

export interface BrowserExceptionRow {
  target_kind: string;
  target_id: string;
  approved_until: string | null;
}
