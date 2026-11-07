/**
 * A short "Browser on OS" label from a User-Agent string, for the "Your sessions" list.
 *
 * The API stores the raw header (at most 256 characters; null for sessions created before it was recorded). A User-Agent
 * is attacker-controlled text and only ever a hint, so this is a small pure parser that returns plain strings; callers
 * render them as text. Order matters: Edge, Opera and Samsung Internet all contain "Chrome", and Chrome contains "Safari".
 */
export interface ParsedUserAgent {
  /** "Chrome", "Firefox", ... or null when no known browser (or tool) was recognised. */
  browser: string | null;
  /** "Windows", "macOS", "Linux", "Android", "iOS", "ChromeOS" or null. */
  os: string | null;
  /** What the table shows: "Chrome on Windows", "Firefox", "Windows device", "Unknown device". */
  label: string;
}

const BROWSERS: [RegExp, string][] = [
  [/\b(?:Edg|EdgA|EdgiOS|Edge)\//, 'Edge'],
  [/\bOPR\/|\bOpera\b/, 'Opera'],
  [/\bSamsungBrowser\//, 'Samsung Internet'],
  [/\bVivaldi\//, 'Vivaldi'],
  [/\bBrave\//, 'Brave'],
  [/\b(?:Firefox|FxiOS)\//, 'Firefox'],
  // no leading \b: headless runs send "HeadlessChrome/"
  [/(?:Chrome|CriOS|Chromium)\//, 'Chrome'],
  [/\bSafari\//, 'Safari'],
];

/** Non-browser clients people script against the API with: shown by name rather than "Unknown device". */
const TOOLS: [RegExp, string][] = [
  [/^curl\//i, 'curl'],
  [/^python-requests\//i, 'python-requests'],
  [/^python-httpx\//i, 'httpx'],
  [/^Go-http-client\//i, 'Go HTTP client'],
  [/^Wget\//i, 'Wget'],
  [/^PostmanRuntime\//i, 'Postman'],
];

const OSES: [RegExp, string][] = [
  // iPhone/iPad UAs also say "like Mac OS X": test them before macOS
  [/\b(?:iPhone|iPad|iPod)\b/, 'iOS'],
  [/\bAndroid\b/, 'Android'],
  [/\bCrOS\b/, 'ChromeOS'],
  [/\bWindows\b/, 'Windows'],
  [/\bMac OS X\b|\bMacintosh\b/, 'macOS'],
  [/\b(?:Linux|X11)\b/, 'Linux'],
];

export function parseUserAgent(ua: string | null | undefined): ParsedUserAgent {
  const raw = (ua ?? '').trim();
  if (!raw) return { browser: null, os: null, label: 'Unknown device' };
  const browser = BROWSERS.find(([re]) => re.test(raw))?.[1] ?? TOOLS.find(([re]) => re.test(raw))?.[1] ?? null;
  const os = OSES.find(([re]) => re.test(raw))?.[1] ?? null;
  const label = browser && os ? `${browser} on ${os}` : browser ? browser : os ? `${os} device` : 'Unknown device';
  return { browser, os, label };
}
