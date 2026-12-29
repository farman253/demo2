/** Build a strict production CSP for the current request nonce. */
export function createContentSecurityPolicy(options: {
  nonce: string;
  supabaseUrl?: string;
  development?: boolean;
}): string {
  const { nonce, supabaseUrl, development = false } = options;
  const connectSources = new Set(["'self'"]);
  const mediaSources = new Set(["'self'", 'blob:', 'https:']);

  if (supabaseUrl) {
    try {
      const url = new URL(supabaseUrl);
      if (url.protocol === 'https:' || url.protocol === 'http:') {
        connectSources.add(url.origin);
        connectSources.add(
          `${url.protocol === 'https:' ? 'wss:' : 'ws:'}//${url.host}`
        );
        mediaSources.add(url.origin);
      }
    } catch {
      // An invalid optional URL cannot expand the policy.
    }
  }

  const scriptSources = ["'self'", `'nonce-${nonce}'`, "'strict-dynamic'"];
  if (development) scriptSources.push("'unsafe-eval'");

  return [
    "default-src 'self'",
    `script-src ${scriptSources.join(' ')}`,
    // The app uses style attributes for component-level layout styles.
    "style-src 'self' 'unsafe-inline'",
    "img-src 'self' data: blob: https:",
    `media-src ${[...mediaSources].join(' ')}`,
    "font-src 'self' data:",
    `connect-src ${[...connectSources].join(' ')}`,
    "worker-src 'self' blob:",
    "object-src 'none'",
    "base-uri 'self'",
    "form-action 'self'",
    "frame-ancestors 'none'",
    ...(development ? [] : ['upgrade-insecure-requests']),
  ].join('; ');
}
