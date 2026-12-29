import { describe, expect, it } from 'vitest';
import { createContentSecurityPolicy } from './csp';

describe('createContentSecurityPolicy', () => {
  it('uses a per-request nonce and blocks inline/eval scripts in production', () => {
    const policy = createContentSecurityPolicy({ nonce: 'abc123' });

    expect(policy).toContain(
      "script-src 'self' 'nonce-abc123' 'strict-dynamic'"
    );
    const scriptDirective = policy.match(/script-src[^;]*/)?.[0] ?? '';
    expect(scriptDirective).not.toContain("'unsafe-inline'");
    expect(scriptDirective).not.toContain("'unsafe-eval'");
    expect(policy).toContain("object-src 'none'");
    expect(policy).toContain("frame-ancestors 'none'");
  });

  it('allows the configured Supabase origin and matching realtime scheme', () => {
    const policy = createContentSecurityPolicy({
      nonce: 'abc123',
      supabaseUrl: 'https://db.customer.example/path',
    });

    expect(policy).toContain('https://db.customer.example');
    expect(policy).toContain('wss://db.customer.example');
    expect(policy).not.toContain('/path');
  });

  it('allows eval only in development and supports local Supabase realtime', () => {
    const policy = createContentSecurityPolicy({
      nonce: 'abc123',
      supabaseUrl: 'http://127.0.0.1:54321',
      development: true,
    });

    expect(policy).toContain("'unsafe-eval'");
    expect(policy).toContain('ws://127.0.0.1:54321');
    expect(policy).not.toContain('upgrade-insecure-requests');
  });

  it('does not allow malformed configured URLs to expand the policy', () => {
    const policy = createContentSecurityPolicy({
      nonce: 'abc123',
      supabaseUrl: 'javascript:alert(1)',
    });

    expect(policy).not.toContain('javascript:');
  });
});
