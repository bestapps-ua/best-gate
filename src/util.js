// Shared helpers. Kept tiny on purpose.

// A user-facing error: printed without a stack, exit code 1.
export class CliError extends Error {
  constructor(message) {
    super(message);
    this.name = 'CliError';
  }
}

// A plain lowercase domain name: labels of a-z 0-9 and hyphens, at least one dot.
export function isDomain(s) {
  if (typeof s !== 'string' || s.length > 253) return false;
  return /^(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))+$/.test(s);
}

// True if the name resolves in DNS (A/AAAA through the system resolver).
export async function resolves(host) {
  const { lookup } = await import('node:dns/promises');
  try {
    await lookup(host);
    return true;
  } catch {
    return false;
  }
}
