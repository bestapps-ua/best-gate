// Reject reasons sent by the auth daemon to frps and shown to frpc.
// The client matches on these prefixes, so change them only together.
export const REASONS = Object.freeze({
  IDLE: 'bestgate: idle timeout',
  EXPIRED: 'bestgate: access expired',
  REVOKED: 'bestgate: access revoked',
  INVALID_KEY: 'bestgate: invalid key',
  TUNNEL_LIMIT: 'bestgate: tunnel limit reached',
  BAD_SUBDOMAIN: 'bestgate: invalid subdomain',
  HTTP_ONLY: 'bestgate: only http tunnels are allowed',
});
