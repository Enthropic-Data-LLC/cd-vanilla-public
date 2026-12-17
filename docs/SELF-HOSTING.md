# Self-hosting: hardening tips

For whoever serves the page. Whoever can alter the files you serve can alter the
encryption, so most of this is about protecting the code.

## Serving
- TLS for anything reachable by more than one machine, from a public CA or your
  organization's own. Never self-signed.
- Plain HTTP only redirects to HTTPS. Set HSTS.
- Behind a shared reverse proxy, give each hostname its own site block.

## The code
- Serve every file from your own origin. No CDN and no runtime fetches.
- Set a tight Content-Security-Policy (`script-src` your own origin, no
  `unsafe-eval`, no inline script where you can avoid it). A WebAssembly widget
  needs `'wasm-unsafe-eval'`.
- After any header change, test in a real browser. `curl` cannot see a blocked
  script.
- Do not send `Access-Control-Allow-Origin: *`.

## If you add a server side
- Rate-limit every write. Behind a proxy, set the trusted hop count and confirm
  the limiter sees real client addresses.
- Answer unknown, expired and used-up requests identically. No listing or search.
- Back up with the database's own snapshot or dump, encrypted and rotated, and
  rehearse the restore.
- Keep email addresses out of logs and give logs a retention period.
- Never reuse development keys in production.

## The host
- Key-only SSH, default-deny firewall, `fail2ban`, only the ports you need.
