# bestgate

bestgate gives you a public HTTPS address for an app on your own computer, on a server you control. It is built on [frp](https://github.com/fatedier/frp) and runs behind the nginx that is already on the server, with a wildcard certificate for your tunnel domain.

You install a small client on a developer PC and run one command:

```
bestgate 3000                # https://<random name>.t.example.com now reaches localhost:3000
bestgate 3000 --name shop    # https://shop.t.example.com
```

## Quick start for developers

You need Node.js 20.17 or newer, the server's base domain (for example `t.example.com`) and an access key from the server owner (it starts with `bg_`).

```
npm i -g @bestapps/bestgate
bestgate login
bestgate 3000
```

`bestgate login` asks for the host (the base domain) and the access key, saves them in your user configuration folder (file mode 0600) and checks that the host resolves. `bestgate logout` forgets them. For CI, set `BESTGATE_HOST` and `BESTGATE_KEY` instead.

`bestgate <port>` downloads the frp client once, checks it against a pinned sha256, and prints the address, `https://<name>.<base domain>`. Press Ctrl-C to stop.

Without `--name` the name is new on every run: a UUIDv7 without hyphens, 32 hex characters such as `019abc12def37a4c8e0f1234567890ab`. Nobody can guess it from your user name, but the address is still public: anyone who sees it (a shared link, a browser history, a log) can open it.

Options:

- `--name <sub>`: a fixed subdomain (3-32 characters: a-z, 0-9, hyphen). Names are first come, first served: while your tunnel is not running, any other key holder on the server can take the same name and receive the requests meant for you.
- `--auth <user>`: protect the address with HTTP basic auth; bestgate asks for the password, so it does not show in the process list. `--auth user:pass` also works, but then the password is visible to other users of your PC (`ps`). Without `--auth` the address is public.
- `--host-header <h>`: replace the Host header sent to your app.
- `--verbose`: show the frp client's own output.

Messages you may see:

- `Tunnel closed after being idle. Run the same command again.` The tunnel had no traffic and no open connection for the server's idle timeout (60 minutes by default).
- `Your access has expired. Ask the server owner to renew it.` You did not use the server for longer than the access expiry (30 days by default). The owner runs `bestgate server user renew <name>`.
- `Your access was revoked by the server owner.` The owner ran `revoke`; they can issue a new key with `rekey`.
- `You have reached the maximum number of tunnels on this server.` Stop another tunnel first. The server also limits how many `bestgate` commands one developer can run at the same time (5 by default); a client that just stopped counts for up to 90 seconds.
- `The name "x" is already used by another tunnel.` Choose another with `--name`.

### Frameworks

Dev servers often refuse requests whose Host header they do not know. For Vite or Nuxt add the tunnel domain to the allowed hosts, for example in `vite.config.js`:

```js
server: { allowedHosts: ['.t.example.com'] }
```

Or send a header your app accepts: `bestgate 3000 --host-header localhost`.

### Windows

Microsoft Defender flags frp binaries as a potentially unwanted app (`PUA:Win32/FRProxy`), so frpc may be blocked and bestgate shows "Access is denied" or a message that Windows security software blocked frpc. The binary is downloaded from the official frp release on GitHub and checked against a pinned sha256 before it is used. Whether to allow it is your decision, or your administrator's. The usual fix is an exclusion for the bestgate cache folder (`%LOCALAPPDATA%\bestgate`).

## Server setup

Requirements on the server:

- Ubuntu (Debian should work), run as root.
- nginx already serving HTTPS. bestgate adds one site file and reloads nginx only after `nginx -t` passes.
- A wildcard DNS record `*.<base domain>` that resolves to the server's public IP (a CNAME to a name that resolves there is fine).
- Node.js 22.13 or newer, installed system-wide (not under `/home` or `/root`), because systemd runs it.
- certbot, for the wildcard certificate.

`install.sh` checks these, offers to install Node.js 24 LTS from NodeSource (it asks first; `--yes` skips the question), installs the package and starts `bestgate setup`. Or do it by hand:

```
npm i -g @bestapps/bestgate
sudo bestgate server wizard      # questions, then saves /etc/bestgate/config.json
sudo bestgate server cert        # wildcard certificate, interactive
sudo bestgate server install     # shows the plan, asks, installs
sudo bestgate server verify      # probes the result and the other sites
```

`wizard` asks for the base domain, the control label, the nginx address, the public IP, the idle timeout, the access expiry, the limits and a list of other sites on the server that must keep answering. For a repeatable, non-interactive run use `--answers <file>` (a JSON file with the same fields) with `wizard` or `install`. `sudo bestgate server plan` shows the read-only checks and what `install` would change; `install --dry-run` changes nothing.

Developers:

```
sudo bestgate server user add alice      # prints the access key once
sudo bestgate server user list
sudo bestgate server user renew alice
sudo bestgate server user rekey alice    # new key; also lets a revoked user in again
sudo bestgate server user revoke alice
sudo bestgate server user remove alice
sudo bestgate server rotate-token        # new frps token: every key stops working, rekey who should stay
```

Send the key over a private channel. The server stores only a hash of it, so a lost key cannot be shown again: use `rekey`.

Overview and removal:

```
sudo bestgate server status      # services, ports, DNS, certificate, users, online tunnels
sudo bestgate server revert      # removes the services and the nginx site; keeps config and database
sudo bestgate server revert --purge
```

A daily timer runs `bestgate server check`. It records a wrong DNS answer, a missing certificate or a certificate with fewer than 30 days left, and the message appears when you log in over SSH.

## How it works

```
browser -> https://shop.<base> -> nginx (rate limits, wildcard cert) -> frps 127.0.0.1:722 -> frpc -> localhost:3000
frpc -> wss://frp.<base>/~!frp -> nginx -> frps 127.0.0.1:721
frps -> HTTP plugin -> bestgate daemon 127.0.0.1:724 (Login / NewProxy / Ping / CloseProxy)
daemon -> frps dashboard API 127.0.0.1:723 every 30 s (traffic, open connections)
```

The client connects over port 443 as a WebSocket, so only HTTPS has to be open to the server. Everything frps opens listens on 127.0.0.1, on privileged ports (below 1024), so no other account on the server can take one of them over while frps or the daemon restarts; the two services get only the capability to bind such a port. The default ports 721-724 are in a block IANA leaves unassigned; `server plan` checks that they are free and that `net.ipv4.ip_unprivileged_port_start` has not been lowered. The access key holds the developer name, a per-developer secret and the frps token. frps checks the token on every login, heartbeat and work connection; the daemon checks the secret, the expiry and the limits. frps authenticates to the daemon with a secret of its own (`BESTGATE_PLUGIN_SECRET` in `/etc/bestgate/frps.env` and `daemon.env`), so local users cannot send it fake plugin calls.

## Expiry

- Idle tunnels: the daemon polls frps. A tunnel with no open connections and no traffic for the idle timeout is closed, and the client says so. An open browser tab with a live WebSocket counts as use.
- Access: every login and every poll with an online tunnel counts as use. A login more than the access expiry after the last use is refused until the owner runs `user renew`.

Defaults are 60 minutes and 30 days. Change `idleMinutes` and `accessExpiryDays` through `sudo bestgate server wizard` (it starts from the saved values) and run `sudo bestgate server install` to apply them.

## Limits and security

- nginx limits per client IP: requests per second with a burst, simultaneous connections, control-channel logins per minute, open control connections, and the largest request body. The defaults are 200 requests/s, 300 connections, 10 logins/min, 20 control connections and 100m. They are sized for a dev server that serves unbundled modules: one Vite page is 800 requests and more within a few seconds, and a reload repeats them. Above the rate, 3000 more requests (`nginx.reqBurst`) are served at once; after that requests are held and let through at the rate, so a heavy page gets slower and does not break. A client gets `429` only with 300 requests (`nginx.connPerIp`) already waiting, or over the connection limit. They are the `nginx.*` fields of the config; to change them, edit the answers file and run `install` again. All bestgate connections together are capped too (`nginx.maxConnections`, 400 by default), because the nginx connection pool is shared with every other site on the server: keep twice that number well below nginx's `worker_connections`. A tunnel connection is kept for 100000 requests (nginx closes one after 1000 by default, in the middle of a large page load). nginx must be 1.15.7 or newer. Request headers must arrive within 10 s and the body must keep moving (30 s).
- Per developer: a maximum number of tunnels (3), of running clients (`maxClientsPerUser`, 5), a bandwidth cap per tunnel (10MB per second), HTTP tunnels only, and subdomains of the form `a-z0-9-` that are not the control label. A tunnel cannot claim paths (`locations`), Basic-auth users (`routeByHTTPUser`) or custom domains, and its frp proxy name must start with the developer's own name, so one developer cannot route part of a colleague's traffic to themselves.
- These limits bound abuse that goes through tunnels. They cannot stop a volumetric attack on the server's IP address; that has to be handled by the network in front of the server.
- Tunnels are public by default. Use `--auth <user>` when the app should not be open, and run tunnels only for development machines with test data.
- Subdomains are first come, first served. A fixed `--name` can be taken by any key holder while your tunnel is not running; the default random name avoids that.
- The tunnel access log on the server (`/var/log/nginx/bestgate-tunnels.access.log`) records every request with its full URL, query string included. Do not put secrets in URLs, and tell developers that the server owner can read them.
- Every access key contains the shared frps token. Revoking a key stops that developer at the daemon, but they still know the token. After revoking someone you do not trust, run `sudo bestgate server rotate-token` (a new token in `frps.env`, frps restarts, every connected client is dropped) and then `sudo bestgate server user rekey <name>` for every developer who should keep access: their old keys no longer work.
- Cookies: tunnel apps run on `<name>.<base domain>`. A tunnel can set cookies for the parent domains of the base domain (for example a base domain `t.example.com` can set cookies for `example.com`) and can read cookies other sites set for those parent domains. Use a separate registrable domain for the tunnels, or one where no site relies on cookies scoped to a parent domain.
- The daily check (`bestgate-check.service`) runs node and this package as root, so `server plan` refuses to install unless node, the package and every directory above them are owned by root and not writable by group or others (install the package as root, `sudo npm i -g`).

## Certificate renewal

The wildcard certificate comes from Let's Encrypt over the DNS-01 challenge and is renewed by hand. Run `sudo bestgate server cert` again before it expires (about every 60 days for a 90-day certificate). certbot asks you to create a TXT record `_acme-challenge.<base domain>`; the command prints where to check that the record is visible first. certbot's own renewal skips this certificate (`--no-autorenew`). Let's Encrypt no longer sends expiry emails, so the daily check and the login message are your reminder. When the nginx site is installed, the command reloads nginx after `nginx -t` passes.

## Licence

Apache-2.0, see `LICENSE`. frp is Apache-2.0, by fatedier: https://github.com/fatedier/frp
