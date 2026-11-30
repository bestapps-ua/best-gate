// Reading the running nginx configuration (`nginx -T`) to decide whether our site can
// join it safely: which layout it uses, which servers listen on our address, whether
// ours would become the default server, and whether any existing name would capture
// (or be captured by) the tunnel names. Pure functions; the caller runs nginx.
import path from 'node:path';
import { SITE_NAME } from './sys.js';

const posix = path.posix;

// "# configuration file /etc/nginx/nginx.conf:" lines separate the files in `nginx -T`.
export function splitDump(dump) {
  const files = [];
  let cur = null;
  for (const line of String(dump).split('\n')) {
    const m = /^# configuration file (.+):\s*$/.exec(line);
    if (m) {
      cur = { file: m[1], lines: [] };
      files.push(cur);
    } else if (cur) cur.lines.push(line);
  }
  return files.map((f) => ({ file: f.file, text: f.lines.join('\n') }));
}

// nginx tokens: words (quotes removed), "{", "}", ";". '#' starts a comment only where
// a token could start, as in nginx itself.
export function tokenize(text) {
  const out = [];
  let i = 0;
  const n = text.length;
  while (i < n) {
    const ch = text[i];
    if (/\s/.test(ch)) { i++; continue; }
    if (ch === '#') { while (i < n && text[i] !== '\n') i++; continue; }
    if (ch === '{' || ch === '}' || ch === ';') { out.push(ch); i++; continue; }
    if (ch === '"' || ch === "'") {
      let v = '';
      i++;
      while (i < n && text[i] !== ch) {
        if (text[i] === '\\' && i + 1 < n) { v += text[i + 1]; i += 2; continue; }
        v += text[i++];
      }
      if (i >= n) throw new Error('unterminated quote');
      i++;
      out.push({ w: v });
      continue;
    }
    let v = '';
    while (i < n && !/\s/.test(text[i]) && text[i] !== ';' && text[i] !== '{' && text[i] !== '}') {
      if (text[i] === '\\' && i + 1 < n) { v += text[i] + text[i + 1]; i += 2; continue; }
      if (text[i] === '$' && text[i + 1] === '{') { // ${var} inside a word
        const j = text.indexOf('}', i);
        if (j < 0) throw new Error('unterminated ${');
        v += text.slice(i, j + 1);
        i = j + 1;
        continue;
      }
      v += text[i++];
    }
    out.push({ w: v });
  }
  return out;
}

// "443", "*:443", "1.2.3.4:443", "[::1]:443", "unix:/x" → {addr, port}
export function parseListenAddr(s) {
  if (s.startsWith('unix:')) return { addr: s, port: null };
  let m = /^\[([^\]]+)\](?::(\d+))?$/.exec(s);
  if (m) return { addr: m[1].toLowerCase(), port: m[2] ? +m[2] : 80 };
  if (/^\d+$/.test(s)) return { addr: '*', port: +s };
  m = /^(.*):(\d+)$/.exec(s);
  if (m) return { addr: m[1] === '0.0.0.0' ? '*' : m[1].toLowerCase(), port: +m[2] };
  return { addr: s.toLowerCase(), port: 80 };
}

/**
 * → { files: [path...] in dump order, servers: [{file, listens:[{addr,port,flags}], names:[]}],
 *     includes: [{file, arg}], tokensByFile: Map(file → words) }
 * Throws on unbalanced braces (fail closed: the caller reports it as FAIL).
 */
export function parseDump(dump) {
  const parts = splitDump(dump);
  if (!parts.length) throw new Error('no "# configuration file" sections in nginx -T output');
  const files = [];
  const servers = [];
  const includes = [];
  const words = new Map();
  for (const { file, text } of parts) {
    files.push(file);
    const toks = tokenize(text);
    words.set(file, toks.filter((t) => typeof t === 'object').map((t) => t.w));
    const stack = [];
    let stmt = [];
    let server = null;
    for (const t of toks) {
      if (typeof t === 'object') { stmt.push(t.w); continue; }
      if (t === '{') {
        const name = stmt[0] || '';
        const inOther = stack.some((s) => s === 'stream' || s === 'mail');
        if (name === 'server' && !inOther && !stack.includes('server')) {
          server = { file, listens: [], names: [], depth: stack.length + 1 };
        }
        stack.push(name);
        stmt = [];
        continue;
      }
      if (t === '}') {
        if (!stack.length) throw new Error(`unbalanced "}" in ${file}`);
        stack.pop();
        if (server && stack.length < server.depth) {
          servers.push({ file: server.file, listens: server.listens, names: server.names });
          server = null;
        }
        stmt = [];
        continue;
      }
      // ';'
      const [d, ...args] = stmt;
      if (d === 'include' && args[0]) includes.push({ file, arg: args[0] });
      if (server && stack.length === server.depth) {
        if (d === 'listen' && args[0]) {
          const a = parseListenAddr(args[0]);
          server.listens.push({ ...a, flags: args.slice(1) });
        } else if (d === 'server_name') server.names.push(...args.map((x) => x.toLowerCase()));
      }
      stmt = [];
    }
    if (stack.length) throw new Error(`unbalanced "{" in ${file}`);
  }
  return { files, servers, includes, words };
}

export function nginxVersion(text) {
  const m = /nginx\/(\d+\.\d+\.\d+)/.exec(String(text));
  return m ? m[1] : null;
}

// Where site files go: "sites" (sites-available + symlink in sites-enabled) or "confd".
export function detectLayout(parsed, nginxDir = '/etc/nginx') {
  const abs = (a) => (a.startsWith('/') ? a : posix.join(nginxDir, a));
  const args = parsed.includes.map((i) => abs(i.arg));
  const find = (dirName) => args.map((a) => new RegExp(`^${nginxDir.replace(/[.*+?^${}()|[\]\\/]/g, '\\$&')}/${dirName}/\\*(\\.conf)?$`).exec(a)).find(Boolean);
  let m = find('sites-enabled');
  if (m) {
    const name = SITE_NAME + (m[1] || '');
    return {
      mode: 'sites',
      dir: `${nginxDir}/sites-enabled`,
      enabledFile: `${nginxDir}/sites-enabled/${name}`,
      availableFile: `${nginxDir}/sites-available/${name}`,
      siteFile: `${nginxDir}/sites-enabled/${name}`,
    };
  }
  m = find('conf\\.d');
  if (m) {
    const name = `${SITE_NAME}.conf`;
    return { mode: 'confd', dir: `${nginxDir}/conf.d`, siteFile: `${nginxDir}/conf.d/${name}`, enabledFile: null, availableFile: null };
  }
  return null;
}

const listensOn = (l, ip, port) => l.port === port && l.addr === ip.toLowerCase();

// nginx server_name → does it match host h? null = cannot tell (regex JS cannot compile).
export function nameMatches(name, h) {
  if (!name) return false;
  if (name.startsWith('~')) {
    let src = name.slice(1);
    let flags = '';
    if (src.startsWith('(?i)')) { src = src.slice(4); flags = 'i'; }
    try { return new RegExp(src, flags).test(h); } catch { return null; }
  }
  if (name.startsWith('.')) return h === name.slice(1) || h.endsWith(name);
  if (name.startsWith('*.')) return h.endsWith(name.slice(1));
  if (name.endsWith('.*')) return h.startsWith(name.slice(0, -1));
  return h === name;
}

/**
 * opts: listenIp, siteFile (our file, real path), baseDomain, controlLabel, sampleLabel
 * → { listeners, defaultServer, wouldBeFirst (true/false/null=unknown), after: [files], conflicts, unsure,
 *     underBase, foreignZones, wildcardOnly, proxyProtocol, realIpFiles }
 */
export function analyzeNginx(parsed, { listenIp, siteFile, baseDomain, controlLabel, sampleLabel = 'bgcheck-x1' }) {
  const ours = (f) => f === siteFile;
  const group = parsed.servers.filter((s) => !ours(s.file) && s.listens.some((l) => listensOn(l, listenIp, 443)));
  const defaultServer = group.find((s) => s.listens.some((l) => listensOn(l, listenIp, 443) && (l.flags.includes('default_server') || l.flags.includes('default')))) || null;

  // Position of our file in load order: files of the same directory load sorted by name.
  const files = parsed.files.filter((f) => !ours(f));
  const dir = posix.dirname(siteFile);
  const base = posix.basename(siteFile);
  const sameDir = files.filter((f) => posix.dirname(f) === dir);
  const after = sameDir.filter((f) => posix.basename(f) > base);
  let insertAt = null; // index in `files` our file loads at; null = cannot tell
  if (parsed.files.includes(siteFile)) insertAt = parsed.files.indexOf(siteFile); // already loaded (nothing before it is ours)
  else if (after.length) insertAt = files.indexOf(after[0]);
  else if (sameDir.length) insertAt = files.indexOf(sameDir.at(-1)) + 1;
  let wouldBeFirst = null;
  if (defaultServer) wouldBeFirst = false;
  else if (insertAt !== null) {
    const before = group.filter((s) => files.indexOf(s.file) < insertAt);
    wouldBeFirst = before.length === 0;
  }

  const hosts = [`${controlLabel}.${baseDomain}`, `${sampleLabel}.${baseDomain}`, `a1.${baseDomain}`];
  const conflicts = [];
  const unsure = [];
  const underBase = [];
  for (const s of group) {
    for (const name of s.names) {
      const plainExact = !name.startsWith('~') && !name.includes('*') && !name.startsWith('.');
      for (const h of hosts) {
        const m = nameMatches(name, h);
        if (m === null) { unsure.push({ file: s.file, name }); break; }
        if (m) { conflicts.push({ file: s.file, name, host: h }); break; }
      }
      if (plainExact && name.endsWith(`.${baseDomain}`) && !conflicts.some((c) => c.file === s.file && c.name === name)) {
        underBase.push({ file: s.file, name });
      }
    }
  }

  const foreignZones = [];
  for (const [file, ws] of parsed.words) {
    if (ours(file)) continue;
    for (const w of ws) if (/(^|[=$])bestgate_/.test(w)) foreignZones.push({ file, token: w });
  }

  const wildcardOnly = parsed.servers.filter((s) => !ours(s.file) && s.listens.some((l) => l.port === 443 && l.addr === '*')).length;

  // PROXY protocol on our address:port: $remote_addr is then the balancer, unless real-IP
  // takes the client address from the PROXY header ("real_ip_header proxy_protocol").
  const proxyProtocol = group.some((s) => s.listens.some((l) => listensOn(l, listenIp, 443) && l.flags.includes('proxy_protocol')));
  const realIpFiles = [];
  for (const [file, ws] of parsed.words) {
    if (ws.some((w, i) => w === 'real_ip_header' && ws[i + 1] === 'proxy_protocol')) realIpFiles.push(file);
  }

  return {
    listeners: group, defaultServer, wouldBeFirst, after, conflicts, unsure, underBase, foreignZones, wildcardOnly,
    proxyProtocol, realIpFiles,
  };
}
