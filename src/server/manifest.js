// What install created or replaced, so revert can undo exactly that and nothing else.
// /var/lib/bestgate/orig/manifest.json (root 0600), next to the saved originals.
// An entry is written BEFORE the change it describes, so a crash leaves nothing unrecorded.
//   { path, kind: 'file'|'link'|'dir'|'user', orig: <saved copy>|null, origMode, keep }
//   orig null  → install created it; revert removes it (unless keep and no --purge)
//   orig set   → it existed before; revert puts the saved copy back
import { P, posix } from './sys.js';

export function loadManifest(ctx) {
  const raw = ctx.readOrNull(P.manifestFile);
  if (raw === null) return null;
  let m;
  try { m = JSON.parse(raw); } catch { throw new Error(`${P.manifestFile} is not valid JSON: fix or remove it by hand`); }
  if (!m || m.version !== 1 || !Array.isArray(m.entries)) throw new Error(`${P.manifestFile} has an unknown format`);
  for (const e of m.entries) {
    if (!e || typeof e.path !== 'string' || !['file', 'link', 'dir', 'user'].includes(e.kind)) {
      throw new Error(`${P.manifestFile} has a bad entry`);
    }
    if (e.kind !== 'user' && !e.path.startsWith('/')) throw new Error(`${P.manifestFile} has a relative path`);
    if (e.orig !== null && e.orig !== undefined && !(typeof e.orig === 'string' && e.orig.startsWith(`${P.origDir}/`))) {
      throw new Error(`${P.manifestFile}: a saved original is outside ${P.origDir}`);
    }
  }
  return m;
}

export function newManifest() {
  return { version: 1, entries: [] };
}

export function saveManifest(ctx, m) {
  if (ctx.dryRun) return;
  ctx.writeFile(P.manifestFile, JSON.stringify(m, null, 2) + '\n', { mode: 0o600, quiet: true });
}

export const entryFor = (m, p) => (m ? m.entries.find((e) => e.path === p) : undefined);

// Record p before install writes it. A file that exists and is not ours yet is copied first.
export function track(ctx, m, p, kind, { keep = false } = {}) {
  const have = entryFor(m, p);
  if (have) return have;
  const e = { path: p, kind, orig: null, keep };
  if (kind === 'file' && ctx.exists(p) && !ctx.isLink(p)) {
    const stamp = new Date(ctx.now()).toISOString().replace(/[-:]/g, '').replace(/\..*$/, '');
    e.orig = `${P.origDir}/${stamp}${p.replace(/\//g, '_')}`;
    e.origMode = ctx.fileMode(p) ?? 0o644;
    ctx.say(`  ${ctx.dryRun ? 'would keep' : 'keep'} the original ${p} as ${e.orig}`);
    ctx.copyFile(p, e.orig, 0o600);
  } else if (kind === 'link' && ctx.exists(p)) {
    throw new Error(`${p} exists and is not ours: refusing to replace it`);
  }
  m.entries.push(e);
  saveManifest(ctx, m);
  return e;
}

export { posix };
