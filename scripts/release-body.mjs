// The text of a GitHub release, written from the notes the repository keeps for it
// (docs/release-notes-X.Y.Z.md, or CHANGELOG.md for a version without notes of its own), by
// .github/workflows/release.yml before it makes the release:
//
//   node scripts/release-body.mjs NOTES TAG > body.md
//
// A release's page is not a file of the repository: a relative link of the notes (../CHANGELOG.md,
// RELEASING.md#section) leads nowhere there. Each one becomes the link to that file at the release's
// tag, resolved from the notes' folder (https://github.com/btcmigrationkit/btc-migration-kit/blob/TAG/PATH,
// tree/ for a folder), its #fragment kept. A link that names a scheme (https:, mailto:), a link to a
// fragment of the page itself, and every block of code are left as they are. A relative link that
// leads out of the repository or to nothing in it is refused, each one named: no release is made
// with a dead link.

import { existsSync, readFileSync, statSync } from 'node:fs';
import { join, posix, relative, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { REPOSITORY, ROOT } from './repo-checks.mjs';

/** A tag the release workflow accepts: vX.Y.Z. */
export const TAG = /^v\d+\.\d+\.\d+$/;

/** A Markdown link's target, and its title if it has one: `](target)` or `](target "title")`. */
const LINK = /\]\(([^)\s]+)((?:\s+"[^"]*")?)\)/g;

/** What a path of the repository is: 'file', 'dir', or null when nothing is there. */
export function kindAt(path, root = ROOT) {
    const at = join(root, path);
    if (!existsSync(at)) return null;
    return statSync(at).isDirectory() ? 'dir' : 'file';
}

/**
 * The link `target` of the file `notes` (a path of the repository) as it reads on the release `tag`'s
 * page: as it is when it names a scheme or only a fragment, absolute otherwise; null when it leads out
 * of the repository or to nothing in it (`kind` says what a path of the repository is).
 */
export function absoluteLink(target, notes, tag, kind = (p) => kindAt(p)) {
    if (/^[a-z][a-z0-9+.-]*:/i.test(target) || target.startsWith('#') || target.startsWith('//')) return target;
    const hash = target.indexOf('#');
    const path = hash < 0 ? target : target.slice(0, hash);
    const fragment = hash < 0 ? '' : target.slice(hash);
    const resolved = posix.normalize(path.startsWith('/') ? `.${path}` : posix.join(posix.dirname(notes), path)).replace(/\/$/, '');
    if (resolved === '..' || resolved.startsWith('../')) return null;
    if (resolved === '.') return `${REPOSITORY}/tree/${tag}${fragment}`;
    const what = kind(resolved);
    if (what === null) return null;
    return `${REPOSITORY}/${what === 'dir' ? 'tree' : 'blob'}/${tag}/${resolved}${fragment}`;
}

/**
 * The notes `text` of the file `notes` with each relative link made absolute at `tag`, everything else
 * byte for byte. Throws, naming every one, when a relative link leads out of the repository or to
 * nothing in it, or when `tag` is not a version tag.
 */
export function releaseBody(text, notes, tag, kind = (p) => kindAt(p)) {
    if (!TAG.test(tag)) throw new Error(`release-body: ${tag} is not a version tag (vX.Y.Z)`);
    const dead = [];
    // The blocks of code, as scripts/repo-checks.mjs reads them, are the odd parts of the split.
    const body = text
        .split(/(```[\s\S]*?```)/)
        .map((part, i) =>
            i % 2 === 1
                ? part
                : part.replace(LINK, (whole, target, title) => {
                      const url = absoluteLink(target, notes, tag, kind);
                      if (url === null) {
                          dead.push(target);
                          return whole;
                      }
                      return url === target ? whole : `](${url}${title})`;
                  }),
        )
        .join('');
    if (dead.length > 0) throw new Error(`release-body: ${notes} links to nothing in the repository: ${dead.join(', ')}`);
    return body;
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
    const [file, tag] = process.argv.slice(2);
    if (!file || !tag) {
        console.error('usage: node scripts/release-body.mjs NOTES TAG');
        process.exit(2);
    }
    const notes = relative(ROOT, resolve(file)).split(sep).join('/');
    try {
        if (notes.startsWith('..')) throw new Error(`release-body: ${file} is not a file of the repository`);
        process.stdout.write(releaseBody(readFileSync(join(ROOT, notes), 'utf8'), notes, tag));
    } catch (e) {
        console.error(e.message);
        process.exit(1);
    }
}
