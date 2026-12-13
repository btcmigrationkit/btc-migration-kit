// The text the Windows installer shows before it installs anything: the licence and the privacy
// policy, written from LICENSE-MIT and PRIVACY.md to desktop/src-tauri/installer/license-and-privacy.txt
// (step `repo` of scripts/ci.sh checks it):
//
//   node scripts/installer-text.mjs           writes the file
//   node scripts/installer-text.mjs --check   exit 1 if the file is not the one LICENSE-MIT and PRIVACY.md give
//
// Tauri's NSIS installer shows `bundle > licenseFile` on its licence page, after the welcome page and
// before the folder is chosen. desktop/src-tauri/tauri.windows.conf.json names the file for Windows
// alone: Tauri merges that file into tauri.conf.json only when it builds for Windows, so the macOS
// disk image (which would show a licence agreement when it is opened) and the Linux bundles do not
// change. The text is plain: the installer's page shows no Markdown; each paragraph is one line,
// which the page wraps to its width.

import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

export const ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)));
export const INSTALLER_TEXT = 'desktop/src-tauri/installer/license-and-privacy.txt';
export const WINDOWS_CONFIG = 'desktop/src-tauri/tauri.windows.conf.json';
const REPOSITORY = 'https://github.com/btcmigrationkit/btc-migration-kit';

/** A Markdown link's target as the plain text shows it: an address stays, a file of the repository becomes its address on GitHub. */
const target = (href) => (/^[a-z]+:/i.test(href) ? href : `${REPOSITORY}/blob/main/${href.replace(/^\.\//, '')}`);

/** One line of Markdown as plain text: no emphasis, no code marks, each link written `text (address)`. */
export function plainLine(line) {
    return line
        .replace(/\[([^\]]+)\]\(([^)\s]+)\)/g, (_, text, href) => (target(href) === text ? text : `${text} (${target(href)})`))
        .replace(/\*\*([^*]+)\*\*/g, '$1')
        .replace(/`([^`]+)`/g, '$1');
}

/**
 * Markdown as plain text: a heading in capitals (level 1 and 2) or as it is (level 3), a paragraph on
 * one line, each item of a list on one line starting with "- ", blocks separated by an empty line.
 */
export function plainText(markdown) {
    const blocks = markdown.replace(/\r\n/g, '\n').trim().split(/\n\s*\n/);
    const out = [];
    for (const block of blocks) {
        const lines = block.split('\n');
        const heading = /^(#{1,6}) (.+)$/.exec(lines[0]);
        if (heading && lines.length === 1) {
            out.push(heading[1].length <= 2 ? plainLine(heading[2]).toUpperCase() : plainLine(heading[2]));
        } else if (/^\* /.test(lines[0])) {
            const items = [];
            for (const line of lines) {
                if (/^\* /.test(line)) items.push(line.slice(2).trim());
                else items[items.length - 1] += ` ${line.trim()}`;
            }
            out.push(items.map((item) => `- ${plainLine(item)}`).join('\n'));
        } else {
            out.push(plainLine(lines.map((l) => l.trim()).join(' ')));
        }
    }
    return out.join('\n\n');
}

/** The installer's text from the MIT licence and the privacy policy. */
export function installerText(mit, privacy) {
    return [
        'BTC MIGRATION KIT',
        'Please read the licence and the privacy policy below before installing.',
        'LICENCE',
        `BTC Migration Kit is free software. You may use, copy, change and share it under the MIT licence below, or under the Apache License, Version 2.0, at your option: ${REPOSITORY}/blob/main/LICENSE-APACHE (and https://www.apache.org/licenses/LICENSE-2.0). The components of other projects it is built from, and their licences, are listed in ${REPOSITORY}/blob/main/THIRD-PARTY-NOTICES.md.`,
        plainText(mit),
        plainText(privacy),
    ].join('\n\n').concat('\n');
}

const read = (f) => readFileSync(join(ROOT, f), 'utf8');

/** What is wrong: the file missing or not the one LICENSE-MIT and PRIVACY.md give, or Windows' configuration not naming it. */
export function findings({ text = (f) => (existsSync(join(ROOT, f)) ? read(f) : null) } = {}) {
    const out = [];
    const expected = installerText(read('LICENSE-MIT'), read('PRIVACY.md'));
    const written = text(INSTALLER_TEXT);
    if (written === null) out.push(`${INSTALLER_TEXT} is missing: run node scripts/installer-text.mjs`);
    else if (written !== expected) out.push(`${INSTALLER_TEXT} is not the one LICENSE-MIT and PRIVACY.md give: run node scripts/installer-text.mjs`);
    const config = text(WINDOWS_CONFIG);
    let licenseFile = null;
    try {
        licenseFile = JSON.parse(config ?? 'null')?.bundle?.licenseFile ?? null;
    } catch {
        out.push(`${WINDOWS_CONFIG} is not JSON`);
    }
    if (licenseFile !== INSTALLER_TEXT.replace('desktop/src-tauri/', '')) out.push(`${WINDOWS_CONFIG} does not name ${INSTALLER_TEXT} as bundle > licenseFile`);
    return out;
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
    if (!process.argv.includes('--check')) writeFileSync(join(ROOT, INSTALLER_TEXT), installerText(read('LICENSE-MIT'), read('PRIVACY.md')));
    const found = findings();
    for (const f of found) console.error(`installer-text: ${f}`);
    if (found.length === 0) console.log(`installer-text: ${INSTALLER_TEXT} holds the licence and the privacy policy, and Windows' installer shows it`);
    process.exit(found.length === 0 ? 0 : 1);
}
