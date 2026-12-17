// Every page of a folder is also served at its address without the closing slash (`/fr`, not only
// `/fr/`), by a copy of it named after the folder (`fr.html`): a visitor who arrives from outside on
// `/fr` reads the page at once, instead of a redirect that a browser's protection took for the mark
// of a malicious site (Norton, 2026-12-17). The copy is the same file, so each of its links must lead
// to the same place from both addresses.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { NOT_FOUND_PAGE, SITE, bareAliasOf, build, homeLinkOf, isPageFile, pathOf, tree } from './build.mjs';
import { LANGUAGES } from './i18n/check.mjs';

const INDEX_FILE = 'index.html';
const ROOT_INDEX = INDEX_FILE;
/** The attributes whose value is an address the browser resolves against the page's own. */
const LINK_ATTRIBUTE_PATTERN = /\s(?:href|src|poster)="([^"]*)"/g;

let siteDirectory;
let siteFiles;
test.before(() => {
  siteDirectory = join(mkdtempSync(join(tmpdir(), 'bmk-web-bare-')), 'dist');
  build(siteDirectory);
  siteFiles = tree(siteDirectory);
});
test.after(() => rmSync(join(siteDirectory, '..'), { recursive: true, force: true }));

/** Every page written as a folder's index, the root's own excepted: the folder, as `fr/learn/`. */
function folderPages() {
  const folders = [];
  for (const path of siteFiles.keys()) {
    const isFolderIndex = path.endsWith(`/${INDEX_FILE}`);
    if (isFolderIndex) {
      folders.push(path.slice(0, -INDEX_FILE.length));
    }
  }
  return folders.sort();
}

/**
 * The addresses a page links to, as written in it, those within the page itself (`#check`) excepted:
 * from either address they stay on the page the visitor reads.
 */
function linksOutOf(html) {
  const links = [];
  for (const match of html.matchAll(LINK_ATTRIBUTE_PATTERN)) {
    const link = match[1];
    const isWithinThePage = link.startsWith('#');
    if (!isWithinThePage) {
      links.push(link);
    }
  }
  return links;
}

/** The address a link leads to from a page read at `pageUrl`. */
function resolvedFrom(pageUrl, link) {
  return new URL(link, pageUrl).href;
}

test('PASSING: every folder page has its copy at the address without the slash, byte for byte', () => {
  const folders = folderPages();
  assert.ok(folders.length > LANGUAGES.length, 'every language has more than one page');
  for (const folder of folders) {
    const alias = bareAliasOf(folder);
    const page = siteFiles.get(`${folder}${INDEX_FILE}`);
    const copy = siteFiles.get(alias);
    assert.ok(copy, `${alias} is written for ${folder}`);
    assert.ok(copy.equals(page), `${alias} is ${folder}${INDEX_FILE}`);
  }
});

test('BREAKING: the root has no address without a slash, and no copy is written for it', () => {
  assert.equal(bareAliasOf(''), null);
  assert.equal(bareAliasOf('/'), null);
  assert.equal(siteFiles.has('.html'), false);
  assert.equal(homeLinkOf('en', ''), './', 'the English home page never links to an empty address');
});

test('NEUTRAL: a copy is not a page of its own, so every check of every page reads each page once', () => {
  for (const folder of folderPages()) {
    assert.equal(isPageFile(`${folder}${INDEX_FILE}`), true, folder);
    assert.equal(isPageFile(bareAliasOf(folder)), false, bareAliasOf(folder));
  }
  assert.equal(isPageFile(ROOT_INDEX), true);
  assert.equal(isPageFile(NOT_FOUND_PAGE), true);
});

test('NEUTRAL: the copies change neither the canonical address, nor the sitemap, nor the 404 page', () => {
  for (const lang of LANGUAGES.filter((code) => code !== 'en')) {
    const copy = siteFiles.get(bareAliasOf(pathOf(lang))).toString('utf8');
    assert.ok(copy.includes(`<link rel="canonical" href="${SITE}/${pathOf(lang)}">`), lang);
  }
  const sitemap = siteFiles.get('sitemap.xml').toString('utf8');
  assert.equal(sitemap.includes('.html'), false, 'the sitemap names each page by its folder only');
  assert.ok(siteFiles.has('404.html'));
});

test('INVERSE: read at its address with the slash, every page still links where it did', () => {
  for (const lang of LANGUAGES) {
    const homeUrl = `${SITE}/${pathOf(lang)}`;
    const html = siteFiles.get(`${pathOf(lang)}${INDEX_FILE}`).toString('utf8');
    const logoLink = html.match(/class="logo" href="([^"]*)"/)[1];
    assert.equal(resolvedFrom(homeUrl, logoLink), homeUrl, `${lang}: the logo leads home`);
  }
  assert.ok(siteFiles.has(ROOT_INDEX));
});

test('DERIVED: every link of every copy leads to the same place from both addresses', () => {
  const mismatches = [];
  for (const folder of folderPages()) {
    const slashUrl = `${SITE}/${folder}`;
    const bareUrl = `${SITE}/${folder.replace(/\/$/, '')}`;
    const html = siteFiles.get(bareAliasOf(folder)).toString('utf8');
    for (const link of linksOutOf(html)) {
      const fromSlash = resolvedFrom(slashUrl, link);
      const fromBare = resolvedFrom(bareUrl, link);
      const isSamePlace = fromSlash === fromBare;
      if (!isSamePlace) {
        mismatches.push(`${folder}: "${link}" gives ${fromSlash} and ${fromBare}`);
      }
    }
  }
  assert.deepEqual(mismatches, []);
});

test('DERIVED: the home link written as "./", the way it was, would lead the copy elsewhere', () => {
  const frenchFolder = pathOf('fr');
  const bareUrl = `${SITE}/${frenchFolder.replace(/\/$/, '')}`;
  const formerHomeLink = './';
  assert.notEqual(resolvedFrom(bareUrl, formerHomeLink), `${SITE}/${frenchFolder}`);
  assert.equal(resolvedFrom(bareUrl, homeLinkOf('fr', '../')), `${SITE}/${frenchFolder}`);
});
