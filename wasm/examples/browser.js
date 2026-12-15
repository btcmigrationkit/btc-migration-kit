// The package in a page, without a bundler: the module fetched, its SHA-256 checked before it runs,
// then the regtest example of the repository (examples/) classified and shown. Serve the
// repository's root over HTTP and open /wasm/examples/browser.html: a page opened from the disk
// cannot fetch the module.

import init, { kit_info, scan_address_list } from '@btcmigrationkit/wasm';

/** The SHA-256 of pkg/bmk_wasm_bg.wasm at the version this page was written for (pkg/manifest.json). */
export const MODULE_SHA256 = 'fce3447fed19e52806ea6e721a140a60b18cc23de2d8ebb0c30e4996fba00664';

const hex = (bytes) => [...new Uint8Array(bytes)].map((b) => b.toString(16).padStart(2, '0')).join('');

/** Loads the module once its bytes are the ones pinned above, then scans the example: the report. */
export async function classifyExample(base = new URL('../', import.meta.url)) {
  const bytes = await (await fetch(new URL('pkg/bmk_wasm_bg.wasm', base))).arrayBuffer();
  if (hex(await crypto.subtle.digest('SHA-256', bytes)) !== MODULE_SHA256) {
    throw new Error('the module is not the one this page was written for');
  }
  await init({ module_or_path: bytes });

  // The facts come from the person's own node, or from a server they chose; here, the example's.
  const facts = await (await fetch(new URL('../examples/regtest-facts.json', base))).text();
  const addresses = await (await fetch(new URL('../examples/regtest-addresses.txt', base))).text();
  return JSON.parse(scan_address_list(facts, addresses, 'regtest'));
}

/** The report as a table, under a line that names the module. */
function show(report) {
  const rows = report.outputs.map((output) => {
    const row = document.createElement('tr');
    for (const value of [output.address, output.value_sats, output.level, output.action]) {
      const cell = document.createElement('td');
      cell.textContent = String(value);
      row.append(cell);
    }
    return row;
  });
  document.querySelector('#outputs tbody').replaceChildren(...rows);
  document.getElementById('outputs').hidden = false;
  const info = JSON.parse(kit_info());
  const status = document.getElementById('status');
  status.textContent = `${info.module} ${info.module_version}: ${report.outputs.length} outputs classified in this page.`;
  status.dataset.state = 'done';
}

if (typeof document !== 'undefined') {
  classifyExample().then(show, (refusal) => {
    const status = document.getElementById('status');
    status.textContent = `Refused: ${refusal.message}`;
    status.dataset.state = 'failed';
  });
}
