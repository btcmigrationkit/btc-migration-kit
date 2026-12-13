// The package's entry under Node.js (the "node" condition of package.json): the module is read from
// the package's own folder and instantiated at import, so that its functions can be called at once.
// The default export, the module's initialization function, is kept: it returns at once here, so the
// same code runs in a browser, where it fetches the module, and under Node.js.

import { readFileSync } from 'node:fs';
import { initSync } from './pkg/bmk_wasm.js';

initSync({ module: readFileSync(new URL('./pkg/bmk_wasm_bg.wasm', import.meta.url)) });

export { default, initSync, classify_address, kit_info, parse_addresses, scan_address_list } from './pkg/bmk_wasm.js';
