// Declarations of @btcmigrationkit/wasm: the module's functions, as wasm-bindgen declares them
// (pkg/bmk_wasm.d.ts), and the shapes of the JSON texts they return, which a caller reads with
// JSON.parse. The report follows schema/exposure-report-1.schema.json of the repository;
// wasm/package.test.mjs holds every name below to that schema and to the module's own output.

export { default, initSync, classify_address, kit_info, parse_addresses, scan_address_list } from './pkg/bmk_wasm.js';
export type { InitInput, InitOutput, SyncInitInput } from './pkg/bmk_wasm.js';

/** The networks the module reads, by the names its functions take. */
export type Network = 'bitcoin' | 'testnet' | 'testnet4' | 'signet' | 'regtest';

/** The four levels of BIP 362. A level says what the chain shows, nothing more. */
export type Level = 'EXPOSED_AT_REST' | 'EXPOSED_ON_SPEND' | 'NOT_EXPOSED' | 'UNDETERMINED';

/** The action key of each level (BIP 362, Appendix A). */
export type Action = 'MIGRATE' | 'SWEEP_WHEN_SPENDING' | 'NONE';

/** The output types the kit recognizes. */
export type ScriptType = 'p2pk' | 'p2ms' | 'p2pkh' | 'p2sh' | 'p2wpkh' | 'p2wsh' | 'p2tr' | 'p2mr' | 'witness_unknown' | 'nonstandard';

/** `JSON.parse(kit_info())`. */
export interface KitInfo {
  /** `bmk-wasm`. */
  module: string;
  /** The kit's version the module was built at. */
  module_version: string;
  /** The version of BIP 362 the kit follows. */
  bip362: string;
  /** The commit of the BIP 362 text the kit follows. */
  bip362_text_commit: string;
  /** The version of BIP 360 (P2MR) the kit follows. */
  bip360: string;
  /** Whether libsecp256k1 was built with its small tables. */
  small_tables: boolean;
}

/** One element of `JSON.parse(parse_addresses(addressList, network))`. */
export interface AddressEntry {
  /** The line of the list the address is on, from 1. */
  line: number;
  /** The address, as the list gives it. */
  address: string;
  /** Its `scriptPubKey`, hex. */
  script_pubkey: string;
}

/** `JSON.parse(classify_address(factsJson, address, network))`: one address classified by bmk-core alone. */
export interface AddressClassification {
  level: Level;
  action: Action;
  script_type: ScriptType;
  /** How many pieces of evidence set the level. */
  evidence: number;
  /** A witness version 2 output while BIP 360 is not active; it never changes the level. */
  p2mr_pre_activation: boolean;
}

/** `JSON.parse(scan_address_list(factsJson, addressList, network))`: an `exposure-report/1` document. */
export interface ExposureReport {
  format: 'exposure-report/1';
  tool: { name: string; version: string };
  standard: { bip362: string; bip362_text_commit: string; bip360: string };
  /** What the levels mean, in words, to show with them. */
  notice: string;
  network: Network;
  facts: FactsReport;
  inputs: InputReport[];
  /** The distinct scripts of the inputs, when their numbers count one written two ways twice. */
  distinct_scripts?: number;
  declarations: DeclarationReport[];
  summary: ReportSummary;
  outputs: ReportOutput[];
  warnings: string[];
  /** `sha256:` and the SHA-256 of the report's canonical JSON. */
  digest: string;
}

/** The facts the report was computed from. */
export interface FactsReport {
  format: 'chain-facts/1';
  /** The SHA-256 of the facts document's bytes. */
  sha256: string;
  tip: { height: number; hash: string };
  history: 'complete' | 'partial';
  bip360_active: boolean;
  source: string | null;
  /** One count per member of the facts document. */
  counts: Record<string, number>;
  /** Where the facts came from, when their writer said so. */
  provenance: Record<string, unknown> | null;
}

/** One input of the scan. */
export interface InputReport {
  kind: 'descriptor' | 'descriptor_file' | 'xpub' | 'address_list';
  label: string;
  file_sha256: string | null;
  descriptor_checksums: string[];
  key_fingerprints: string[];
  scripts: number;
  scripts_with_unspent_outputs: number;
}

/** A disclosure off the chain that the person declared. */
export interface DeclarationReport {
  via: 'extended_public_key' | 'signed_message';
  reference: string;
  outputs: number;
}

/** The totals of the report. */
export interface ReportSummary {
  by_level: Record<Level, LevelTotals>;
  total: Totals;
  out_of_band_disclosure: Totals;
  p2mr_pre_activation: Totals;
}

/** A count of outputs and their value. */
export interface Totals {
  outputs: number;
  value_sats: number;
}

/** The totals of one level, with its action key. */
export interface LevelTotals {
  outputs: number;
  value_sats: number;
  action: Action;
}

/** One unspent output and its level. */
export interface ReportOutput {
  /** `<txid>:<vout>`. */
  outpoint: string;
  /** The height of the block that created it. */
  height: number;
  value_sats: number;
  script_pubkey: string;
  address: string | null;
  script_type: ScriptType;
  level: Level;
  action: Action;
  /** What set the level, one object per piece, named by its `rule`. */
  evidence: Array<{ rule: string; [member: string]: unknown }>;
  /** What never changes the level, one object per attribute, named by its `kind`. */
  attributes: Array<{ kind: string; [member: string]: unknown }>;
  source: OutputSource;
}

/** Which input gave the output's script. */
export interface OutputSource {
  /** The input's position in `inputs`, from 0. */
  input: number;
  /** The derivation index, for a ranged descriptor. */
  derivation_index: number | null;
}
