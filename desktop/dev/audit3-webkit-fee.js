// Run in the window's page (audit3-webkit.swift): a person's migration up to the plan, then each text
// of `typed` put in the fee rate field through the web view's own text input (the editing command a
// key press ends in), and the plan made. The case's facts are put where a facts file's would be: only
// the file chooser is skipped. Returns, for each text: what the field holds, the rate of the plan made
// (null when none was made) and the refusal shown. Then the same in the custodian's plan form (its
// report and facts put where its two files would be), which has no check of its own before the kit.
const { network, wallet, facts, maxFee, typed } = JSON.parse(input);
const until = async (f, what) => {
  for (let i = 0; i < 400; i += 1) {
    if (f()) return;
    await new Promise((r) => setTimeout(r, 50));
  }
  throw new Error(`timeout: ${what}`);
};
await until(() => window.kitWindow, `the window's page (${document.readyState}, ${document.querySelectorAll('#app *').length} elements drawn)`);
const k = window.kitWindow;
const p = k.personal;
const click = (selector) => {
  const el = document.querySelector(selector);
  if (!el) throw new Error(`no ${selector}`);
  el.click();
};
click('[data-mode="personal"]');
click(`[data-network="${network}"]`);
const area = document.querySelector('[data-input="wallet-text"]');
area.value = wallet;
area.dispatchEvent(new Event('input'));
click('[data-action="read-wallet"]');
await until(() => p.wallet && !k.state.busy, 'the wallet');
p.facts = facts;
p.source = { kind: 'file', label: null };
const scanned = await k.rpc('scan', { network, descriptors: p.wallet.descriptors.map((d) => d.descriptor), facts, gap_limit: 20 });
p.report = { text: scanned.report, value: JSON.parse(scanned.report) };
p.step = 'migrate-plan';
k.render();
const out = [];
for (const text of typed) {
  const cap = document.querySelector('[data-input="max-fee"]');
  cap.value = maxFee;
  cap.dispatchEvent(new Event('input'));
  const field = document.querySelector('[data-input="fee-rate"]');
  field.focus();
  field.select();
  document.execCommand('insertText', false, text);
  const value = field.value;
  click('[data-action="make-personal-plan"]');
  await until(() => !k.state.busy, 'the plan');
  out.push({ typed: text, value, rate: p.plan?.value?.context?.fee_rate_sat_vb ?? null, refused: k.state.error?.message ?? null });
}
// The amounts of the plan's card, as this system's web view writes them.
const amounts = [...document.querySelectorAll('main .metric .v')].map((el) => el.textContent);
click('[data-action="change-mode"]');
click('[data-mode="custody"]');
const s = k.state;
s.files.report = { name: 'report.json', text: scanned.report };
s.files.facts = { name: 'facts.json', text: facts };
s.step = 'plan';
s.planTab = 'make';
k.render();
const set = (key, text) => {
  const el = document.querySelector(`[data-input="${key}"]`);
  el.value = text;
  el.dispatchEvent(new Event('input'));
};
const custody = [];
for (const text of typed) {
  set('descriptors', wallet);
  set('destination', wallet.trim().split('\n').pop());
  set('max_fee', maxFee);
  const field = document.querySelector('[data-input="fee_rate"]');
  field.focus();
  field.select();
  document.execCommand('insertText', false, text);
  const value = field.value;
  s.plan = null;
  click('[data-action="make-plan"]');
  await until(() => !s.busy, "the custodian's plan");
  custody.push({ typed: text, value, rate: s.plan?.value?.context?.fee_rate_sat_vb ?? null, refused: s.plan ? null : s.error?.message ?? null });
}
return JSON.stringify({ language: navigator.language, out, custody, amounts });
