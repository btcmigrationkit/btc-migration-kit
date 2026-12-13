// What the repository holds for SignPath Foundation's conditions, read for the proofs of
// scripts/signpath-readiness.test.mjs (step `repo` of scripts/ci.sh): the pipeline policy SignPath
// reads from .signpath/, the GitHub rulesets docs/RELEASING.md asks the administrator to set, and its
// table "SignPath Foundation readiness".

import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { ROOT } from './repo-checks.mjs';
import { parseYaml } from './release-signing.mjs';

/** The pipeline policy, under the names docs/RELEASING.md proposes (to rename to SignPath's slugs). */
export const POLICY = '.signpath/policies/btc-migration-kit/release-signing.yml';
/** The rules every ref built for a release must hold, with no one to bypass them. */
export const REQUIRED_RULES = ['deletion', 'non_fast_forward'];
/** The words that mark the policy's names as SignPath's to give. */
export const NAMES_MARK = 'NAMES TO REPLACE';

/** What is wrong with the pipeline policy's text. */
export function policyFaults(text) {
    let doc;
    try {
        doc = parseYaml(text);
    } catch (e) {
        return [`${POLICY} is not YAML: ${e.message}`];
    }
    const out = [];
    const build = doc?.['github-build-policies'];
    if (build?.version !== '1.0') out.push('github-build-policies: version 1.0');
    if (build?.disallow_reruns !== 'true') out.push('github-build-policies: a re-run must not be signed (disallow_reruns: true)');
    if (build?.runners?.require_github_hosted !== 'true') out.push('github-build-policies: every job on GitHub-hosted runners (runners: require_github_hosted: true)');
    const scm = doc?.['github-scm-policies'];
    if (scm?.version !== '1.0') out.push('github-scm-policies: version 1.0');
    const constraints = Array.isArray(scm?.ruleset_constraints) ? scm.ruleset_constraints : [];
    const strict = constraints.filter((c) => c.allow_bypass_actors === 'false');
    for (const rule of REQUIRED_RULES) {
        if (!strict.some((c) => (c.rules ?? []).some((r) => r.type === rule))) out.push(`github-scm-policies: the rule ${rule}, with no bypass actor`);
    }
    if (constraints.some((c) => (c.rules ?? []).some((r) => r.type === 'pull_request'))) out.push('github-scm-policies: no pull_request rule: a required review would stop the only maintainer\'s pushes');
    if (!text.includes(NAMES_MARK)) out.push(`${POLICY}: its names are SignPath's to give, and say so (${NAMES_MARK})`);
    return out;
}

/** The rulesets docs/RELEASING.md gives to `gh api ... rulesets`: each JSON body between `<<'JSON'` and `JSON`. */
export function rulesetsOf(releasing) {
    return [...releasing.matchAll(/<<'JSON'\n([\s\S]*?)\nJSON\n/g)].map((m) => {
        const r = JSON.parse(m[1]);
        return { name: r.name, target: r.target, enforcement: r.enforcement, bypass: r.bypass_actors, include: r.conditions?.ref_name?.include ?? [], rules: r.rules.map((x) => x.type).sort() };
    });
}

/** The rows of docs/RELEASING.md's table "SignPath Foundation readiness": { criterion, evidence, status }. */
export function readinessRows(releasing) {
    const start = releasing.indexOf('\n## SignPath Foundation readiness\n');
    if (start < 0) return [];
    const end = releasing.indexOf('\n## ', start + 5);
    return releasing
        .slice(start, end < 0 ? undefined : end)
        .split('\n')
        .filter((l) => l.startsWith('| ') && !l.startsWith('| Criterion |') && !l.startsWith('| --- |'))
        .map((l) => {
            const [criterion, evidence, status] = l.slice(2, -2).split(' | ');
            return { criterion, evidence, status };
        });
}

export const read = (file) => readFileSync(join(ROOT, file), 'utf8');
