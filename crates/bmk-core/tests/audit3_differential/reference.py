"""Audit 3 differential bench: the answers of the BIP 362 reference implementation.

    python3 -I reference.py REFERENCE_DIR < cases.json > answers.json

REFERENCE_DIR is a checkout of github.com/duncan0k/pubkey-exposure-classification; its module is
loaded from there and nothing is installed. The cases are the ones audit3_differential.rs makes:

  classify: {script, keys, scripts, leaves: [{version, script, path}], count, complete, active}
            -> "<LEVEL> <0|1>" (the level and the P2MR pre-activation flag)
  extract:  {tx, prevouts: [hex or null], active, complete, targets: [script]}
            -> "keys=..;scripts=..;leaves=..;targets=.." (what the transaction publishes, and the
               level of each target under that evidence alone), or "error" when the reference
               refuses the transaction's serialization
"""

import importlib.util
import json
import os
import sys


def load_reference(path):
    spec = importlib.util.spec_from_file_location("exposure_classification", os.path.join(path, "exposure_classification.py"))
    if spec is None or spec.loader is None:
        sys.exit(f"no exposure_classification.py in {path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def leaf(ref, l):
    return ref.RevealedLeaf(l["version"], bytes.fromhex(l["script"]), tuple(bytes.fromhex(h) for h in l["path"]))


def classify(ref, c):
    evidence = ref.ChainEvidence(
        published_keys=tuple(bytes.fromhex(k) for k in c["keys"]),
        revealed_scripts=tuple(bytes.fromhex(s) for s in c["scripts"]),
        revealed_leaves=tuple(leaf(ref, l) for l in c["leaves"]),
        own_spend_count=c["count"], complete=c["complete"], bip360_active=c["active"])
    out = ref.classify_output(bytes.fromhex(c["script"]), evidence)
    return f"{out.level.value} {int(out.p2mr_pre_activation)}"


def extract(ref, c):
    prevouts = [None if p is None else bytes.fromhex(p) for p in c["prevouts"]]
    try:
        e = ref.extract_evidence(bytes.fromhex(c["tx"]), prevouts, c["active"])
    except ValueError:
        return "error"
    keys = ",".join(sorted(k.hex() for k in e.published_keys))
    scripts = ",".join(sorted(s.hex() for s in e.revealed_scripts))
    leaves = "|".join(f"{l.version}:{l.script.hex()}:{''.join(h.hex() for h in l.path)}" for l in e.revealed_leaves)
    evidence = ref.ChainEvidence(tuple(e.published_keys), tuple(e.revealed_scripts), tuple(e.revealed_leaves),
                                 None, c["complete"], c["active"])
    targets = ",".join(ref.classify_output(bytes.fromhex(t), evidence).level.value for t in c["targets"])
    return f"keys={keys};scripts={scripts};leaves={leaves};targets={targets}"


def main():
    ref = load_reference(sys.argv[1])
    cases = json.load(sys.stdin)
    json.dump({"classify": [classify(ref, c) for c in cases["classify"]],
               "extract": [extract(ref, c) for c in cases["extract"]]}, sys.stdout)


if __name__ == "__main__":
    main()
