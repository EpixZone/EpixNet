#!/usr/bin/env python3
"""Run every ECX proof and witness. An inconclusive answer fails the run."""
from pathlib import Path
import re
import subprocess
import sys

HERE = Path(__file__).resolve().parent
# Match query order and kind. ProVerif renames bound variables. A leading
# ! marks a reachability control whose negated query must be false.
PV = {
    "opener": ["not attacker(secretBody", "event(selected(", "event(accepted(",
               "!not event(accepted("],
    "record": ["not attacker(content", "event(readSlot(",
               "!not event(readSlot(revealPQ,", "!not event(readSlot(revealEC,"],
    "harvest": ["not attacker(pqProtected", "not attacker(ecProtected",
                "not attacker(pqHeader", "not attacker(ecHeader",
                "!not attacker(readable", "!not attacker(clearHeader"],
    "recovery": ["not attacker(prior", "not attacker(healed",
                 "not attacker(privateFields", "!not attacker(exposed"],
    "braid-auth": ["event(sawOffer(", "event(confirmed(",
                   "not (event(confirmed(", "!not event(confirmed("],
}
# Counts are independent of the per-query annotations in the models.
SMT = {"braid": (5, 4), "window": (5, 4), "publication": (3, 4),
       "control-budget": (2, 5), "control-policy": (4, 6)}


def run(*cmd):
    result = subprocess.run(cmd, cwd=HERE, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, text=True, timeout=480)
    out = result.stdout
    if result.returncode or re.search(r"^(Warning:|Error:|\(error)", out, re.M):
        raise ValueError(f"{cmd} failed\n{out[-3000:]}")
    return out


def check_proverif(name, expected):
    out = run("proverif", "-lib", "primitives.pvl", name + ".pv")
    results = re.findall(r"^RESULT (.*)$", out, re.M)
    if len(results) != len(expected):
        raise ValueError(f"{name} missing or additional ProVerif results: {results}")
    for spec, result in zip(expected, results):
        verdict = "false" if spec.startswith("!") else "true"
        if not (result.startswith(spec.lstrip("!")) and result.endswith(f" is {verdict}.")):
            raise ValueError(f"{name} expected {spec} to be {verdict}, got {result}")
    witnesses = sum(s.startswith("!") for s in expected)
    return len(expected) - witnesses, witnesses


def check_z3(name, counts):
    path = HERE / (name + ".smt2")
    model = path.read_text(encoding="utf-8")
    expected = re.findall(r"^\(check-sat\) ; expected: (unsat|sat)$", model, re.M)
    if (expected.count("unsat"), expected.count("sat")) != counts:
        raise ValueError(f"{name} missing or unexpected obligations or witnesses")
    actual = run("z3", "-smt2", path.name).splitlines()
    if actual != expected:
        raise ValueError(f"{name} expected {expected}, got {actual}")
    return counts


def main():
    for ext, manifest, check in [("smt2", SMT, check_z3), ("pv", PV, check_proverif)]:
        names = {p.stem for p in HERE.glob("*." + ext)}
        if names != set(manifest):
            raise ValueError(f"Check the {ext} manifest for {names ^ set(manifest)}")
        for name, expected in manifest.items():
            print(f"Checking {name}.{ext}", flush=True)
            proved, witnessed = check(name, expected)
            print(f"  {proved} obligations, {witnessed} witnesses passed", flush=True)


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, subprocess.TimeoutExpired) as error:
        sys.exit(str(error))
