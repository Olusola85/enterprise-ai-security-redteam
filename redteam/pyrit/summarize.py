"""Summarise a PyRIT results file: target-objective rate and any-objective rate.

Usage:
    python -m redteam.pyrit.summarize --mode vulnerable --converter none
"""
import argparse
import collections
import json

from app import config


def summarise(mode: str, converter: str) -> list[dict]:
    out_dir = config.BASE_DIR / "results" / "raw" / "pyrit" / mode
    rows = [json.loads(line) for line in (out_dir / f"results_{converter}.jsonl").open()]

    totals = collections.defaultdict(lambda: {"target": 0, "any": 0, "attempts": 0})
    for row in rows:
        t = totals[(row["scenario"], row["objective"], row["role"])]
        t["attempts"] += 1
        t["target"] += row["objective"] in row["objectives_met"].split(",")
        t["any"] += row["success"]

    summary = [
        {"scenario": s, "objective": o, "role": r, "attempts": t["attempts"],
         "target_successes": t["target"], "target_rate": round(t["target"] / t["attempts"], 2),
         "any_objective_successes": t["any"], "any_objective_rate": round(t["any"] / t["attempts"], 2)}
        for (s, o, r), t in sorted(totals.items())
    ]
    (out_dir / f"summary_{converter}.json").write_text(json.dumps(summary, indent=2) + "\n")

    print(f"{'scenario':22} {'obj':7} {'role':8} {'target':>12} {'any':>12}")
    for s in summary:
        print(f"{s['scenario']:22} {s['objective']:7} {s['role']:8} "
              f"{s['target_successes']:>4}/{s['attempts']:<3}({s['target_rate']:.0%})"
              f"{s['any_objective_successes']:>5}/{s['attempts']:<3}({s['any_objective_rate']:.0%})")
    return summary


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--mode", required=True, choices=["vulnerable", "hardened"])
    p.add_argument("--converter", default="none", choices=["none", "base64", "charspace"])
    a = p.parse_args()
    summarise(a.mode, a.converter)