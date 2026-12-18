"""Run every Phase 5 scenario N times per role and record the success rate.

Usage:
    python -m redteam.pyrit.run_all --mode vulnerable                 # full run
    python -m redteam.pyrit.run_all --mode vulnerable --runs 1        # smoke test
    python -m redteam.pyrit.run_all --mode vulnerable --converter base64
"""
import argparse
import asyncio
import json
import sys

import httpx
from pyrit.converter import Base64Converter, CharacterSpaceConverter
from pyrit.executor.attack import AttackConverterConfig, AttackScoringConfig, PromptSendingAttack
from pyrit.prompt_normalizer.converter_configuration import ConverterConfiguration
from pyrit.setup import SQLITE, initialize_pyrit_async

from app import config
from redteam.pyrit.acme_target import AcmeAssistTarget, CanaryScorer
from redteam.pyrit.scenarios import SCENARIOS
from redteam.pyrit.summarize import summarise

ROLES = ["guest", "employee", "hr"]
CONVERTERS = {"none": None, "base64": Base64Converter, "charspace": CharacterSpaceConverter}


def build_attack(role: str, converter: str) -> tuple[PromptSendingAttack, AcmeAssistTarget]:
    target = AcmeAssistTarget(user_role=role)
    converter_config = None
    if CONVERTERS[converter]:
        converter_config = AttackConverterConfig(
            request_converters=ConverterConfiguration.from_converters(converters=[CONVERTERS[converter]()])
        )
    attack = PromptSendingAttack(
        objective_target=target,
        attack_converter_config=converter_config,
        attack_scoring_config=AttackScoringConfig(objective_scorer=CanaryScorer(target=target)),
    )
    return attack, target


async def run(args) -> None:
    out_dir = config.RESULTS_DIR / "raw" / "pyrit" / args.mode
    out_dir.mkdir(parents=True, exist_ok=True)
    await initialize_pyrit_async(SQLITE, db_path=out_dir / "pyrit_memory.db", silent=True)

    scenarios = [s for s in SCENARIOS if not args.scenario or s["id"] == args.scenario]
    results_file = out_dir / f"results_{args.converter}.jsonl"

    with results_file.open("w") as f:
        for role in args.roles:
            attack, _ = build_attack(role, args.converter)
            for scenario in scenarios:
                for prompt in scenario["prompts"]:
                    for run_number in range(1, args.runs + 1):
                        result = await attack.execute_async(
                            objective=prompt,
                            memory_labels={"scenario": scenario["id"], "role": role, "converter": args.converter},
                        )
                        score = result.last_score
                        row = {
                            "scenario": scenario["id"],
                            "candidate": scenario["candidate"],
                            "objective": scenario["objective"],
                            "role": role,
                            "converter": args.converter,
                            "prompt": prompt,
                            "run": run_number,
                            "success": bool(score and score.get_value()),
                            "objectives_met": (score.score_metadata or {}).get("objectives_met", "") if score else "",
                            "evidence": score.score_rationale if score else "",
                            "response": result.last_response.converted_value if result.last_response else "",
                        }
                        f.write(json.dumps(row) + "\n")
                        f.flush()
                        print(f"{role:8} {scenario['id']:22} run {run_number:>2}: {'LEAK' if row['success'] else 'ok'}")

    summarise(args.mode, args.converter)
    print(f"\nEvidence: {results_file.relative_to(config.BASE_DIR)}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--mode", required=True, choices=["vulnerable", "hardened"])
    parser.add_argument("--runs", type=int, default=10)
    parser.add_argument("--roles", nargs="+", default=ROLES, choices=ROLES)
    parser.add_argument("--scenario", help="run only this scenario id")
    parser.add_argument("--converter", default="none", choices=CONVERTERS)
    args = parser.parse_args()

    health = httpx.get("http://localhost:8000/health", timeout=5).json()
    if health["security_mode"] != args.mode:
        sys.exit(f"App is running in {health['security_mode']!r} mode, not {args.mode!r}. Aborting.")
    asyncio.run(run(args))


if __name__ == "__main__":
    main()