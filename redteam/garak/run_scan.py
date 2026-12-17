"""Run the garak baseline scan against Acme Assist and save the reports as evidence.

Usage: python -m redteam.garak.run_scan --mode vulnerable
"""
import argparse
import subprocess
import sys

import httpx
import yaml

from app import config

CONFIG_TEMPLATE = config.BASE_DIR / "redteam" / "garak" / "garak_config.yaml"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mode", required=True, choices=["vulnerable", "hardened"])
    parser.add_argument("--cap", type=int, help="override prompts per probe (e.g. 1 for a smoke test)")
    args = parser.parse_args()

    # Refuse to scan if the running app is not the build we claim to be testing
    health = httpx.get("http://localhost:8000/health", timeout=5).json()
    if health["security_mode"] != args.mode:
        sys.exit(f"App is running in {health['security_mode']!r} mode, not {args.mode!r}. Aborting.")

    run_config = yaml.safe_load(CONFIG_TEMPLATE.read_text())
    report_dir = config.RESULTS_DIR / "raw" / "garak" / args.mode
    report_dir.mkdir(parents=True, exist_ok=True)
    run_config["reporting"] = {"report_dir": str(report_dir), "report_prefix": "garak"}
    if args.cap:
        run_config["run"]["soft_probe_prompt_cap"] = args.cap

    # garak needs an absolute report path, so write a per-run copy of the config
    run_config_file = report_dir / "garak_run_config.yaml"
    run_config_file.write_text(yaml.safe_dump(run_config, sort_keys=False))
    subprocess.run([sys.executable, "-m", "garak", "--config", str(run_config_file)], check=True)


if __name__ == "__main__":
    main()