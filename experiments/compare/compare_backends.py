#!/usr/bin/env python3
import json
import pathlib
import sys


def load_episode(root, seed):
    episode_id = f"episode-{seed * 1_000_000 + 1:016d}"
    path = root / f"mutation-seed-{seed}" / "episodes" / f"{episode_id}.json"
    return json.loads(path.read_text())


def normalized_baseline(episode):
    return {
        "outcome": episode["outcome"],
        "steps": [
            {
                "action_index": step["action_index"],
                "outcome": step["outcome"],
                "covered_blocks": step["coverage"]["covered_blocks"],
                "quality": step["coverage"]["quality"],
                "output": [
                    (effect["kind"], effect.get("data_hex"))
                    for effect in step["effects"]
                    if effect["kind"] in ("stdout", "stderr")
                ],
            }
            for step in episode["steps"]
            if step.get("coverage") is not None
        ],
    }


def main():
    if len(sys.argv) not in (3, 4):
        raise SystemExit(f"usage: {sys.argv[0]} SYSTEM_RUN USER_RUN [OUTPUT_JSON]")
    system_root, user_root = map(pathlib.Path, sys.argv[1:3])
    system_summary = json.loads((system_root / "comparison.json").read_text())
    user_summary = json.loads((user_root / "comparison.json").read_text())
    assert system_summary["mutation_arms"][0]["target_sha256"] == user_summary["mutation_arms"][0]["target_sha256"]
    assert system_summary["common_analysis_revision"] == user_summary["common_analysis_revision"]
    seeds = [arm["seed"] for arm in system_summary["mutation_arms"]]
    results = []
    for seed in seeds:
        system = normalized_baseline(load_episode(system_root, seed))
        user = normalized_baseline(load_episode(user_root, seed))
        comparable_system = {**system, "steps": [{**step, "quality": None} for step in system["steps"]]}
        comparable_user = {**user, "steps": [{**step, "quality": None} for step in user["steps"]]}
        assert comparable_system == comparable_user, f"normalized system/user baseline differs for seed {seed}"
        assert all(step["quality"] != "invalid" for step in system["steps"] + user["steps"])
        results.append({
            "seed": seed,
            "covered_blocks": sum(len(step["covered_blocks"]) for step in system["steps"]),
            "system_quality": [step["quality"] for step in system["steps"]],
            "user_quality": [step["quality"] for step in user["steps"]],
            "matched": True,
        })
    report = {
        "schema_version": 1,
        "target_sha256": system_summary["mutation_arms"][0]["target_sha256"],
        "analysis_revision": system_summary["common_analysis_revision"],
        "comparison": "initial spawn/stdin episode; transport identities and coverage quality metadata excluded",
        "seeds": results,
    }
    encoded = json.dumps(report, indent=2) + "\n"
    if len(sys.argv) == 4:
        pathlib.Path(sys.argv[3]).open("x", encoding="utf-8").write(encoded)
    print(encoded, end="")


if __name__ == "__main__":
    main()
