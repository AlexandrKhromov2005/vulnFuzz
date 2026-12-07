#!/usr/bin/env python3
import json
import pathlib
import sys


def normalized_effect(effect):
    normalized = {
        key: effect.get(key)
        for key in ("kind", "attribution", "data_hex", "digest", "truncated")
    }
    if effect["kind"] == "process":
        normalized["data_hex"] = None
        normalized["digest"] = None
    return normalized


def normalized_episode(path):
    episode = json.loads(path.read_text())
    return {
        "scenario_id": episode["scenario_id"],
        "outcome": episode["outcome"],
        "errors": [error["kind"] for error in episode["errors"]],
        "steps": [
            {
                "action_index": step["action_index"],
                "outcome": step["outcome"],
                "process_created": step.get("process_created"),
                "errors": [error["kind"] for error in step["errors"]],
                "effects": [normalized_effect(effect) for effect in step["effects"]],
                "coverage": None
                if step.get("coverage") is None
                else {
                    "covered_blocks": step["coverage"]["covered_blocks"],
                    "unknown_overflow": step["coverage"]["unknown_overflow"],
                    "quality": step["coverage"]["quality"],
                    "errors": [
                        error["kind"] for error in step["coverage"]["errors"]
                    ],
                },
            }
            for step in episode["steps"]
        ],
    }


def normalized_summary(path):
    summary = json.loads(path.read_text())
    for group in ("mutation_arms", "dse_arms"):
        for arm in summary.get(group, []):
            arm.pop("wall_time_ms", None)
            arm.pop("solver_time_ms", None)
    return summary


def compare_trees(left, right, relative):
    left_paths = sorted((left / relative).glob("*.json"))
    right_paths = sorted((right / relative).glob("*.json"))
    assert [path.name for path in left_paths] == [path.name for path in right_paths]
    for left_path, right_path in zip(left_paths, right_paths):
        if relative == "episodes" or relative.endswith("/episodes"):
            assert normalized_episode(left_path) == normalized_episode(right_path), (
                left_path,
                right_path,
            )
        else:
            assert json.loads(left_path.read_text()) == json.loads(right_path.read_text()), (
                left_path,
                right_path,
            )


def normalized_dse(path):
    attempt = json.loads(path.read_text())
    attempt.get("solver", {}).pop("duration_ms", None)
    return attempt


def main():
    if len(sys.argv) != 3:
        raise SystemExit(f"usage: {sys.argv[0]} FIRST_RUN SECOND_RUN")
    left, right = map(pathlib.Path, sys.argv[1:])
    assert normalized_summary(left / "comparison.json") == normalized_summary(
        right / "comparison.json"
    )
    for arm in ("mutation-seed-0", "mutation-seed-1", "dse-seed-0", "dse-seed-1"):
        for relative in ("episodes", "scenarios", "failures", "reports"):
            compare_trees(left, right, f"{arm}/{relative}")
        if arm.startswith("dse-"):
            for name in ("dse-candidate.json", "dse-candidate-scenario.json", "dse-attempt.json"):
                assert normalized_dse(left / arm / name) == normalized_dse(right / arm / name), (
                    left / arm / name,
                    right / arm / name,
                )
    print(
        "repeat matches: budgets, seeds, target blocks, outcomes, normalized effects, "
        "coverage quality, failures, reports and DSE attempts; wall/solver time, ASLR-dependent unmapped VAs and "
        "transport process/mapping identities are excluded"
    )


if __name__ == "__main__":
    main()
