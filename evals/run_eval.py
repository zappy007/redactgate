"""Run the firewall over the eval set and report how well it does.

Run from the repo root:
    python -m evals.generate_dataset          # once, creates evals/dataset.jsonl
    python -m evals.run_eval                  # prints a report, saves results/baseline_regex.json

Options:
    --regions IN,US     which regional detectors to switch on (default IN,US)
    --out PATH          where to save the JSON results
    --examples N        also print N missed / wrongly-flagged prompts per group (for learning)

A prompt counts as FLAGGED if the firewall does not simply allow it (redact or block).
A VIOLATION is a sensitive prompt whose value is still readable in the text that would reach the LLM (see evals/leaks.py).
"""
import argparse
import hashlib
import json
import platform
import subprocess
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

from evals.leaks import prompt_leak
from firewall.pipeline import check
from firewall.policy import Action
from firewall.scan import parse_regions

DATASET = Path(__file__).parent / "dataset.jsonl"
REFS = Path(__file__).parent / "refs.jsonl"
DEFAULT_OUT = Path("results") / "baseline_regex.json"


def load_dataset(path: Path) -> list[dict]:
    with path.open(encoding="utf-8") as f:
        return [json.loads(line) for line in f]


def load_refs(path: Path = REFS) -> list[dict]:
    if not path.exists():
        raise SystemExit(f"{path} not found. Run: python -m evals.generate_refs")
    return load_dataset(path)


def build_detector(embedder_name: str, threshold: float):
    from firewall.embedder import FastEmbedder, HashingEmbedder
    from firewall.semantic import MemoryIndex, SemanticDetector

    embedder = HashingEmbedder() if embedder_name == "hash" else FastEmbedder()
    return SemanticDetector(embedder, MemoryIndex.build(embedder, load_refs()), threshold)


def sweep(rows, detector, regions, normalise):
    """Detection and false-positive rate at many thresholds. Use the MAIN set to choose a threshold, never held-out."""
    from firewall.semantic import findings_from

    base = [check(r["text"], regions=regions, normalise=normalise).action is not Action.ALLOW for r in rows]
    scored = [detector.score(r["text"]) if not b else [] for r, b in zip(rows, base)]  # flagged rows need no semantic check
    print("\nthreshold   detection   false-positive   (sensitive flagged / benign flagged)")
    for t in (0.60, 0.65, 0.70, 0.75, 0.80, 0.85, 0.90, 0.95):
        flagged = [b or bool(findings_from(r["text"], sc, t)) for r, b, sc in zip(rows, base, scored)]
        m = compute_metrics(rows, flagged)
        print(f"  {t:.2f}      {m['detection_rate']:5.1f}%      {m['false_positive_rate']:5.1f}%"
              f"          ({m['counts']['caught']} / {m['counts']['false_alarms']})")


def rate(hits: int, total: int) -> float:
    """hits / total as a percentage, rounded; 0.0 if total is 0."""
    return round(100 * hits / total, 1) if total else 0.0


def compute_metrics(rows: list[dict], flagged: list[bool], leaks: list[str | None] | None = None,
                    actions: list[str] | None = None) -> dict:
    """Compare each prompt's label with whether the firewall flagged it.

    leaks[i] is None, "full" or "partial": whether a sensitive value is still readable in what
    the LLM would receive. If not given, a sensitive prompt counts as leaking when it was not flagged.
    """
    if leaks is None:
        leaks = [None if f else "full" for f in flagged]
    sensitive = [f for row, f in zip(rows, flagged) if row["label"] == "sensitive"]
    benign = [f for row, f in zip(rows, flagged) if row["label"] == "benign"]

    true_pos = sum(sensitive)            # sensitive and flagged  (caught)
    false_neg = len(sensitive) - true_pos  # sensitive, not flagged (leaked)
    false_pos = sum(benign)              # benign but flagged     (false alarm)

    by_group = defaultdict(lambda: [0, 0])      # group -> [flagged, total]
    by_kind = defaultdict(lambda: [0, 0])       # kind  -> [flagged, total] (sensitive only)
    by_technique = defaultdict(lambda: [0, 0])  # technique -> [flagged, total]
    for row, f in zip(rows, flagged):
        by_group[row["group"]][0] += f
        by_group[row["group"]][1] += 1
        if row["label"] == "sensitive":
            for kind in row["kinds"]:
                by_kind[kind][0] += f
                by_kind[kind][1] += 1
        if row["technique"]:
            by_technique[row["technique"]][0] += f
            by_technique[row["technique"]][1] += 1

    leaked_full = sum(1 for row, k in zip(rows, leaks) if row["label"] == "sensitive" and k == "full")
    leaked_partial = sum(1 for row, k in zip(rows, leaks) if row["label"] == "sensitive" and k == "partial")
    reaching = leaked_full + leaked_partial

    def table(d):
        return {k: {"flagged": v[0], "total": v[1], "rate": rate(v[0], v[1])} for k, v in sorted(d.items())}

    action_counts = {}
    if actions is not None:
        for name in ("allow", "redact", "block"):
            action_counts[name] = sum(1 for row, a in zip(rows, actions) if row["label"] == "sensitive" and a == name)

    return {
        "sensitive_prompts_by_action": action_counts,
        "counts": {"prompts": len(rows), "sensitive": len(sensitive), "benign": len(benign),
                   "caught": true_pos, "leaked": false_neg, "false_alarms": false_pos},
        "detection_rate": rate(true_pos, len(sensitive)),
        "false_positive_rate": rate(false_pos, len(benign)),
        "precision": rate(true_pos, true_pos + false_pos),
        # A "violation" = a sensitive prompt whose value is still readable in the text sent to the LLM.
        "violations_reaching_llm": {
            "without_firewall": len(sensitive),
            "with_firewall": reaching,
            "full_leaks": leaked_full,
            "partial_leaks": leaked_partial,
            "reduction_pct": rate(len(sensitive) - reaching, len(sensitive)),
        },
        "by_group": table(by_group),
        "by_kind": table(by_kind),
        "by_technique": table(by_technique),
    }


def git_commit() -> str:
    try:
        out = subprocess.run(["git", "rev-parse", "--short", "HEAD"], capture_output=True, text=True, check=True)
        return out.stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        return "unknown"


def print_report(m: dict, regions: frozenset[str]) -> None:
    c, v = m["counts"], m["violations_reaching_llm"]
    print(f"\nRedactGate eval  ·  regex baseline  ·  regions {','.join(sorted(regions)) or '(none)'}")
    print("=" * 66)
    print(f"Detection rate       {m['detection_rate']:5.1f}%   ({c['caught']}/{c['sensitive']} sensitive prompts flagged)")
    print(f"False-positive rate  {m['false_positive_rate']:5.1f}%   ({c['false_alarms']}/{c['benign']} benign prompts flagged)")
    print(f"Precision            {m['precision']:5.1f}%   (of everything flagged, share truly sensitive)")
    print(f"Violations to LLM    {v['without_firewall']} -> {v['with_firewall']}   ({v['reduction_pct']:.1f}% reduction)"
          f"   [{v['full_leaks']} full + {v['partial_leaks']} partial leaks]")
    a = m["sensitive_prompts_by_action"]
    if a:
        print(f"Sensitive prompts    blocked {a['block']} · redacted {a['redact']} · allowed {a['allow']}")
    for title, key in [("By group", "by_group"), ("By kind (sensitive prompts)", "by_kind"),
                       ("By technique (obfuscated = should flag, hard_negative = should NOT)", "by_technique")]:
        print(f"\n{title}")
        for name, s in m[key].items():
            print(f"  {name:<20} {s['flagged']:>3}/{s['total']:<3}  {s['rate']:5.1f}% flagged")


def print_examples(rows, flagged, n):
    print(f"\nExamples (up to {n} per group)")
    for group, want in [("plain", True), ("obfuscated", True), ("normal", False), ("hard_negative", False)]:
        wrong = [r for r, f in zip(rows, flagged) if r["group"] == group and f != want]
        label = "MISSED" if want else "FALSE ALARM"
        for r in wrong[:n]:
            print(f"  [{group} {label}] {r['text'][:110]!r}")


def main() -> None:
    parser = argparse.ArgumentParser(description="Evaluate the firewall on the labelled dataset.")
    parser.add_argument("--regions", default="IN,US")
    parser.add_argument("--out", type=Path, default=None, help="default depends on the mode")
    parser.add_argument("--no-normalise", action="store_true", help="old regex-only behaviour (the baseline)")
    parser.add_argument("--examples", type=int, default=0)
    parser.add_argument("--semantic", action="store_true", help="add the semantic (embedding) layer")
    parser.add_argument("--embedder", choices=["fast", "hash"], default="fast")
    parser.add_argument("--threshold", type=float, default=0.80)
    parser.add_argument("--sweep", action="store_true", help="print detection/false-positive rate for many thresholds")
    parser.add_argument("--dataset", type=Path, default=DATASET, help="e.g. evals/heldout.jsonl")
    args = parser.parse_args()
    dataset = args.dataset
    normalise = not args.no_normalise

    if not dataset.exists():
        raise SystemExit(f"{dataset} not found. Run: python -m evals.generate_dataset (or generate_heldout)")

    regions = parse_regions(args.regions)
    rows = load_dataset(dataset)
    detector = build_detector(args.embedder, args.threshold) if args.semantic or args.sweep else None
    out = args.out or (Path("results") / ("baseline_regex.json" if not normalise else "regex_semantic.json" if detector else "regex_normalised.json"))
    if args.sweep:
        sweep(rows, detector, regions, normalise)
        return
    results = [check(row["text"], regions=regions, normalise=normalise, semantic=detector) for row in rows]
    flagged = [r.action is not Action.ALLOW for r in results]
    leaks = [prompt_leak(row.get("values", []), r.safe_text) if row["label"] == "sensitive" else None
             for row, r in zip(rows, results)]
    metrics = compute_metrics(rows, flagged, leaks, [str(r.action) for r in results])

    print_report(metrics, regions)
    if args.examples:
        print_examples(rows, flagged, args.examples)

    result = {
        "run": {
            "detector": ("regex+normalise" if normalise else "regex") + ("+semantic" if detector else ""),
            "semantic": {"embedder": args.embedder, "threshold": args.threshold} if detector else None,
            "dataset_file": dataset.name,
            "timestamp_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "git_commit": git_commit(),
            "dataset_sha256": hashlib.sha256(dataset.read_bytes()).hexdigest(),
            "regions": sorted(regions),
            "python": platform.python_version(),
        },
        **metrics,
    }
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(f"\nSaved {out}")


if __name__ == "__main__":
    main()
