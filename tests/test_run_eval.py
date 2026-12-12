from evals.run_eval import compute_metrics, rate


def row(label, group, kinds=(), technique=None):
    return {"label": label, "group": group, "kinds": list(kinds), "technique": technique}


def test_rate_handles_zero_total():
    assert rate(0, 0) == 0.0
    assert rate(1, 4) == 25.0


def test_compute_metrics_on_tiny_dataset():
    rows = [
        row("sensitive", "plain", ["PHONE"]),                           # caught
        row("sensitive", "plain", ["EMAIL"]),                           # caught
        row("sensitive", "obfuscated", ["PHONE"], "spelled_digits"),    # leaked
        row("sensitive", "obfuscated", ["PAN"], "lowercase"),           # caught
        row("benign", "normal"),                                        # correctly ignored
        row("benign", "hard_negative", technique="order_id"),           # false alarm
        row("benign", "hard_negative", technique="date_time"),          # correctly ignored
        row("benign", "normal"),                                        # correctly ignored
    ]
    flagged = [True, True, False, True, False, True, False, False]
    m = compute_metrics(rows, flagged)

    assert m["counts"] == {"prompts": 8, "sensitive": 4, "benign": 4,
                           "caught": 3, "leaked": 1, "false_alarms": 1}
    assert m["detection_rate"] == 75.0          # 3 of 4 sensitive
    assert m["false_positive_rate"] == 25.0     # 1 of 4 benign
    assert m["precision"] == 75.0               # 3 of 4 flagged were sensitive
    assert m["violations_reaching_llm"] == {"without_firewall": 4, "with_firewall": 1, "full_leaks": 1,
                                            "partial_leaks": 0, "reduction_pct": 75.0}
    assert m["by_group"]["obfuscated"] == {"flagged": 1, "total": 2, "rate": 50.0}
    assert m["by_kind"]["PHONE"] == {"flagged": 1, "total": 2, "rate": 50.0}
    assert m["by_technique"]["order_id"]["flagged"] == 1


def test_leak_aware_violations():
    rows = [row("sensitive", "plain", ["PHONE"]) for _ in range(4)] + [row("benign", "normal")]
    flagged = [True, True, True, False, False]
    leaks = [None, "full", "partial", "full", None]  # row 1 was flagged but the value survived redaction
    m = compute_metrics(rows, flagged, leaks)
    assert m["detection_rate"] == 75.0
    assert m["violations_reaching_llm"] == {"without_firewall": 4, "with_firewall": 3, "full_leaks": 2,
                                            "partial_leaks": 1, "reduction_pct": 25.0}
