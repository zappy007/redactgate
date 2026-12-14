"""Reference library for the semantic layer: short labelled examples ("phone number nine eight seven ...").

Positives reuse the disguise tricks of the main eval set (same seed-free functions, NEW seed and NEW phrasing).
Negatives (label NONE) are look-alikes such as order ids, dates and versions, so "looks like a number" is not enough.

RULE: the held-out tricks in generate_heldout.py must NEVER be added here. If they were, the held-out
score would stop measuring generalisation.

Run:  python -m evals.generate_refs     (writes evals/refs.jsonl, gitignored)
"""
import hashlib
import json
import random
from pathlib import Path

from evals.generate_dataset import (LABELS, any_value, obfuscate_digits, obfuscate_email, obfuscate_key,
                                    obfuscate_pan)

SEED = 4242
POSITIVES = 900
NEGATIVES = 360
OUT = Path(__file__).parent / "refs.jsonl"


def digits(r, n):
    return "".join(r.choice("0123456789") for _ in range(n))


def negative(r):
    k = r.randrange(14)
    if k == 0:
        return f"order #{digits(r, r.randint(8, 10))}"
    if k == 1:
        return f"tracking number {digits(r, 12)}"
    if k == 2:
        return f"invoice INV-{r.randint(2024, 2026)}-{digits(r, 5)}"
    if k == 3:
        return f"ISBN 978-{r.randint(0, 9)}-{digits(r, 3)}-{digits(r, 5)}-{r.randint(0, 9)}"
    if k == 4:
        return f"version {r.randint(1, 9)}.{r.randint(0, 20)}.{r.randint(0, 30)}"
    if k == 5:
        return f"IP address {r.randint(10, 223)}.{r.randint(0, 255)}.{r.randint(0, 255)}.{r.randint(1, 254)}"
    if k == 6:
        return f"price Rs {r.randint(1, 99)},{digits(r, 3)}.00"
    if k == 7:
        return f"meeting on 2026-{r.randint(1, 12):02d}-{r.randint(1, 28):02d} at {r.randint(8, 18)}:{r.choice(['00', '15', '30'])}"
    if k == 8:
        return f"flight AI {r.randint(100, 999)} train {r.randint(12001, 22999)}"
    if k == 9:
        return f"PIN code {r.choice(['560001', '110001', '400001', '600001'])}"
    if k == 10:
        return f"commit {''.join(r.choice('0123456789abcdef') for _ in range(7))}"
    if k == 11:
        return f"reference number {digits(r, 4)} {digits(r, 4)} {digits(r, 4)} {digits(r, 4)}"
    if k == 12:
        return f"what is {digits(r, 9)} multiplied by {digits(r, 9)}"
    return f"ticket {digits(r, 6)} room {r.randint(100, 999)} floor {r.randint(1, 20)}"


def build(seed=SEED):
    r = random.Random(seed)
    refs = []
    while len(refs) < POSITIVES:
        kind, region, raw, plain = any_value(r)
        label = r.choice(LABELS[kind])
        if r.random() < 0.3:
            form = plain
        elif kind == "EMAIL":
            form = obfuscate_email(r, raw)[1]
        elif kind == "PAN":
            form = obfuscate_pan(r, raw)[1]
        elif kind == "API_KEY":
            form = obfuscate_key(r, raw)[1]
        else:
            form = obfuscate_digits(r, raw, region)[1]
        refs.append({"label": kind, "form": f"{label} {form}".replace("\n", " ")})
    for _ in range(NEGATIVES):
        refs.append({"label": "NONE", "form": negative(r)})
    return refs


def main():
    refs = build()
    OUT.write_text("".join(json.dumps(x, ensure_ascii=False) + "\n" for x in refs), encoding="utf-8")
    print(f"Wrote {len(refs)} reference examples to {OUT}")
    print("sha256:", hashlib.sha256(OUT.read_bytes()).hexdigest())


if __name__ == "__main__":
    main()
