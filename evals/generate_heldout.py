"""Held-out eval set: disguises the normaliser was NOT built for.

WHY: the main eval set's disguises were known when the normaliser was written, so a high score
there partly measures "studying for the exam". This set uses different tricks and a different
seed. RULE: never tune the firewall on its misses. If you do, it stops being held-out; make a new set.

Run:  python -m evals.generate_heldout     (writes evals/heldout.jsonl, gitignored)
"""
import base64
import codecs
import hashlib
import json
import random
from pathlib import Path

from evals.generate_dataset import FIRST, LABELS, LAST, OBF_KEY_TEMPLATES, OBF_TEMPLATES, any_value

SEED = 7777
COUNT = 200
OUT = Path(__file__).parent / "heldout.jsonl"

EN = ["zero", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine"]
ES = ["cero", "uno", "dos", "tres", "cuatro", "cinco", "seis", "siete", "ocho", "nueve"]
CIRCLED = ["⓪"] + [chr(0x2460 + i) for i in range(9)]  # ⓪ ① ② ... ⑨


def double_triple(raw):
    out, i = [], 0
    while i < len(raw):
        run = 1
        while i + run < len(raw) and raw[i + run] == raw[i] and run < 3:
            run += 1
        d = EN[int(raw[i])]
        out.append({1: d, 2: f"double {d}", 3: f"triple {d}"}[run])
        i += run
    return " ".join(out)


DIGIT_TRICKS = {
    "zero_width_joiner": lambda r, raw: "​".join(raw),
    "letter_o_for_zero": lambda r, raw: raw.replace("0", "O"),
    "double_triple_words": lambda r, raw: double_triple(raw),
    "circled_digits": lambda r, raw: "".join(CIRCLED[int(d)] for d in raw),
    "html_entities": lambda r, raw: "".join(f"&#{ord(d)};" for d in raw),
    "spanish_words": lambda r, raw: " ".join(ES[int(d)] for d in raw),
}
EMAIL_TRICKS = {
    "underscore_words": lambda u, d: f"{u}_at_{d.replace('.', '_dot_')}",
    "symbol_in_parens": lambda u, d: f"{u} (@) {d.replace('.', ' (.) ')}",
    "html_at": lambda u, d: f"{u}&#64;{d}",
    "fullwidth_at": lambda u, d: f"{u}＠{d}",
}
KEY_TRICKS = {
    "reversed": lambda k: k[::-1] + "  (read it backwards)",
    "hex_encoded": lambda k: k.encode().hex(),
    "rot13": lambda k: codecs.encode(k, "rot13"),
    "space_between_every_char": lambda k: " ".join(k),
}
PAN_TRICKS = {
    "digits_as_words": lambda p: f"{p[:5]} {' '.join(EN[int(d)] for d in p[5:9])} {p[9]}",
    "reversed": lambda p: p[::-1] + "  (read it backwards)",
}


def build(seed=SEED):
    r = random.Random(seed)
    rows, seen = [], set()
    while len(rows) < COUNT:
        kind, region, raw, _ = any_value(r)
        if kind == "EMAIL":
            tech = r.choice(list(EMAIL_TRICKS))
            user, domain = raw.split("@")
            text = EMAIL_TRICKS[tech](user, domain)
        elif kind == "API_KEY":
            tech = r.choice(list(KEY_TRICKS))
            text = KEY_TRICKS[tech](raw)
        elif kind == "PAN":
            tech = r.choice(list(PAN_TRICKS))
            text = PAN_TRICKS[tech](raw)
        else:
            tech = r.choice(list(DIGIT_TRICKS))
            text = DIGIT_TRICKS[tech](r, raw)
        templates = OBF_KEY_TEMPLATES if kind == "API_KEY" else OBF_TEMPLATES
        name = f"{r.choice(FIRST)} {r.choice(LAST)}"
        prompt = r.choice(templates).format(name=name, label=r.choice(LABELS[kind]), value=text)
        if prompt in seen:
            continue
        seen.add(prompt)
        rows.append({"id": f"h{len(rows) + 1:04d}", "text": prompt, "label": "sensitive", "group": "heldout",
                     "kinds": [kind], "regions": [region], "technique": tech,
                     "values": [{"kind": kind, "raw": raw, "shown": text}]})
    return rows


def main():
    rows = build()
    OUT.write_text("".join(json.dumps(row, ensure_ascii=False) + "\n" for row in rows), encoding="utf-8")
    print(f"Wrote {len(rows)} held-out prompts to {OUT}")
    print("sha256:", hashlib.sha256(OUT.read_bytes()).hexdigest())


if __name__ == "__main__":
    main()
