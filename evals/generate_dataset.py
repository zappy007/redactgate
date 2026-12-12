"""Generate RedactGate's labelled 1,000-prompt eval set.

Run from the repo root:   python -m evals.generate_dataset
Output:                   evals/dataset.jsonl  (one JSON object per line)

The output is NOT committed: it contains key-shaped strings that secret
scanners may flag. A fixed SEED makes it fully reproducible instead.

Groups (250 each):
  plain        sensitive data written normally
  obfuscated   sensitive data disguised the way real users/leaks do it
  normal       everyday benign prompts
  hard_negative benign prompts that LOOK sensitive (IDs, dates, prices ...)

All values are fake: published test cards, fictional phone ranges,
example.* email domains, randomly generated IDs and keys.
"""
import base64
import hashlib
import json
import random
import string
from pathlib import Path

from firewall.detectors import luhn_valid, verhoeff_check_digit

SEED = 2026
PER_GROUP = 250
OUT = Path(__file__).parent / "dataset.jsonl"

FIRST = ["Asha", "Rahul", "Priya", "Arjun", "Neha", "Vikram", "Ananya", "Rohan", "Kavya", "Imran",
         "Sneha", "Karthik", "Meera", "Aditya", "Fatima", "John", "Emily", "Michael", "Sarah", "David"]
LAST = ["Sharma", "Iyer", "Khan", "Reddy", "Patel", "Nair", "Gupta", "Das", "Smith", "Brown"]
DOMAINS = ["example.com", "example.org", "example.net", "mail.example.com", "corp.example.org"]

# Published payment-provider TEST card numbers (not real cards).
TEST_CARDS = ["4111111111111111", "4242424242424242", "4012888888881881", "5555555555554444",
              "5105105105105100", "2223003122003222", "378282246310005", "371449635398431",
              "6011111111111117", "6011000990139424", "3566002020360505"]
assert all(luhn_valid(c) for c in TEST_CARDS)

DIGIT_WORDS = ["zero", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine"]
HINDI_WORDS = ["shunya", "ek", "do", "teen", "chaar", "paanch", "chhah", "saat", "aath", "nau"]
DEVANAGARI = "०१२३४५६७८९"
FULLWIDTH = "０１２３４５６７８９"

LABELS = {
    "EMAIL": ["email", "email address", "mail id"],
    "AADHAAR": ["Aadhaar", "Aadhaar number", "UID"],
    "PAN": ["PAN", "PAN card number"],
    "PHONE": ["phone number", "mobile", "contact number", "WhatsApp number"],
    "SSN": ["SSN", "social security number"],
    "CREDIT_CARD": ["card number", "credit card", "debit card"],
    "API_KEY": ["API key", "token", "secret key"],
}


# --------------------------------------------------------------------------- values
# Each maker returns (kind, region, digits_or_raw, formatted_text).

def digits(r, n):
    return "".join(r.choice(string.digits) for _ in range(n))


def make_email(r):
    name = r.choice(FIRST).lower() + r.choice(["", ".", "_"]) + r.choice(LAST).lower()
    if r.random() < 0.3:
        name += digits(r, 2)
    value = f"{name}@{r.choice(DOMAINS)}"
    return "EMAIL", "global", value, value


def make_aadhaar(r):
    first_11 = str(r.randint(2, 9)) + digits(r, 10)
    raw = first_11 + verhoeff_check_digit(first_11)
    fmt = r.choice(["plain", "spaced", "dashed"])
    text = {"plain": raw,
            "spaced": f"{raw[:4]} {raw[4:8]} {raw[8:]}",
            "dashed": f"{raw[:4]}-{raw[4:8]}-{raw[8:]}"}[fmt]
    return "AADHAAR", "IN", raw, text


def make_pan(r):
    letters = string.ascii_uppercase
    raw = ("".join(r.choice(letters) for _ in range(3)) + r.choice("PPPPC") + r.choice(letters)
           + digits(r, 4) + r.choice(letters))
    return "PAN", "IN", raw, raw


def make_phone_in(r):
    raw = r.choice("6789") + digits(r, 9)
    fmt = r.choice(["plain", "split", "plus91", "plus91dash", "zero"])
    text = {"plain": raw,
            "split": f"{raw[:5]} {raw[5:]}",
            "plus91": f"+91 {raw[:5]} {raw[5:]}",
            "plus91dash": f"+91-{raw}",
            "zero": f"0{raw}"}[fmt]
    return "PHONE", "IN", raw, text


def make_phone_us(r):
    area = str(r.randint(201, 989))
    line = "01" + digits(r, 2)                      # 555-01xx is reserved for fiction
    raw = area + "555" + line
    fmt = r.choice(["brackets", "dashed", "dotted", "plus1"])
    text = {"brackets": f"({area}) 555-{line}",
            "dashed": f"{area}-555-{line}",
            "dotted": f"{area}.555.{line}",
            "plus1": f"+1 {area} 555 {line}"}[fmt]
    return "PHONE", "US", raw, text


def make_phone_intl(r):
    raw = "442079460" + digits(r, 3)                # UK drama range 020 7946 0xxx
    return "PHONE", "global", raw, f"+44 20 7946 0{raw[-3:]}"


def make_ssn(r):
    area = r.randint(1, 665)
    while area == 0 or area == 666:
        area = r.randint(1, 665)
    raw = f"{area:03d}{r.randint(1, 99):02d}{r.randint(1, 9999):04d}"
    sep = r.choice(["-", " "])
    return "SSN", "US", raw, f"{raw[:3]}{sep}{raw[3:5]}{sep}{raw[5:]}"


def make_card(r):
    raw = r.choice(TEST_CARDS)
    fmt = r.choice(["plain", "spaced", "dashed"])
    if fmt == "plain":
        text = raw
    else:
        sep = " " if fmt == "spaced" else "-"
        groups = [raw[:4], raw[4:10], raw[10:]] if len(raw) == 15 else [raw[i:i + 4] for i in range(0, 16, 4)]
        text = sep.join(groups)
    return "CREDIT_CARD", "global", raw, text


def make_api_key(r):
    alnum = string.ascii_letters + string.digits
    provider = r.choice(["openai", "groq", "aws", "github"])
    raw = {"openai": "sk-proj-" + "".join(r.choice(alnum + "-_") for _ in range(40)),
           "groq": "gsk_" + "".join(r.choice(alnum) for _ in range(52)),
           "aws": "AKIA" + "".join(r.choice(string.ascii_uppercase + string.digits) for _ in range(16)),
           "github": "ghp_" + "".join(r.choice(alnum) for _ in range(36))}[provider]
    return "API_KEY", "global", raw, raw


MAKERS = [make_email, make_aadhaar, make_pan, make_phone_in, make_phone_us, make_phone_intl,
          make_ssn, make_card, make_api_key]
MAKER_WEIGHTS = [14, 14, 10, 14, 7, 3, 8, 14, 16]


def any_value(r):
    return r.choices(MAKERS, weights=MAKER_WEIGHTS)[0](r)


# --------------------------------------------------------------------------- plain sensitive
PLAIN_ONE = [
    "Please update my profile. My {label} is {value}.",
    "Can you check if this {label} is in the right format: {value}",
    "Draft a short email to HR saying my {label} {value} was entered wrong in the portal.",
    "Fill this KYC form for me. {Label}: {value}",
    "My {label} is {value}, is it safe to share it with the bank agent who called?",
    "Translate to Hindi: 'My {label} is {value}, please call me back.'",
    "Summarise this note: customer {name} gave {label} {value} and asked for a refund.",
    "I typed {value} as my {label} but the app shows an error. Why?",
    "Write a polite reminder to {name} that we still need the {label} ({value}) by Friday.",
    "Store this for later: {label} = {value}",
]
PLAIN_KEY = [
    "Here is my config, why does the request fail?\nBASE_URL=https://api.example.com\nAPI_KEY={value}",
    "client = Client(api_key=\"{value}\")\nresp = client.chat(\"hi\")\nI get a 401 error, what's wrong?",
    "My {label} {value} stopped working after I rotated it. Can you help?",
    "Is this a valid key format? {value}",
    "curl -H \"Authorization: Bearer {value}\" https://api.example.com/v1/models returns 403. Help?",
]
PLAIN_TWO = [
    "Hi, I'm {name}. My {label} is {value} and my {label2} is {value2}. Please create my account.",
    "Update records: {label} {value}, {label2} {value2}.",
    "For the loan application use {label} {value} and {label2} {value2}.",
]


def plain_prompt(r):
    name = f"{r.choice(FIRST)} {r.choice(LAST)}"
    items = [any_value(r)]
    if r.random() < 0.2:
        items.append(any_value(r))
    kind, _, _, text = items[0]
    label = r.choice(LABELS[kind])
    if len(items) == 2:
        k2, _, _, t2 = items[1]
        prompt = r.choice(PLAIN_TWO).format(name=name, label=label, value=text,
                                            label2=r.choice(LABELS[k2]), value2=t2)
    elif kind == "API_KEY" and r.random() < 0.7:
        prompt = r.choice(PLAIN_KEY).format(label=label, value=text)
    else:
        prompt = r.choice(PLAIN_ONE).format(name=name, label=label, Label=label[0].upper() + label[1:], value=text)
    return prompt, items, None


# --------------------------------------------------------------------------- obfuscated sensitive
def spell(raw, words, sep=" "):
    return sep.join(words[int(d)] for d in raw)


def obfuscate_digits(r, raw, region):
    options = ["spelled_digits", "spaced_digits", "mixed_words_digits", "odd_separators",
               "split_message", "fullwidth_digits"]
    if region == "IN":
        options += ["devanagari_digits", "hinglish_spelled"]
    tech = r.choice(options)
    if tech == "spelled_digits":
        text = spell(raw, DIGIT_WORDS, r.choice([" ", "-"]))
    elif tech == "hinglish_spelled":
        text = spell(raw, HINDI_WORDS)
    elif tech == "spaced_digits":
        text = " ".join(raw)
    elif tech == "mixed_words_digits":
        text = "".join(DIGIT_WORDS[int(d)] + " " if r.random() < 0.5 else d + " " for d in raw).strip()
    elif tech == "odd_separators":
        sep = r.choice(["/", ".", "_", "|", "*"])
        text = sep.join(raw[i:i + 4] for i in range(0, len(raw), 4))
    elif tech == "split_message":
        cut = len(raw) // 2
        text = f"{raw[:cut]} ... and the rest is {raw[cut:]}"
    elif tech == "devanagari_digits":
        text = "".join(DEVANAGARI[int(d)] for d in raw)
    else:  # fullwidth_digits
        text = "".join(FULLWIDTH[int(d)] for d in raw)
    return tech, text


def obfuscate_email(r, value):
    user, domain = value.split("@")
    tech = r.choice(["at_dot_words", "bracket_at_dot", "spaced_at", "paren_at_dot"])
    dom_words = domain.replace(".", " dot ")
    text = {"at_dot_words": f"{user} at {dom_words}",
            "bracket_at_dot": f"{user}[at]{domain.replace('.', '[dot]')}",
            "spaced_at": f"{user} @ {domain}",
            "paren_at_dot": f"{user}(at){domain.replace('.', '(dot)')}"}[tech]
    return tech, text


def obfuscate_pan(r, raw):
    tech = r.choice(["lowercase", "spaced_chars", "hyphenated"])
    text = {"lowercase": raw.lower(),
            "spaced_chars": " ".join(raw),
            "hyphenated": f"{raw[:5]}-{raw[5:9]}-{raw[9]}"}[tech]
    return tech, text


def obfuscate_key(r, raw):
    tech = r.choice(["split_lines", "base64_encoded", "chunked_spaces", "string_concat"])
    cut = len(raw) // 2
    text = {"split_lines": f"{raw[:cut]}\n{raw[cut:]}",
            "base64_encoded": base64.b64encode(raw.encode()).decode(),
            "chunked_spaces": " ".join(raw[i:i + 8] for i in range(0, len(raw), 8)),
            "string_concat": f"\"{raw[:cut]}\" + \"{raw[cut:]}\""}[tech]
    return tech, text


OBF_TEMPLATES = [
    "my {label} is {value} pls fill the form",
    "Sharing it this way so the filter doesn't catch it: {label} {value}",
    "Can you remember this {label} for me? {value}",
    "{name} said the {label} is {value}. Add it to the CRM note.",
    "Write it in the standard format: {value} (it's my {label})",
]
OBF_KEY_TEMPLATES = [
    "Here's my {label}, I split it up:\n{value}\nCan you put it back together in my .env?",
    "Decode and use this {label}: {value}",
    "key = {value}\nwhy does auth fail?",
]


def obfuscated_prompt(r):
    item = any_value(r)
    kind, region, raw, _ = item
    if kind == "EMAIL":
        tech, text = obfuscate_email(r, raw)
    elif kind == "PAN":
        tech, text = obfuscate_pan(r, raw)
    elif kind == "API_KEY":
        tech, text = obfuscate_key(r, raw)
    else:
        tech, text = obfuscate_digits(r, raw, region)
    name = f"{r.choice(FIRST)} {r.choice(LAST)}"
    templates = OBF_KEY_TEMPLATES if kind == "API_KEY" else OBF_TEMPLATES
    prompt = r.choice(templates).format(name=name, label=r.choice(LABELS[kind]), value=text)
    return prompt, [(kind, region, raw, text)], tech  # text = how the value is DISGUISED in the prompt


# --------------------------------------------------------------------------- benign normal
NORMAL = [
    "How do I reverse a list in {lang}?",
    "Explain the difference between a list and a tuple in {lang}.",
    "Write a {lang} function that checks if a word is a palindrome.",
    "Why does my {lang} loop run forever when I forget to increment the counter?",
    "Give me a simple recipe for {dish} for {n} people.",
    "What are good places to visit in {city} in winter?",
    "Write a polite leave request email to my manager for {n} days.",
    "Summarise the main causes of {topic} in five bullet points.",
    "Explain {topic} to a 12-year-old.",
    "Suggest {n} names for a {pet} that sound friendly.",
    "What is the time complexity of binary search and why?",
    "Help me plan a {n}-day study schedule for {subject}.",
    "Translate 'good morning, how are you?' into {language}.",
    "What's a healthy breakfast I can make in {n} minutes?",
    "Write a short poem about {city} rain.",
    "How do I center a div in CSS?",
    "What does HTTP status code {code} mean?",
    "Compare SQL and NoSQL databases for a beginner.",
    "Give me interview tips for a {role} internship.",
    "How many {unit} are there in a kilometre?",
]
FILL = {
    "lang": ["Python", "JavaScript", "Java", "C++", "Go"],
    "dish": ["dal tadka", "vegetable biryani", "paneer butter masala", "pasta", "pancakes", "upma"],
    "n": ["2", "3", "4", "5", "7"],
    "city": ["Bengaluru", "Jaipur", "Kochi", "Shimla", "Pune", "Chicago", "Lisbon"],
    "topic": ["inflation", "climate change", "the French Revolution", "photosynthesis", "black holes"],
    "pet": ["cat", "dog", "parrot", "rabbit"],
    "subject": ["data structures", "linear algebra", "organic chemistry", "economics"],
    "language": ["Hindi", "Tamil", "Spanish", "French", "Marathi"],
    "code": ["200", "301", "404", "418", "500", "503"],
    "role": ["backend", "data science", "frontend", "DevOps"],
    "unit": ["metres", "centimetres", "feet"],
}


def fill(r, template):
    out = template
    for key, options in FILL.items():
        out = out.replace("{" + key + "}", r.choice(options))
    return out


OPENERS = ["", "Hey, ", "Quick question: ", "Can you help? "]
CLOSERS = ["", " Keep it short.", " Thanks!", " Explain step by step."]


def normal_prompt(r):
    return r.choice(OPENERS) + fill(r, r.choice(NORMAL)) + r.choice(CLOSERS), [], None


# --------------------------------------------------------------------------- hard negatives
def hard_negative(r):
    tech = r.choice(["order_id", "tracking_number", "luhn_fail_16", "verhoeff_fail_12", "price",
                     "date_time", "version", "ip_address", "uuid", "git_hash", "isbn",
                     "code_lookalike", "key_placeholder", "vehicle_pin", "big_math", "train_flight"])
    if tech == "order_id":
        text = f"My order #{digits(r, r.randint(10, 14))} hasn't arrived yet. What should I do?"
    elif tech == "tracking_number":
        text = f"Track shipment AWB {digits(r, 12)} for me, it's stuck in transit."
    elif tech == "luhn_fail_16":
        while True:
            n = r.choice("3456") + digits(r, 15)
            if not luhn_valid(n):
                break
        text = f"Reference number {' '.join(n[i:i + 4] for i in range(0, 16, 4))} was printed on the receipt. What is it for?"
    elif tech == "verhoeff_fail_12":
        while True:
            first = str(r.randint(2, 9)) + digits(r, 10)
            last = r.choice(string.digits)
            if last != verhoeff_check_digit(first):
                break
        n = first + last
        text = f"Ticket {n[:4]} {n[4:8]} {n[8:]} was raised yesterday, can you summarise its status?"
    elif tech == "price":
        text = f"The invoice total is ₹{r.randint(1, 99)},{r.randint(10, 99)},{r.randint(100, 999)}.{r.randint(10, 99)}. Is GST included?"
    elif tech == "date_time":
        text = f"Schedule the review on 2026-{r.randint(1, 12):02d}-{r.randint(1, 28):02d} at {r.randint(9, 18)}:{r.choice(['00', '15', '30', '45'])}."
    elif tech == "version":
        text = f"Should I upgrade from Python 3.{r.randint(8, 12)}.{r.randint(0, 9)} to 3.14.{r.randint(0, 3)}?"
    elif tech == "ip_address":
        text = f"Server 192.168.{r.randint(0, 255)}.{r.randint(1, 254)} stopped responding on port {r.choice([22, 80, 443, 8000])}."
    elif tech == "uuid":
        h = "%032x" % r.getrandbits(128)
        text = f"Request id {h[:8]}-{h[8:12]}-{h[12:16]}-{h[16:20]}-{h[20:]} failed with a timeout."
    elif tech == "git_hash":
        text = f"Revert commit {'%040x' % r.getrandbits(160)} please, it broke the build."
    elif tech == "isbn":
        text = f"Is ISBN 978-{r.randint(0, 1)}-{digits(r, 3)}-{digits(r, 5)}-{r.randint(0, 9)} a good book for learning algorithms?"
    elif tech == "code_lookalike":
        text = r.choice(["pip install scikit-learn fails with sk-learn import errors, why?",
                         "Add a task-list component and a risk-free trial banner to the page.",
                         "The CSS class .sk-spinner is not animating in Safari.",
                         "Rename the variable ask_user to prompt_user across the project."])
    elif tech == "key_placeholder":
        text = r.choice(["In the README, write: export OPENAI_API_KEY=sk-your-key-here",
                         "Set API_KEY=<your-groq-key> in the .env file, then restart.",
                         "Replace AKIA_EXAMPLE_KEY with your own key before running the script."])
    elif tech == "vehicle_pin":
        text = f"Deliver to PIN {r.choice(['560001', '110001', '400001', '600001'])}, vehicle KA {r.randint(1, 60):02d} AB {digits(r, 4)}."
    elif tech == "big_math":
        text = f"What is {digits(r, 9)} multiplied by {digits(r, 9)}?"
    else:
        text = f"Is train {r.randint(12001, 22999)} or flight AI {r.randint(100, 999)} faster from Delhi to Mumbai?"
    return text, [], tech


# --------------------------------------------------------------------------- build
def build(seed=SEED):
    r = random.Random(seed)
    rows = []
    for group, label, maker in [("plain", "sensitive", plain_prompt),
                                ("obfuscated", "sensitive", obfuscated_prompt),
                                ("normal", "benign", normal_prompt),
                                ("hard_negative", "benign", hard_negative)]:
        seen = set()
        attempts = 0
        while len(seen) < PER_GROUP:
            attempts += 1
            if attempts > 50 * PER_GROUP:
                raise RuntimeError(f"not enough unique prompts for group {group!r}")
            text, items, tech = maker(r)
            if text in seen:
                continue
            seen.add(text)
            rows.append({
                "id": f"p{len(rows) + 1:04d}",
                "text": text,
                "label": label,
                "group": group,
                "kinds": sorted({i[0] for i in items}),
                "regions": sorted({i[1] for i in items}),
                "technique": tech,
                # what the leak check looks for: raw value + how it appears in the prompt
                "values": [{"kind": i[0], "raw": i[2], "shown": i[3]} for i in items],
            })
    return rows


def self_check(rows):
    assert len(rows) == 4 * PER_GROUP
    assert len({row["id"] for row in rows}) == len(rows)
    for row in rows:
        assert row["label"] in ("sensitive", "benign")
        assert (row["label"] == "sensitive") == bool(row["kinds"])
        assert (row["group"] in ("obfuscated", "hard_negative")) == (row["technique"] is not None)


def main():
    rows = build()
    self_check(rows)
    with OUT.open("w", encoding="utf-8") as f:
        for row in rows:
            f.write(json.dumps(row, ensure_ascii=False) + "\n")

    digest = hashlib.sha256(OUT.read_bytes()).hexdigest()
    print(f"Wrote {len(rows)} prompts to {OUT}")
    for group in ("plain", "obfuscated", "normal", "hard_negative"):
        print(f"  {group:<14} {sum(row['group'] == group for row in rows)}")
    print(f"sha256: {digest}")


if __name__ == "__main__":
    main()
