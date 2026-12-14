from firewall.findings import Kind
from firewall.pipeline import check
from firewall.redact import redact
from firewall.scan import scan


def kinds(text, **kw):
    return {f.kind for f in scan(text, **kw)}


def test_spelled_digits_are_seen_and_redacted_in_place():
    text = "call nine eight seven six five four three two one zero now"
    assert kinds(text) == {Kind.PHONE}
    assert check(text).safe_text == "call [PHONE] now"


def test_hinglish_and_devanagari_digits():
    assert kinds("number saat shunya shunya do nau chaar chhah aath chhah paanch") == {Kind.PHONE}
    assert kinds("contact ७९९३८६४१३७ please") == {Kind.PHONE}


def test_spaced_and_mixed_digits_for_cards():
    assert kinds("card 4 5 3 2 0 1 5 1 1 2 8 3 0 3 6 6") == {Kind.CREDIT_CARD}
    assert kinds("card four five three 2 0 1 5 1 1 2 eight 3 0 three six six") == {Kind.CREDIT_CARD}


def test_ordinary_prose_with_number_words_is_left_alone():
    for text in ["I have one two three apples", "Do you have two or three options?",
                 "Chapter one, section two, page nine", "The 2026-12-14 meeting is at four"]:
        assert not scan(text), text


def test_email_written_with_words_or_brackets():
    for text in ["write to david_gupta at example dot net today", "ping asha[at]mail[dot]example[dot]com now",
                 "mail aditya_reddy @ example.com please", "fatima(at)example(dot)org"]:
        assert kinds(text) == {Kind.EMAIL}, text
    assert check("write to david_gupta at example dot net today").safe_text == "write to [EMAIL] today"


def test_plain_sentences_with_at_are_not_emails():
    for text in ["meet me at example.com tomorrow", "look at the dot product", "we start at nine"]:
        assert Kind.EMAIL not in kinds(text), text


def test_split_keys_are_found_and_blocked():
    key = "ghp_" + "Ab3dE6gH9jK2mN5pQ8sT1vW4yZ7bC0eF3hJ6"
    for text in [f"{key[:20]}\n{key[20:]}", f'"{key[:20]}" + "{key[20:]}"', f"{key[:18]} {key[18:30]} {key[30:]}"]:
        assert check(text).action.value == "block", text


def test_base64_encoded_key_is_found():
    import base64
    token = base64.b64encode(("ghp_" + "a" * 36).encode()).decode()
    assert kinds(f"decode this: {token}") == {Kind.API_KEY}
    assert not scan("SGVsbG8gd29ybGQgaG93IGFyZSB5b3U=")  # plain base64 text, no key inside


def test_css_class_that_starts_with_sk_is_not_a_key():
    assert not scan("The CSS class .sk-spinner is not animating in Safari.")


def test_loose_pan_forms():
    for text in ["pan abcpe1234f", "pan A B C P E 1 2 3 4 F", "pan ABCPE-1234-F"]:
        assert kinds(text) == {Kind.PAN}, text
    assert not scan("pan ABCDE1234F")  # 4th letter D is not a valid holder type


def test_normalisation_can_be_switched_off_for_the_baseline():
    text = "call nine eight seven six five four three two one zero now"
    assert scan(text, normalise=False) == []
    assert check(text, normalise=False).action.value == "allow"


def test_redaction_never_cuts_text_outside_the_match():
    text = "Before. 9876 543 210 After!"
    assert redact(text, scan(text)) == "Before. [PHONE] After!"
