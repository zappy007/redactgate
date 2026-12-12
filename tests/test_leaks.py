from evals.leaks import normalise, prompt_leak, value_leak

PHONE = {"kind": "PHONE", "raw": "9876543210", "shown": "98765 43210"}


def test_normalise_maps_other_digit_scripts():
    assert normalise("९८७ ६५-४３２") == "987654 32".replace(" ", "")


def test_blocked_prompt_never_leaks():
    assert prompt_leak([PHONE], None) is None


def test_redacted_value_does_not_leak():
    assert prompt_leak([PHONE], "call me on [PHONE] please") is None


def test_untouched_value_is_a_full_leak():
    assert prompt_leak([PHONE], "call me on 98765 43210 please") == "full"


def test_separators_cannot_hide_a_value():
    assert value_leak(PHONE, "call 98-765-432-10") == "full"


def test_half_redacted_number_is_a_partial_leak():
    assert value_leak(PHONE, "call [PHONE] 543210 now") == "partial"


def test_email_name_elsewhere_is_not_a_partial_leak():
    email = {"kind": "EMAIL", "raw": "asha.sharma@example.com", "shown": "asha.sharma@example.com"}
    assert value_leak(email, "Hi, I'm Asha Sharma. Email me at [EMAIL]") is None
