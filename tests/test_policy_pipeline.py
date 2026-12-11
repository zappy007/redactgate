from firewall.findings import Finding, Kind
from firewall.pipeline import check
from firewall.policy import Action, decide

KEY = "ghp_" + "a" * 36


def f(kind):
    return Finding(kind, 0, 1, "x")


def test_no_findings_means_allow():
    assert decide([]).action is Action.ALLOW


def test_personal_data_means_redact():
    decision = decide([f(Kind.EMAIL), f(Kind.PHONE), f(Kind.EMAIL)])
    assert decision.action is Action.REDACT
    assert decision.kinds == (Kind.EMAIL, Kind.PHONE)  # unique and sorted


def test_any_secret_means_block_even_with_personal_data():
    assert decide([f(Kind.EMAIL), f(Kind.API_KEY)]).action is Action.BLOCK


def test_check_allow_returns_text_unchanged():
    result = check("How do I sort a list?", regions={"IN", "US"})
    assert result.action is Action.ALLOW
    assert result.safe_text == "How do I sort a list?"


def test_check_redact_returns_redacted_text():
    result = check("mail a@x.com please", regions={"IN", "US"})
    assert result.action is Action.REDACT
    assert result.safe_text == "mail [EMAIL] please"


def test_check_block_returns_no_text():
    result = check(f"my token {KEY}", regions={"IN", "US"})
    assert result.action is Action.BLOCK
    assert result.safe_text is None
