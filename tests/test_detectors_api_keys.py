import pytest

from firewall.detectors import find_api_keys
from firewall.findings import Kind

# Fake keys are built at runtime so no realistic key string exists in the repo.
# That keeps GitHub push protection / secret scanners from flagging this file.
OPENAI = "sk-" + "A1b2" * 6
OPENAI_PROJ = "sk-proj-" + "x9_Y" * 10
GROQ = "gsk_" + "Ab3" * 18
AWS = "AKIA" + "Q7" * 8
GITHUB = "ghp_" + "a" * 36
GITHUB_PAT = "github_pat_" + "b2_" * 20


@pytest.mark.parametrize(
    "text, expected",
    [
        (f"export OPENAI_API_KEY={OPENAI}", OPENAI),
        (f"key: {OPENAI_PROJ}", OPENAI_PROJ),
        (f'client = Groq(api_key="{GROQ}")', GROQ),
        (f"aws key {AWS} in config", AWS),
        (f"token: {GITHUB}", GITHUB),
        (f"pat {GITHUB_PAT} here", GITHUB_PAT),
    ],
    ids=["openai", "openai-proj", "groq-in-code", "aws", "github", "github-pat"],
)
def test_finds_api_key(text, expected):
    findings = find_api_keys(text)
    assert len(findings) == 1
    assert findings[0].kind == Kind.API_KEY
    assert findings[0].value == expected


@pytest.mark.parametrize(
    "text",
    [
        "sk-",
        "sk-" + "a" * 10,
        "gsk_" + "a" * 10,
        "AKIA" + "Q7" * 4,
        "ghp_" + "a" * 10,
        "task-list and risk-free plans",
    ],
    ids=["prefix-only", "openai-short", "groq-short", "aws-short", "github-short", "normal-words"],
)
def test_ignores_non_keys(text):
    assert find_api_keys(text) == []


def test_multiple_keys_in_text_order():
    text = f"first {GITHUB} then {AWS}"
    assert [f.value for f in find_api_keys(text)] == [GITHUB, AWS]


def test_key_value_hidden_when_printed():
    finding = find_api_keys(f"token {GITHUB}")[0]
    assert GITHUB not in repr(finding)
