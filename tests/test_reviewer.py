import json
from pathlib import Path

import pytest

from reviewer.__main__ import main
from reviewer.bicep import BicepError, Expr, parse
from reviewer.grok import GrokError, check_findings, redact, review, settings_from
from reviewer.report import Result, as_sarif
from reviewer.rules import run_rules

RISKY = Path("examples/risky.bicep")


def found(text):
    return {(f.rule, f.line) for f in run_rules(parse(text))}


def rules(text):
    return {rule for rule, _ in found(text)}


def storage(properties):
    return (
        "resource s 'Microsoft.Storage/storageAccounts@2023-05-01' = {\n"
        f"  sku: {{ name: 'Standard_ZRS' }}\n  properties: {properties}\n}}"
    )


def test_finds_each_planted_problem_on_its_line():
    assert found(RISKY.read_text()) == {
        ("SEC101", 3), ("REL002", 12), ("SEC001", 15), ("SEC004", 17), ("SEC010", 26),
        ("SEC012", 43), ("REL001", 52), ("SEC103", 65),
    }


def test_reads_the_awkward_parts_of_bicep():
    file = parse("""
#disable-next-line no-unused-params
@description('Uses } and \\' inside')
@allowed(['a', 'b'])
param mode string = 'a' // comment }
/* resource fake 'X/y@1' = { */
var script = '''
  resource fake 'X/y@1' = {
'''
var pick = mode == 'a'
  ? 'x${toLower('a}')}'
  : 'y'
var both = mode == 'a' &&
  true
resource parent 'A.B/c@2024-01-01' = if (mode == 'a') {
  name: 'p'
  resource child 'd' = {
    name: 'q'
  }
}
resource many 'A.B/e@2024-01-01' = [for (item, i) in [1, 2]: {
  name: 'n${i}'
}]
module m 'x.bicep' = {
  params: { a: [for x in [1]: x] }
}
output done string = parent.name
""")
    assert [(r.symbol, r.type, r.looped) for r in file.resources] == [
        ("parent", "A.B/c", False), ("child", "A.B/c/d", False), ("many", "A.B/e", True),
    ]
    assert isinstance(file.variables["pick"].value, Expr)
    assert file.outputs[0][0] == "done"


@pytest.mark.parametrize("text", ["var a = 'open", "resource a 'A/b@1' = {", "var a = [1, 2"])
def test_reports_broken_files(text):
    with pytest.raises(BicepError, match="line"):
        parse(text)


def test_follows_variables_but_does_not_guess():
    assert "SEC001" in rules("var open = true\n" + storage("{ allowBlobPublicAccess: open }"))
    unknown = storage("{ allowBlobPublicAccess: a ? true : false, allowSharedKeyAccess: b }")
    assert rules(unknown) == set()
    assert "SEC002" in rules(storage("{}"))
    assert "SEC002" not in rules(storage("union(base, {})"))
    assert "SEC002" not in rules(storage("{ ...base }"))


def test_skips_existing_resources_and_ignored_rules():
    assert not found("resource w 'Microsoft.Web/sites@2023-12-01' existing = {\n  name: 'x'\n}")
    text = storage("{\n    // reviewer:ignore SEC001 public website files\n    allowBlobPublicAccess: true\n  }")
    assert "SEC001" not in rules(text)


@pytest.mark.parametrize(
    ("ports", "source", "bad"),
    [("'22'", "'*'", True), ("'3000-4000'", "'Internet'", True), ("'*'", "'0.0.0.0/0'", True),
     ("'443'", "'*'", False), ("'22'", "'10.0.0.0/8'", False)],
)
def test_admin_ports(ports, source, bad):
    text = f"""resource r 'Microsoft.Network/networkSecurityGroups/securityRules@2024-05-01' = {{
  properties: {{
    access: 'Allow'
    direction: 'Inbound'
    sourceAddressPrefix: {source}
    destinationPortRange: {ports}
  }}
}}"""
    assert ("SEC010" in rules(text)) is bad


def test_secrets():
    assert rules("param adminPassword string = 'Hunter2!'") == {"SEC101", "SEC102"}
    assert rules("@secure()\nparam adminPassword string") == set()
    assert rules("var x = {\n  apiKey: 'abc123'\n}") == {"SEC102"}
    for harmless in ["param secretName string = 'db'", "var useSharedPassword = 'x'",
                     "var password = '<set-me>'", "var password = '@parameters(\\'p\\')'"]:
        assert rules(harmless) == set(), harmless
    assert rules("@secure()\nparam p string\noutput o string = p") == {"SEC103"}


GOOD = {"line": 3, "quote": "param sqlPassword", "severity": "high", "pillar": "Security",
        "title": "T", "why": "W", "fix": "F"}


def test_ai_findings_must_quote_the_right_line():
    lines = RISKY.read_text().splitlines()
    items = [GOOD, GOOD | {"line": 4}, GOOD | {"line": 999}, GOOD | {"quote": "made up text"},
             GOOD | {"severity": "urgent"}, {"line": 3}, "text", GOOD | {"line": True}]
    kept, dropped = check_findings(items, lines)
    assert [f.line for f in kept] == [3]
    assert dropped == 7


def test_ai_review_hides_secrets_and_checks_the_reply():
    file = parse("param dbPassword string = 'Hunter2!'\nvar a = { apiKey: 'abc123', size: 'big' }")
    sent = []

    def ask(_, messages):
        sent.append(messages[1]["content"])
        return '```json\n{"summary": "Fine.", "findings": []}\n```'

    assert review(file, [], None, ask) == ("Fine.", [], 0)
    assert "Hunter2" not in sent[0] and "abc123" not in sent[0]
    assert "big" in sent[0]
    with pytest.raises(GrokError, match="format"):
        review(file, [], None, lambda *_: "no")


def test_redact_keeps_line_numbers():
    text = RISKY.read_text()
    assert len(redact(text).splitlines()) == len(text.splitlines())


def test_settings():
    azure = settings_from({"AZURE_ENDPOINT": "https://d.services.ai.azure.com/", "DEPLOYMENT_NAME": "grok"})
    assert azure.url == "https://d.services.ai.azure.com/openai/v1/responses"
    assert settings_from({"XAI_API_KEY": "k"}).model == "grok-4.7"
    for bad in [{}, {"AZURE_ENDPOINT": "https://x"}, {"AZURE_ENDPOINT": "http://x", "DEPLOYMENT_NAME": "g"}]:
        with pytest.raises(GrokError):
            settings_from(bad)


def test_command_line(tmp_path, capsys):
    assert main([str(RISKY)]) == 1
    assert main([str(RISKY), "--fail-on", "never", "--format", "json"]) == 0
    capsys.readouterr()
    broken = tmp_path / "broken.bicep"
    broken.write_text("var a = 'open")
    assert main([str(broken)]) == 2


def test_sarif():
    file = parse(RISKY.read_text(), "examples/risky.bicep")
    run = json.loads(as_sarif([Result(file.path, run_rules(file))]))["runs"][0]
    known = {rule["id"] for rule in run["tool"]["driver"]["rules"]}
    assert len(run["results"]) == 8
    assert {r["ruleId"] for r in run["results"]} <= known
