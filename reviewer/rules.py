"""The built-in checks. Each one reports an exact line and needs no AI."""

from __future__ import annotations

import re
from collections.abc import Callable, Iterator
from dataclasses import dataclass

from .bicep import BicepFile, Block, Expr, Prop, Resource

SEVERITIES = ("low", "medium", "high")
SECRET_NAME = re.compile(
    r"(password|passwd|secret|connectionstring|accesskey|apikey|accountkey|sastoken|privatekey)",
    re.IGNORECASE,
)
NOT_A_SECRET = re.compile(
    r"^(use|enable|allow|disable|is|has|require)(?=[A-Z_])|(?i:name|uri|url|id|version|expiry|length|enabled|ref|type|rotation)$|\s")
# Values that stand in for a secret, or are plainly something else.
NOT_A_SECRET_VALUE = re.compile(
    r"^(\W*|true|false|enabled|disabled|[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}|@?\w+\(.*\)|\w+ref:.*|<.*>)$"
    r"|placeholder|your[-_ ]|replace[-_ ]?(me|with|this)",
    re.IGNORECASE,
)
ANYWHERE = {"*", "internet", "any", "0.0.0.0/0", "::/0"}
ADMIN_PORTS = {22: "SSH", 3389: "Remote Desktop", 5985: "WinRM", 5986: "WinRM"}


@dataclass(frozen=True)
class Finding:
    rule: str
    severity: str
    pillar: str
    line: int
    title: str
    why: str
    fix: str
    resource: str = ""
    source: str = "rule"


@dataclass(frozen=True)
class Rule:
    id: str
    severity: str
    pillar: str
    title: str
    why: str
    fix: str
    types: tuple[str, ...]
    check: Callable[[Context, Resource], Iterator[int]]


class Context:
    def __init__(self, file: BicepFile):
        self.file = file
        self.params = {p.name: p for p in file.params}

    def value(self, prop: Prop | None, depth: int = 0) -> object:
        """Follow a plain variable or parameter default. Otherwise return the value as is."""
        if prop is None:
            return None
        value = prop.value
        if isinstance(value, Expr) and depth < 5 and re.fullmatch(r"[A-Za-z_]\w*", value.text):
            if value.text in self.file.variables:
                return self.value(self.file.variables[value.text], depth + 1)
            param = self.params.get(value.text)
            if param and param.default:
                return self.value(param.default, depth + 1)
        return value

    def unknown_keys(self, resource: Resource, path: str) -> bool:
        """True when a parent object is an expression or a spread, so a missing key may be set."""
        current: object = resource.body
        for part in path.split(".")[:-1]:
            if not isinstance(current, Block):
                return True
            if "..." in current.props:
                return True
            prop = current.props.get(part.lower())
            if prop is None:
                return False
            current = self.value(prop)
        return not isinstance(current, Block) or "..." in current.props


def same(a: object, b: object) -> bool:
    if isinstance(a, str) and isinstance(b, str):
        return a.lower() == b.lower()
    return type(a) is type(b) and a == b


def bad_when(path: str, *bad: object, missing: bool = False):
    """Report when a property has a bad value, or is missing and the Azure default is bad."""

    def check(context: Context, resource: Resource) -> Iterator[int]:
        prop = resource.body.find(path)
        if prop is None:
            if missing and not context.unknown_keys(resource, path):
                yield resource.line
        elif any(same(context.value(prop), item) for item in bad):
            yield prop.line

    return check


def open_admin_port(context: Context, resource: Resource) -> Iterator[int]:
    if resource.type.lower().endswith("/securityrules"):
        rules: list[object] = [resource.body]
    else:
        found = context.value(resource.body.find("properties.securityRules"))
        rules = [context.value(item) for item in found] if isinstance(found, list) else []
    for rule in rules:
        if not isinstance(rule, Block):
            continue

        def get(name: str, block: Block = rule) -> object:
            return context.value(block.find(f"properties.{name}"))

        def many(name: str, plural: str, block: Block = rule) -> list[str]:
            values = context.value(block.find(f"properties.{plural}"))
            items = [context.value(v) for v in values] if isinstance(values, list) else []
            return [str(v).lower() for v in [get(name, block), *items] if isinstance(v, (str, int))]

        if not (same(get("access"), "Allow") and same(get("direction"), "Inbound")):
            continue
        if not ANYWHERE & set(many("sourceAddressPrefix", "sourceAddressPrefixes")):
            continue
        for ports in many("destinationPortRange", "destinationPortRanges"):
            low, _, high = ports.partition("-")
            if ports == "*":
                low, high = "0", "65535"
            if low.isdigit() and (high or low).isdigit():
                if any(int(low) <= port <= int(high or low) for port in ADMIN_PORTS):
                    yield rule.line
                    break


def no_zone(context: Context, resource: Resource) -> Iterator[int]:
    if resource.body.find("zones") is None and resource.body.find("properties.availabilitySet") is None:
        if "..." not in resource.body.props:
            yield resource.line


def single_instance(context: Context, resource: Resource) -> Iterator[int]:
    prop = resource.body.find("sku.capacity")
    tier = context.value(resource.body.find("sku.name"))
    if prop and context.value(prop) == 1 and isinstance(tier, str) and re.match(r"(?i)(p|i)\d", tier):
        yield prop.line


def no_identity(context: Context, resource: Resource) -> Iterator[int]:
    prop = resource.body.find("identity")
    if prop is None and "..." not in resource.body.props:
        yield resource.line
    elif prop and same(context.value(resource.body.find("identity.type")), "None"):
        yield prop.line


def long_retention(context: Context, resource: Resource) -> Iterator[int]:
    prop = resource.body.find("properties.retentionInDays")
    value = context.value(prop)
    if prop and isinstance(value, int) and value > 365:
        yield prop.line


STORAGE = ("Microsoft.Storage/storageAccounts",)
VAULT = ("Microsoft.KeyVault/vaults",)
AI = ("Microsoft.CognitiveServices/accounts",)
SITES = ("Microsoft.Web/sites",)
AKS = ("Microsoft.ContainerService/managedClusters",)
SQL = ("Microsoft.Sql/servers",)
NSG = ("Microsoft.Network/networkSecurityGroups", "Microsoft.Network/networkSecurityGroups/securityRules")

RULES = [
    Rule("SEC001", "high", "Security", "Blobs can be made public",
         "Anyone on the internet could read a container that is set to public.",
         "Set allowBlobPublicAccess to false.", STORAGE, bad_when("properties.allowBlobPublicAccess", True)),
    Rule("SEC002", "medium", "Security", "Storage account keys are allowed",
         "An account key gives full access and cannot be tied to a person or app.",
         "Set allowSharedKeyAccess to false and use Entra ID. Check that nothing still uses a key first.",
         STORAGE, bad_when("properties.allowSharedKeyAccess", True, missing=True)),
    Rule("SEC003", "high", "Security", "Storage accepts unencrypted traffic",
         "Data could be read while it travels over HTTP.",
         "Set supportsHttpsTrafficOnly to true.", STORAGE,
         bad_when("properties.supportsHttpsTrafficOnly", False)),
    Rule("SEC004", "medium", "Security", "Old TLS versions are allowed",
         "TLS 1.0 and 1.1 have known weaknesses.",
         "Set minimumTlsVersion to TLS1_2 or newer.", STORAGE,
         bad_when("properties.minimumTlsVersion", "TLS1_0", "TLS1_1")),
    Rule("SEC005", "medium", "Security", "Key Vault uses access policies",
         "Access policies are harder to audit and limit than role assignments.",
         "Set enableRbacAuthorization to true, and assign roles before you switch.", VAULT,
         bad_when("properties.enableRbacAuthorization", False)),
    Rule("SEC006", "medium", "Security", "AI service accepts API keys",
         "A leaked key lets anyone use the service at your cost.",
         "Set disableLocalAuth to true and use a managed identity.", AI,
         bad_when("properties.disableLocalAuth", False, missing=True)),
    Rule("SEC007", "high", "Security", "Web app accepts HTTP",
         "Sign-in cookies and data could travel without encryption.",
         "Set httpsOnly to true.", SITES, bad_when("properties.httpsOnly", False, missing=True)),
    Rule("SEC008", "low", "Security", "Web app has no managed identity",
         "Without one, the app usually needs stored passwords or keys to reach other services.",
         "Add an identity block and grant it only the roles it needs.", SITES, no_identity),
    Rule("SEC009", "high", "Security", "Container registry admin user is on",
         "The admin user is one shared password with full push and pull access.",
         "Set adminUserEnabled to false and use the AcrPull role.",
         ("Microsoft.ContainerRegistry/registries",), bad_when("properties.adminUserEnabled", True)),
    Rule("SEC010", "high", "Security", "Admin port is open to the internet",
         "Open SSH, Remote Desktop and WinRM ports are attacked constantly.",
         "Limit the source address, or use Azure Bastion.", NSG, open_admin_port),
    Rule("SEC011", "medium", "Security", "AKS local accounts are on",
         "Local accounts skip Entra ID, so you cannot tell who did what.",
         "Set disableLocalAccounts to true after you set up Entra ID sign-in.", AKS,
         bad_when("properties.disableLocalAccounts", False, missing=True)),
    Rule("SEC012", "medium", "Security", "SQL server allows public network access",
         "The server can be reached from the internet and relies on firewall rules alone.",
         "Set publicNetworkAccess to Disabled and add a private endpoint.", SQL,
         bad_when("properties.publicNetworkAccess", "Enabled", missing=True)),
    Rule("REL001", "high", "Reliability", "Key Vault can be permanently deleted",
         "Without purge protection, deleted keys and secrets can be lost for good.",
         "Set enablePurgeProtection to true. You cannot turn it off later.", VAULT,
         bad_when("properties.enablePurgeProtection", False, missing=True)),
    Rule("REL002", "medium", "Reliability", "Storage keeps copies in one data center",
         "A data center failure can make the data unavailable or lose it.",
         "Use ZRS or GZRS for data that you cannot easily rebuild.", STORAGE,
         bad_when("sku.name", "Standard_LRS", "Premium_LRS", "StandardV2_LRS")),
    Rule("REL003", "low", "Reliability", "Virtual machine has no availability zone",
         "You have not chosen where it runs, so several machines could share one failure.",
         "Spread machines across zones, or use a zone-redundant scale set.",
         ("Microsoft.Compute/virtualMachines",), no_zone),
    Rule("REL004", "medium", "Reliability", "Premium plan runs one instance",
         "The app goes down when that instance restarts or fails.",
         "Run at least two instances, or three with zone redundancy.",
         ("Microsoft.Web/serverfarms",), single_instance),
    Rule("COST001", "low", "Cost", "Logs are kept for more than a year",
         "Interactive log storage costs add up over long periods.",
         "Shorten retentionInDays, or move older logs to long-term retention.",
         ("Microsoft.OperationalInsights/workspaces",), long_retention),
]

SECRET_RULES = {
    "SEC101": ("Secret parameter is not marked secure",
               "Its value is saved in the deployment history in plain text.",
               "Add @secure() above the parameter."),
    "SEC102": ("Secret is written in the file",
               "Anyone who can read the code can read the secret.",
               "Remove it, change the secret, and load it from Key Vault."),
    "SEC103": ("Output may expose a secret",
               "Outputs are saved in the deployment history in plain text.",
               "Remove the output and read the value from the resource when you need it."),
}


def is_secret_name(name: str) -> bool:
    return bool(SECRET_NAME.search(name)) and not NOT_A_SECRET.search(name)


def is_secret_value(value: object) -> bool:
    return isinstance(value, str) and not NOT_A_SECRET_VALUE.search(value)


def secret_literals(block: Block) -> Iterator[int]:
    for name, prop in block.props.items():
        if is_secret_name(name) and is_secret_value(prop.value):
            yield prop.line
        stack = [prop.value]
        while stack:
            value = stack.pop()
            if isinstance(value, Block):
                yield from secret_literals(value)
            elif isinstance(value, list):
                stack.extend(item.value for item in value)


def find_secrets(file: BicepFile) -> Iterator[Finding]:
    def make(rule: str, line: int, name: str) -> Finding:
        title, why, fix = SECRET_RULES[rule]
        return Finding(rule, "high", "Security", line, title, why, fix, name)

    for param in file.params:
        if not is_secret_name(param.name):
            continue
        if not param.secure and re.match(r"(string|object)\b", param.type):
            yield make("SEC101", param.line, param.name)
        if param.default and is_secret_value(param.default.value):
            yield make("SEC102", param.line, param.name)
    for name, prop in file.variables.items():
        if is_secret_name(name) and is_secret_value(prop.value):
            yield make("SEC102", prop.line, name)
        elif isinstance(prop.value, Block):
            for line in secret_literals(prop.value):
                yield make("SEC102", line, name)
    for resource in file.resources:
        for line in secret_literals(resource.body):
            yield make("SEC102", line, resource.symbol)
    secure = {p.name for p in file.params if p.secure}
    for name, line, text in file.outputs:
        words = set(re.findall(r"[A-Za-z_]\w*", text))
        if re.search(r"\blist(Keys|Secrets|ConnectionStrings|Credentials|AccountSas)\b", text, re.I) or (
            words & secure
        ):
            yield make("SEC103", line, name)


def ignored_rules(file: BicepFile, line: int) -> set[str]:
    """Rules switched off by a comment on the same line or the line above."""
    found: set[str] = set()
    for number in (line, line - 1):
        if 1 <= number <= len(file.lines):
            match = re.search(r"//\s*reviewer:ignore\s+([A-Z0-9, ]+)", file.lines[number - 1])
            if match:
                found |= set(re.findall(r"[A-Z]+\d+", match[1]))
    return found


def run_rules(file: BicepFile) -> list[Finding]:
    context = Context(file)
    findings = list(find_secrets(file))
    for resource in file.resources:
        if resource.existing:
            continue
        for rule in RULES:
            if resource.type.lower() in {t.lower() for t in rule.types}:
                for line in rule.check(context, resource):
                    findings.append(Finding(rule.id, rule.severity, rule.pillar, line, rule.title,
                                            rule.why, rule.fix, resource.symbol))
    findings = [f for f in findings if f.rule not in ignored_rules(file, f.line)]
    return sorted(set(findings), key=lambda f: (-SEVERITIES.index(f.severity), f.line, f.rule))
