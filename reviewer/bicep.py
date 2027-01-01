"""A small, forgiving Bicep reader that keeps line numbers.

It does not evaluate expressions. Anything it cannot work out becomes an Expr,
and the rules treat an Expr as "unknown" instead of guessing.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

TOKEN = re.compile(
    r"""
    (?P<space>[ \t\r]+)
  | (?P<comment>//[^\n]*|/\*.*?\*/|\#[^\n]*)
  | (?P<newline>\n)
  | (?P<multi>'''.*?''')
  | (?P<number>\d+)
  | (?P<name>[A-Za-z_][A-Za-z0-9_]*)
  | (?P<op>::|\?\?|\?\.|\.\?|=>|==|!=|=~|!~|<=|>=|&&|\|\||\.\.\.|[{}\[\]():,.=?!<>+\-*/%@|;])
    """,
    re.VERBOSE | re.DOTALL,
)


class BicepError(ValueError):
    pass


@dataclass(frozen=True)
class Token:
    kind: str
    text: str
    line: int
    start: int
    end: int


@dataclass(frozen=True)
class Expr:
    """An expression that is not a plain value."""

    text: str


@dataclass
class Prop:
    value: object
    line: int


@dataclass
class Block:
    """An object such as { a: 1 }. Keys are lower case, because Azure ignores case."""

    line: int
    props: dict[str, Prop] = field(default_factory=dict)

    def find(self, path: str) -> Prop | None:
        current: object = self
        prop = None
        for part in path.lower().split("."):
            if not isinstance(current, Block) or part not in current.props:
                return None
            prop = current.props[part]
            current = prop.value
        return prop


@dataclass
class Param:
    name: str
    type: str
    line: int
    secure: bool
    default: Prop | None


@dataclass
class Resource:
    symbol: str
    type: str
    api_version: str
    line: int
    body: Block
    existing: bool
    looped: bool


@dataclass
class BicepFile:
    path: str
    text: str
    params: list[Param]
    variables: dict[str, Prop]
    resources: list[Resource]
    outputs: list[tuple[str, int, str]]

    @property
    def lines(self) -> list[str]:
        return self.text.splitlines()


def _string_end(text: str, start: int) -> int:
    """Return the position after a quoted string, including any ${...} parts."""
    i = start + 1
    while i < len(text):
        if text[i] == "\\":
            i += 2
        elif text[i] == "'":
            return i + 1
        elif text[i] == "\n":
            break
        elif text.startswith("${", i):
            depth, i = 1, i + 2
            while i < len(text) and depth:
                if text[i] == "'":
                    i = _string_end(text, i)
                    continue
                depth += {"{": 1, "}": -1}.get(text[i], 0)
                i += 1
        else:
            i += 1
    raise BicepError(f"line {text.count(chr(10), 0, start) + 1}: a string is not closed")


def tokenize(text: str) -> list[Token]:
    tokens, position, line = [], 0, 1
    while position < len(text):
        if text[position] == "'" and not text.startswith("'''", position):
            end, kind = _string_end(text, position), "string"
        else:
            match = TOKEN.match(text, position)
            if match:
                end, kind = match.end(), match.lastgroup
            elif text[position] in "$&^~`\"\ufeff":
                position += 1
                continue
            else:
                raise BicepError(f"line {line}: unexpected character {text[position]!r}")
        piece = text[position:end]
        if kind not in ("space", "comment"):
            tokens.append(Token(kind, piece, line, position, end))
        line += piece.count("\n")
        position = end
    tokens.append(Token("end", "", line, position, position))
    return tokens


class Parser:
    OPEN = {"{": "}", "[": "]", "(": ")"}
    JOINS = ("?", ":", "&&", "||", "??", ".", ".?", "+", "==", "!=")

    def __init__(self, text: str, path: str):
        self.text, self.path = text, path
        self.tokens = tokenize(text)
        self.i = 0

    @property
    def now(self) -> Token:
        return self.tokens[self.i]

    def take(self, text: str | None = None) -> Token:
        token = self.now
        if text is not None and token.text != text:
            raise BicepError(f"line {token.line}: expected {text!r}, found {token.text!r}")
        if token.kind != "end":
            self.i += 1
        return token

    def skip_newlines(self) -> None:
        while self.now.kind == "newline":
            self.i += 1

    def skip_group(self) -> None:
        """Skip one bracketed group, including nested ones."""
        closers = [self.OPEN[self.take().text]]
        while closers:
            token = self.take()
            if token.kind == "end":
                raise BicepError(f"line {token.line}: a bracket is not closed")
            if token.text in self.OPEN:
                closers.append(self.OPEN[token.text])
            elif token.text == closers[-1]:
                closers.pop()

    def expression(self, stops: tuple[str, ...] = ()) -> Prop:
        """Read one value. Plain values are returned as Python values."""
        first = self.now
        begin = self.i
        value: object = None
        if first.text == "{":
            value = self.block()
        elif first.text == "[":
            value = self.array()
        elif first.kind in ("string", "multi"):
            self.take()
            value = self.plain_string(first)
        elif first.kind == "number":
            value = int(self.take().text)
        elif first.text in ("true", "false", "null"):
            value = {"true": True, "false": False, "null": None}[self.take().text]
        simple = self.i > begin
        if simple and self.at_end(stops):
            return Prop(value, first.line)
        while not self.at_end(stops):
            if self.now.text in self.OPEN:
                self.skip_group()
            elif self.take().text in self.JOINS:
                self.skip_newlines()
            # An expression can go on to the next line with ?, : or an operator.
            ahead = self.i
            while self.tokens[ahead].kind == "newline":
                ahead += 1
            if ahead > self.i and self.tokens[ahead].text in self.JOINS:
                self.i = ahead
        if self.i == begin:
            raise BicepError(f"line {first.line}: a value is missing")
        return Prop(Expr(self.text[first.start : self.tokens[self.i - 1].end]), first.line)

    def at_end(self, stops: tuple[str, ...]) -> bool:
        return self.now.kind in ("newline", "end") or self.now.text in (",", "}", "]", ")", *stops)

    @staticmethod
    def plain_string(token: Token) -> object:
        if token.kind == "multi":
            return token.text[3:-3]
        if re.search(r"(?<!\\)\$\{", token.text):
            return Expr(token.text)
        return re.sub(r"\\(.)", lambda m: {"n": "\n", "t": "\t"}.get(m[1], m[1]), token.text[1:-1])

    def block(self) -> Block:
        result = Block(self.take("{").line)
        while True:
            self.skip_newlines()
            if self.now.text == ",":
                self.take()
                continue
            if self.now.text == "}":
                self.take()
                return result
            self.decorators()
            token = self.now
            if token.text == "...":  # spread: its keys are unknown
                self.take()
                result.props["..."] = self.expression()
            elif token.text == "resource" and self.tokens[self.i + 1].kind == "name":
                self.nested.append(self.resource(self.parent_type))
            elif token.kind in ("name", "string", "number"):
                self.take()
                key = self.plain_string(token) if token.kind == "string" else token.text
                self.take(":")
                self.skip_newlines()
                prop = self.expression()
                name = key.text if isinstance(key, Expr) else str(key)
                result.props[name.lower()] = Prop(prop.value, token.line)
            else:
                raise BicepError(f"line {token.line}: unexpected {token.text!r} in an object")

    def array(self) -> object:
        begin = self.i
        start = self.take("[")
        self.skip_newlines()
        if self.now.text == "for":
            self.i = begin
            self.skip_group()
            return Expr(self.text[start.start : self.tokens[self.i - 1].end])
        items: list[Prop] = []
        while True:
            self.skip_newlines()
            if self.now.text == ",":
                self.take()
            elif self.now.text == "]":
                self.take()
                return items
            else:
                items.append(self.expression())

    def decorators(self) -> list[str]:
        names = []
        while self.now.text == "@":
            self.take()
            start = self.now.start
            while self.now.kind == "name" or self.now.text == ".":
                self.take()
            names.append(self.text[start : self.tokens[self.i - 1].end])
            if self.now.text == "(":
                self.skip_group()
            self.skip_newlines()
        return names

    nested: list[Resource]
    parent_type: str

    def resource(self, parent: str = "") -> Resource:
        line = self.take("resource").line
        symbol = self.take().text
        kind, _, version = str(self.plain_string(self.take())).partition("@")
        if parent and "/" not in kind.partition("/")[0] and "." not in kind.partition("/")[0]:
            kind = f"{parent}/{kind}"
        existing = self.now.text == "existing"
        if existing:
            self.take()
        self.take("=")
        self.skip_newlines()
        looped = self.now.text == "["
        if looped:
            self.take("[")
            self.skip_newlines()
            self.take("for")
            while self.now.text not in (":", "{"):
                if self.now.text in ("(", "["):
                    self.skip_group()
                else:
                    if self.now.kind == "end":
                        raise BicepError(f"line {line}: a loop is not complete")
                    self.take()
            self.take(":")
            self.skip_newlines()
        if self.now.text == "if":
            self.take()
            self.skip_group()
            self.skip_newlines()
        outer, self.parent_type = self.parent_type, kind
        body = self.block()
        self.parent_type = outer
        if looped:
            self.skip_newlines()
            self.take("]")
        return Resource(symbol, kind, version, line, body, existing, looped)

    def file(self) -> BicepFile:
        self.nested, self.parent_type = [], ""
        result = BicepFile(self.path, self.text, [], {}, [], [])
        while True:
            self.skip_newlines()
            if self.now.kind == "end":
                break
            decorators = self.decorators()
            token = self.now
            if token.text == "resource":
                result.resources.append(self.resource())
            elif token.text == "param":
                self.take()
                name = self.take().text
                start = self.now.start
                while self.now.text != "=" and self.now.kind not in ("newline", "end"):
                    if self.now.text in self.OPEN:
                        self.skip_group()
                    else:
                        self.take()
                type_name = self.text[start : self.tokens[self.i - 1].end].strip()
                default = None
                if self.now.text == "=":
                    self.take()
                    default = self.expression()
                secure = any(d.split(".")[-1] == "secure" for d in decorators)
                result.params.append(Param(name, type_name, token.line, secure, default))
            elif token.text == "var":
                self.take()
                name = self.take().text
                while self.now.text != "=" and self.now.kind != "end":
                    self.take()
                self.take("=")
                self.skip_newlines()
                result.variables[name] = self.expression()
            elif token.text == "output":
                self.take()
                name = self.take().text
                while self.now.text != "=" and self.now.kind != "end":
                    self.take()
                self.take("=")
                start = self.now.start
                self.expression()
                text = self.text[start : self.tokens[self.i - 1].end]
                result.outputs.append((name, token.line, text))
            else:  # module, func, type, import, targetScope and so on
                while self.now.kind not in ("newline", "end"):
                    if self.now.text in self.OPEN:
                        self.skip_group()
                    else:
                        self.take()
        result.resources.extend(self.nested)
        result.resources.sort(key=lambda r: r.line)
        return result


def parse(text: str, path: str = "main.bicep") -> BicepFile:
    return Parser(text.replace("\r\n", "\n"), path).file()
