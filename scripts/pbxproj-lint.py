#!/usr/bin/env python3
"""
scripts/pbxproj-lint.py — validate project.pbxproj without Xcode.

`xcodebuild` says only "The project is damaged and cannot be opened due to a parse
error", which is useless in CI. project.pbxproj is an **old-style (OpenStep) plist**,
whose rules are stricter than they look:

  * every dictionary value must be terminated by `;`
  * a bare (unquoted) string may NOT contain spaces, so `name = Fork Additions;`
    is a parse error — it must be `name = "Fork Additions";`

This linter implements that grammar and, on top of it, checks that every object id
referenced by a build phase is actually defined (a dangling id also breaks Xcode).

Usage:
    python3 scripts/pbxproj-lint.py [AltStore.xcodeproj/project.pbxproj]
"""

from __future__ import annotations

import re
import sys

BARE_CHARS = re.compile(r"[A-Za-z0-9_$/:.\-+@~]+")


class ParseError(Exception):
    pass


class Token:
    __slots__ = ("kind", "value", "line")

    def __init__(self, kind: str, value: str, line: int):
        self.kind = kind
        self.value = value
        self.line = line

    def __repr__(self) -> str:
        return f"{self.kind}({self.value!r})@{self.line}"


def tokenize(text: str) -> list[Token]:
    tokens: list[Token] = []
    i = 0
    line = 1
    length = len(text)

    while i < length:
        char = text[i]

        if char == "\n":
            line += 1
            i += 1
            continue

        if char in " \t\r":
            i += 1
            continue

        # Comments must be skipped *before* anything else, otherwise `/*` inside a
        # path or a stray `//` breaks the tokenizer.
        if text.startswith("/*", i):
            end = text.find("*/", i + 2)
            if end == -1:
                raise ParseError(f"unterminated comment at line {line}")
            line += text.count("\n", i, end)
            i = end + 2
            continue

        if text.startswith("//", i):
            end = text.find("\n", i)
            i = length if end == -1 else end
            continue

        if char in "{}()=;,":
            tokens.append(Token(char, char, line))
            i += 1
            continue

        if char == '"':
            i += 1
            value = []
            while i < length and text[i] != '"':
                if text[i] == "\\" and i + 1 < length:
                    value.append(text[i + 1])
                    i += 2
                    continue
                if text[i] == "\n":
                    line += 1
                value.append(text[i])
                i += 1
            if i >= length:
                raise ParseError(f"unterminated string at line {line}")
            i += 1
            tokens.append(Token("string", "".join(value), line))
            continue

        match = BARE_CHARS.match(text, i)
        if match:
            tokens.append(Token("string", match.group(0), line))
            i = match.end()
            continue

        raise ParseError(f"unexpected character {char!r} at line {line}")

    return tokens


class Parser:
    def __init__(self, tokens: list[Token]):
        self.tokens = tokens
        self.index = 0

    def peek(self) -> Token | None:
        return self.tokens[self.index] if self.index < len(self.tokens) else None

    def next(self) -> Token:
        token = self.peek()
        if token is None:
            raise ParseError("unexpected end of file")
        self.index += 1
        return token

    def expect(self, kind: str) -> Token:
        token = self.next()
        if token.kind != kind:
            raise ParseError(
                f"expected {kind!r} but found {token.value!r} ({token.kind}) at line {token.line}"
            )
        return token

    def parse_value(self):
        token = self.peek()
        if token is None:
            raise ParseError("unexpected end of file while reading a value")
        if token.kind == "{":
            return self.parse_dict()
        if token.kind == "(":
            return self.parse_array()
        if token.kind == "string":
            self.next()
            return token.value
        raise ParseError(f"unexpected {token.kind!r} ({token.value!r}) at line {token.line}")

    def parse_dict(self) -> dict:
        self.expect("{")
        result = {}
        while True:
            token = self.peek()
            if token is None:
                raise ParseError("unterminated dictionary")
            if token.kind == "}":
                self.next()
                return result
            key = self.expect("string").value
            self.expect("=")
            result[key] = self.parse_value()
            terminator = self.next()
            if terminator.kind != ";":
                raise ParseError(
                    "missing semicolon after value for key "
                    f"{key!r} at line {terminator.line} (found {terminator.value!r}); "
                    "values containing spaces must be quoted"
                )

    def parse_array(self) -> list:
        self.expect("(")
        result = []
        while True:
            token = self.peek()
            if token is None:
                raise ParseError("unterminated array")
            if token.kind == ")":
                self.next()
                return result
            result.append(self.parse_value())
            token = self.peek()
            if token is not None and token.kind == ",":
                self.next()
                continue
            if token is not None and token.kind == ")":
                self.next()
                return result
            if token is None:
                raise ParseError("unterminated array")
            raise ParseError(f"expected ',' or ')' but found {token.value!r} at line {token.line}")


def main() -> int:
    path = sys.argv[1] if len(sys.argv) > 1 else "AltStore.xcodeproj/project.pbxproj"

    with open(path, encoding="utf-8") as handle:
        text = handle.read()

    try:
        tokens = tokenize(text)
        root = Parser(tokens).parse_value()
    except ParseError as error:
        print(f"✗ {path}: parse error: {error}", file=sys.stderr)
        return 1

    if not isinstance(root, dict):
        print(f"✗ {path}: root is not a dictionary", file=sys.stderr)
        return 1

    objects = root.get("objects")
    if not isinstance(objects, dict):
        print(f"✗ {path}: missing 'objects' dictionary", file=sys.stderr)
        return 1

    # Referencing an object id that is not defined also makes Xcode fail to open
    # the project, so check every build phase file reference.
    undefined: list[str] = []
    for object_id, value in objects.items():
        if not isinstance(value, dict):
            undefined.append(f"{object_id} is not a dictionary")
            continue
        for phase_key in ("files", "children", "buildPhases", "buildConfigurations"):
            entries = value.get(phase_key)
            if not isinstance(entries, list):
                continue
            for entry in entries:
                if isinstance(entry, str) and entry not in objects:
                    undefined.append(f"{object_id}.{phase_key} references undefined object {entry}")

    if undefined:
        print(f"✗ {path}: {len(undefined)} dangling reference(s):", file=sys.stderr)
        for issue in undefined[:20]:
            print("   " + issue, file=sys.stderr)
        return 1

    print(f"✓ {path}: valid old-style plist ({len(objects)} objects, {len(tokens)} tokens)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
