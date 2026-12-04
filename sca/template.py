"""
Minimal renderer for the Jinja2 subset used in templates/*.j2.

Supported, with Ansible's whitespace rules (trim_blocks on, lstrip_blocks off,
trailing newline kept):

    {{ name }}  {{ name.attr }}         variable output
    {% if [not] name %} … {% else %} … {% endif %}
    {% for item in name %} … {% endfor %}   with loop.last
    {# comment #}

Values are looked up by name; anything more complex belongs in Python (see
sca/localvars.py:derive_facts), so the templates stay renderable by both this
module and Ansible. An undefined name is an error, as in Ansible.
"""

import re
from dataclasses import dataclass, field
from typing import Any, Mapping, Union

# A block tag or comment swallows the newline right after it (trim_blocks)
_TOKEN_RE = re.compile(r"\{\{(.*?)\}\}|\{%(.*?)%\}\n?|\{#.*?#\}\n?", re.S)
_NAME_RE = re.compile(r"^[A-Za-z_]\w*(\.[A-Za-z_]\w*)*$")


class TemplateError(Exception):
    """Raised for unsupported syntax or undefined variables."""


@dataclass(frozen=True)
class _Var:
    path: str


@dataclass(frozen=True)
class _If:
    path: str
    negate: bool
    body: list["_Node"] = field(default_factory=list)
    orelse: list["_Node"] = field(default_factory=list)


@dataclass(frozen=True)
class _For:
    item: str
    path: str
    body: list["_Node"] = field(default_factory=list)


_Node = Union[str, _Var, _If, _For]


def _check_name(path: str) -> str:
    if not _NAME_RE.match(path):
        raise TemplateError(f"Unsupported expression: {path!r}")
    return path


def _tokenize(source: str) -> list[tuple[str, str]]:
    tokens: list[tuple[str, str]] = []
    pos = 0
    for match in _TOKEN_RE.finditer(source):
        if match.start() > pos:
            tokens.append(("text", source[pos:match.start()]))
        if match.group(1) is not None:
            tokens.append(("var", match.group(1).strip()))
        elif match.group(2) is not None:
            tokens.append(("tag", match.group(2).strip()))
        pos = match.end()
    if pos < len(source):
        tokens.append(("text", source[pos:]))
    return tokens


def _parse(tokens: list[tuple[str, str]], pos: int, stop: tuple[str, ...]) -> tuple[list[_Node], int, str]:
    """Parse nodes until one of the stop tags; return (nodes, next pos, stop tag)."""
    nodes: list[_Node] = []
    while pos < len(tokens):
        kind, value = tokens[pos]
        pos += 1
        if kind == "text":
            nodes.append(value)
        elif kind == "var":
            nodes.append(_Var(_check_name(value)))
        elif value in stop:
            return nodes, pos, value
        else:
            node, pos = _parse_tag(tokens, pos, value)
            nodes.append(node)
    if stop:
        raise TemplateError(f"Missing {{% {stop[-1]} %}}")
    return nodes, pos, ""


def _parse_tag(tokens: list[tuple[str, str]], pos: int, tag: str) -> tuple[_Node, int]:
    words = tag.split()
    if words[0] == "if" and len(words) in (2, 3):
        negate = len(words) == 3
        if negate and words[1] != "not":
            raise TemplateError(f"Unsupported condition: {tag!r}")
        body, pos, end = _parse(tokens, pos, ("else", "endif"))
        orelse: list[_Node] = []
        if end == "else":
            orelse, pos, _ = _parse(tokens, pos, ("endif",))
        return _If(_check_name(words[-1]), negate, body, orelse), pos
    if words[0] == "for" and len(words) == 4 and words[2] == "in":
        body, pos, _ = _parse(tokens, pos, ("endfor",))
        return _For(_check_name(words[1]), _check_name(words[3]), body), pos
    raise TemplateError(f"Unsupported tag: {{% {tag} %}}")


def _lookup(context: Mapping[str, Any], path: str) -> Any:
    value: Any = context
    for part in path.split("."):
        if isinstance(value, Mapping) and part in value:
            value = value[part]
        else:
            raise TemplateError(f"Undefined variable: {path}")
    return value


def _render_nodes(nodes: list[_Node], context: Mapping[str, Any]) -> str:
    out: list[str] = []
    for node in nodes:
        if isinstance(node, str):
            out.append(node)
        elif isinstance(node, _Var):
            out.append(str(_lookup(context, node.path)))
        elif isinstance(node, _If):
            truth = bool(_lookup(context, node.path)) != node.negate
            out.append(_render_nodes(node.body if truth else node.orelse, context))
        else:
            items = list(_lookup(context, node.path))
            for index, item in enumerate(items):
                loop = {"last": index == len(items) - 1, "first": index == 0}
                out.append(_render_nodes(node.body, {**context, node.item: item, "loop": loop}))
    return "".join(out)


def render(source: str, context: Mapping[str, Any]) -> str:
    """Render template source with the given variables."""
    nodes, _, _ = _parse(_tokenize(source), 0, ())
    return _render_nodes(nodes, context)
