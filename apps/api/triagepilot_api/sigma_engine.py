"""A small, strict Sigma evaluator over TriagePilot's NORMALIZED events (the validator in ``tp_enrichment.sigma`` decides whether a rule is importable; this decides
whether it matches).

Supported: selections as a mapping (fields AND-ed), a list of mappings (OR-ed) or a keyword list; modifiers ``contains startswith endswith all re cidr lt lte gt gte
exists`` (case-insensitive string comparison, ``*``/``?`` wildcards in plain values); conditions with ``and or not``, parentheses, ``1 of``/``any of``/``all of``
(``them`` or ``prefix*``). NOT supported, and refused at import with the reason (never silently ignored): aggregations (``| count() ...``), ``near``, ``timeframe``,
correlation rules, field references and encoding modifiers (``base64``, ``wide``, ``windash``...). A rule that this engine cannot run must not look "tested".

Fields are resolved through ``tp_enrichment.sigma.FIELD_MAP`` (sigma field -> ``fields.<path>`` | ``entity:<kind>`` | ``title``).
Regular expressions run only with a length cap and a guard against nested quantifiers (a tenant-supplied pattern runs on the ingest path).
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from tp_enrichment.sigma import FIELD_MAP

MAX_REGEX = 300
_NESTED_QUANT = re.compile(r"\([^)]*[+*][^)]*\)\s*[+*{]")
_SUPPORTED_MODS = {"contains", "startswith", "endswith", "all", "re", "cidr", "lt", "lte", "gt", "gte", "exists"}


class UnsupportedRule(Exception):
    def __init__(self, problems: list[str]):
        super().__init__("; ".join(problems))
        self.problems = problems


@dataclass
class Compiled:
    predicate: Callable[[Any], bool]
    selections: list[str] = field(default_factory=list)


def _wild(pattern: str, *, lead: bool = False, trail: bool = False) -> re.Pattern[str]:
    r"""Case-insensitive full match of a Sigma value: ``*``/``?`` are wildcards, ``\*`` ``\?`` ``\\`` are the literal characters, any other backslash is literal (Windows
    paths). ``lead``/``trail`` add the wildcard a ``contains``/``startswith``/``endswith`` modifier means, AFTER the value was read: a value that ends in a backslash
    (``\Temp\``) keeps it as a literal instead of being merged with the added ``*``."""
    out, i = ([".*"] if lead else []), 0
    while i < len(pattern):
        c = pattern[i]
        if c == "\\" and i + 1 < len(pattern) and pattern[i + 1] in "*?\\":
            out.append(re.escape(pattern[i + 1]))
            i += 2
            continue
        out.append(".*" if c == "*" else "." if c == "?" else re.escape(c))
        i += 1
    if trail:
        out.append(".*")
    return re.compile("^" + "".join(out) + "$", re.I | re.S)


def _event_values(ev: Any, target: str) -> list[Any]:  # noqa: ANN401
    """The value(s) a normalized event holds for one mapped target."""
    if target == "title":
        return [ev.title]
    if target.startswith("entity:"):
        kind = target.split(":", 1)[1]
        return [e.value for e in ev.entities if e.kind == kind]
    cur: Any = ev.fields
    for part in target.removeprefix("fields.").split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return []
    if isinstance(cur, list):
        return [x for x in cur if x is not None]
    return [] if cur is None else [cur]


def _as_text(v: Any) -> str:  # noqa: ANN401
    return ("true" if v else "false") if isinstance(v, bool) else str(v)


def _num(v: Any) -> float | None:  # noqa: ANN401
    try:
        return float(v)
    except (TypeError, ValueError):
        return None


def _value_test(mods: list[str], want: Any) -> Callable[[Any], bool]:  # noqa: ANN401
    """Predicate over ONE event value for ONE wanted value."""
    if "re" in mods:
        pat = str(want)
        if len(pat) > MAX_REGEX or _NESTED_QUANT.search(pat):
            raise UnsupportedRule([f"regular expression too long or with nested quantifiers: {pat[:40]!r}"])
        try:
            rx = re.compile(pat, re.I)
        except re.error as e:
            raise UnsupportedRule([f"invalid regular expression: {e}"]) from None
        return lambda v: bool(rx.search(_as_text(v)))
    if "cidr" in mods:
        try:
            net = ipaddress.ip_network(str(want), strict=False)
        except ValueError:
            raise UnsupportedRule([f"invalid CIDR {want!r}"]) from None

        def in_net(v: Any) -> bool:  # noqa: ANN401
            try:
                return ipaddress.ip_address(_as_text(v)) in net
            except ValueError:
                return False

        return in_net
    for op, fn in (("lt", lambda a, b: a < b), ("lte", lambda a, b: a <= b), ("gt", lambda a, b: a > b), ("gte", lambda a, b: a >= b)):
        if op in mods:
            w = _num(want)
            if w is None:
                raise UnsupportedRule([f"|{op} needs a number, got {want!r}"])
            return lambda v, fn=fn, w=w: (n := _num(v)) is not None and fn(n, w)
    text = _as_text(want)
    if "contains" in mods:
        rx = _wild(text, lead=True, trail=True)
    elif "startswith" in mods:
        rx = _wild(text, trail=True)
    elif "endswith" in mods:
        rx = _wild(text, lead=True)
    else:
        rx = _wild(text)
    return lambda v: bool(rx.match(_as_text(v)))


def _field_test(key: str, want: Any) -> Callable[[Any], bool]:  # noqa: ANN401
    name, *mods = key.split("|")
    mods = [m.lower() for m in mods]
    bad = [m for m in mods if m not in _SUPPORTED_MODS]
    if bad:
        raise UnsupportedRule([f"modifier |{bad[0]} is not supported (field {name})"])
    target = FIELD_MAP.get(name.lower())
    if target is None:
        raise UnsupportedRule([f"field {name} has no mapping to a normalized field"])
    if "exists" in mods:
        wanted = bool(want)
        return lambda ev: bool(_event_values(ev, target)) == wanted
    wants = want if isinstance(want, list) else [want]
    if not wants:
        raise UnsupportedRule([f"field {name} has no values"])
    if any(w is None for w in wants):
        if len(wants) > 1:
            raise UnsupportedRule([f"field {name}: null cannot be mixed with other values"])
        return lambda ev: not [v for v in _event_values(ev, target) if v not in ("", None)]
    tests = [_value_test(mods, w) for w in wants]
    combine_all = "all" in mods

    def run(ev: Any) -> bool:  # noqa: ANN401
        values = _event_values(ev, target)
        if not values:
            return False
        if combine_all:
            return all(any(t(v) for v in values) for t in tests)
        return any(t(v) for t in tests for v in values)

    return run


def _keyword_test(words: list[Any]) -> Callable[[Any], bool]:
    rxs = [_wild(_as_text(w), lead=True, trail=True) for w in words]
    return lambda ev: any(r.match(h) for r in rxs for h in [ev.title, *[_as_text(v) for v in _event_values(ev, "fields.message")]])


def _selection(sel: Any) -> Callable[[Any], bool]:  # noqa: ANN401
    if isinstance(sel, dict):
        tests = [_field_test(str(k), v) for k, v in sel.items()]
        return lambda ev: all(t(ev) for t in tests)
    if isinstance(sel, list):
        if sel and all(isinstance(i, dict) for i in sel):
            alts = [_selection(i) for i in sel]
            return lambda ev: any(a(ev) for a in alts)
        if sel and all(isinstance(i, str | int | float) for i in sel):
            return _keyword_test(sel)
    if isinstance(sel, str):
        return _keyword_test([sel])
    raise UnsupportedRule(["a selection must be a mapping, a list of mappings or a list of keywords"])


def _both(a: Callable[[Any], bool], b: Callable[[Any], bool]) -> Callable[[Any], bool]:
    return lambda ev: a(ev) and b(ev)


def _either(a: Callable[[Any], bool], b: Callable[[Any], bool]) -> Callable[[Any], bool]:
    return lambda ev: a(ev) or b(ev)


_TOKEN = re.compile(r"\(|\)|[A-Za-z0-9_*]+")


def _parse_condition(text: str, sels: dict[str, Callable[[Any], bool]]) -> Callable[[Any], bool]:
    if "|" in text:
        raise UnsupportedRule(["aggregation conditions (| count() ...) are not supported"])
    toks = _TOKEN.findall(text)
    if not toks or "".join(toks).replace(" ", "") != re.sub(r"\s+", "", text):
        raise UnsupportedRule([f"cannot read the condition: {text!r}"])
    pos = 0

    def peek() -> str | None:
        return toks[pos].lower() if pos < len(toks) else None

    def take() -> str:
        nonlocal pos
        pos += 1
        return toks[pos - 1]

    def names(spec: str) -> list[Callable[[Any], bool]]:
        if spec.lower() == "them":
            found = list(sels.values())
        else:
            rx = re.compile("^" + re.escape(spec).replace(r"\*", ".*") + "$")
            found = [f for n, f in sels.items() if rx.match(n)]
        if not found:
            raise UnsupportedRule([f"condition refers to no selection: {spec}"])
        return found

    def primary() -> Callable[[Any], bool]:
        t = peek()
        if t is None:
            raise UnsupportedRule(["condition ends unexpectedly"])
        if t == "(":
            take()
            inner = or_expr()
            if peek() != ")":
                raise UnsupportedRule(["missing closing parenthesis in the condition"])
            take()
            return inner
        if t == "not":
            take()
            inner = primary()
            return lambda ev: not inner(ev)
        if t in ("1", "any", "all"):
            quant = take().lower()
            if peek() != "of":
                raise UnsupportedRule([f"expected 'of' after {quant}"])
            take()
            if peek() is None:
                raise UnsupportedRule(["expected a selection name after 'of'"])
            group = names(take())
            return (lambda ev: all(g(ev) for g in group)) if quant == "all" else (lambda ev: any(g(ev) for g in group))
        name = take()
        if name not in sels:
            raise UnsupportedRule([f"condition refers to an unknown selection: {name}"])
        return sels[name]

    def and_expr() -> Callable[[Any], bool]:
        left = primary()
        while peek() == "and":
            take()
            left = _both(left, primary())
        return left

    def or_expr() -> Callable[[Any], bool]:
        left = and_expr()
        while peek() == "or":
            take()
            left = _either(left, and_expr())
        return left

    out = or_expr()
    if pos != len(toks):
        raise UnsupportedRule([f"unexpected {toks[pos]!r} in the condition"])
    return out


def compile_rule(doc: dict[str, Any]) -> Compiled:
    """Raises :class:`UnsupportedRule` listing everything this engine cannot run."""
    det = doc.get("detection")
    if not isinstance(det, dict):
        raise UnsupportedRule(["detection is required"])
    problems: list[str] = []
    if "timeframe" in det:
        problems.append("timeframe is not supported")
    if doc.get("correlation") or str(doc.get("type", "")).lower() in ("correlation", "value_count", "event_count", "temporal"):
        problems.append("correlation rules are not supported")
    sels: dict[str, Callable[[Any], bool]] = {}
    for name, raw in det.items():
        if name in ("condition", "timeframe"):
            continue
        try:
            sels[str(name)] = _selection(raw)
        except UnsupportedRule as e:
            problems += [f"selection {name}: {p}" for p in e.problems]
    cond = det.get("condition")
    conds = cond if isinstance(cond, list) else [cond]
    preds: list[Callable[[Any], bool]] = []
    if not problems:
        for c in conds:
            try:
                preds.append(_parse_condition(str(c), sels))
            except UnsupportedRule as e:
                problems += e.problems
    if problems:
        raise UnsupportedRule(problems)
    return Compiled(lambda ev: any(p(ev) for p in preds), list(sels))
