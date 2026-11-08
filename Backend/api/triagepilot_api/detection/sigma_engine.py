"""A small, strict Sigma evaluator over TriagePilot's NORMALIZED events (the validator in ``triagepilot.enrichment.sigma`` decides whether a rule is importable; this decides
whether it matches).

Supported: selections as a mapping (fields AND-ed), a list of mappings (OR-ed) or a keyword list; modifiers ``contains startswith endswith all re cidr lt lte gt gte
exists`` (case-insensitive string comparison, ``*``/``?`` wildcards in plain values); conditions with ``and or not``, parentheses, ``1 of``/``any of``/``all of``
(``them`` or ``prefix*``). NOT supported, and refused at import with the reason (never silently ignored): aggregations (``| count() ...``), ``near``, ``timeframe``,
correlation rules, field references and encoding modifiers (``base64``, ``wide``, ``windash``...). A rule that this engine cannot run must not look "tested".

Fields are resolved through ``triagepilot.enrichment.sigma.FIELD_MAP`` (sigma field -> ``fields.<path>`` | ``entity:<kind>`` | ``title``).
Regular expressions run only with a length cap and a guard against nested quantifiers (a tenant-supplied pattern runs on the ingest path).

Speed (the rule runtime tests every production rule that serves an event's logsource against that event):
* ``begin_event`` / ``end_event`` give ONE event a scope in which each mapped field is resolved once and shared by all rules (the predicates are unchanged: they just stop
  re-walking ``ev.fields`` per rule).
* ``Compiled.required`` is a NECESSARY-condition prefilter built from the rule itself: the literals every match must contain (``contains`` / ``startswith`` / ``endswith`` /
  plain values of AND-ed selection fields, including ``EventID`` equality), combined through the condition (``and`` / ``or`` / ``1 of`` / ``all of``; ``not``, regular
  expressions, numbers, CIDRs, ``exists``, null and keyword lists give no requirement). It answers False only when a literal check has ALREADY failed, so a rule it rejects
  could not have matched: the hit set is identical to evaluating every rule. Literals are compared on lower-cased text only when the event's text is pure ASCII, where
  ``str.lower`` and the case-insensitive regex agree exactly (the few non-ASCII characters that case-fold onto ASCII, such as the Kelvin sign, never reach the shortcut: such
  text is simply passed on to the real predicate). tests/contract/test_api_rule_prefilter_equivalence.py proves the equivalence over every importable SigmaHQ Windows rule.
"""

from __future__ import annotations

import ipaddress
import re
import threading
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from triagepilot.enrichment.sigma import FIELD_MAP

MAX_REGEX = 300
_NESTED_QUANT = re.compile(r"\([^)]*[+*][^)]*\)\s*[+*{]")
_SUPPORTED_MODS = {"contains", "startswith", "endswith", "all", "re", "cidr", "lt", "lte", "gt", "gte", "exists", "windash"}


class UnsupportedRule(Exception):
    def __init__(self, problems: list[str]):
        super().__init__("; ".join(problems))
        self.problems = problems


@dataclass
class Compiled:
    predicate: Callable[[Any], bool]
    selections: list[str] = field(default_factory=list)
    required: Callable[[EventView], bool] | None = None  # False = a literal every match needs is absent (the rule cannot match); True/None = run the predicate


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


def _resolve(ev: Any, target: str) -> list[Any]:  # noqa: ANN401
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


_scope = threading.local()


class EventView:
    """One event while the rules are tested against it: every mapped field is resolved once (and its lower-cased text once) however many rules read it. The scope is thread
    local and open only between ``begin_event`` and ``end_event``: outside it nothing is cached, so an event that is changed afterwards is never read stale."""

    __slots__ = ("ev", "_texts", "_values")

    def __init__(self, ev: Any) -> None:  # noqa: ANN401
        self.ev = ev
        self._values: dict[str, list[Any]] = {}
        self._texts: dict[str, list[str] | None] = {}

    def values(self, target: str) -> list[Any]:
        try:
            return self._values[target]
        except KeyError:
            found = self._values[target] = _resolve(self.ev, target)
            return found

    def texts(self, target: str) -> list[str] | None:
        """The target's values as lower-cased text, or None when any of them holds a non-ASCII character (then only the real predicate may decide)."""
        try:
            return self._texts[target]
        except KeyError:
            raw = [_as_text(v) for v in self.values(target)]
            out = self._texts[target] = [t.lower() for t in raw] if all(t.isascii() for t in raw) else None
            return out


def begin_event(ev: Any) -> EventView:  # noqa: ANN401
    view = _scope.view = EventView(ev)
    return view


def end_event() -> None:
    _scope.view = None


def _event_values(ev: Any, target: str) -> list[Any]:  # noqa: ANN401
    """The value(s) a normalized event holds for one mapped target (shared by every rule while ``ev`` is the event of the open scope)."""
    view = getattr(_scope, "view", None)
    if view is not None and view.ev is ev:
        return view.values(target)
    return _resolve(ev, target)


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


_DASHES = ("-", "/", "–", "—", "―")  # hyphen, slash, en dash, em dash, horizontal bar: the ways a Windows command line spells an option dash
_OPTION_DASH = re.compile(r"(^|\s)-")
MAX_WINDASH_DASHES = 4  # 5**4 = 625 variants of one value at most


def _windash(want: Any) -> list[Any]:  # noqa: ANN401
    """``|windash``: a value is also matched with every option dash (a ``-`` at the start of the value or after a space) written as ``/`` or as an en dash, em dash or horizontal bar, the
    forms Windows accepts; the combinations of the dashes of one value are all expanded (at most MAX_WINDASH_DASHES dashes: more is refused, never silently shortened)."""
    if not isinstance(want, str):
        return [want]
    spots = [m.end() - 1 for m in _OPTION_DASH.finditer(want)]
    if len(spots) > MAX_WINDASH_DASHES:
        raise UnsupportedRule([f"|windash on a value with more than {MAX_WINDASH_DASHES} option dashes: {want[:40]!r}"])
    out = [want]
    for pos in reversed(spots):
        out = [v[:pos] + d + v[pos + 1:] for v in out for d in _DASHES]
    return list(dict.fromkeys(out))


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
    if "windash" in mods:
        wants = [v for w in wants for v in _windash(w)] if "all" not in mods else wants
    if "all" in mods and "windash" in mods:  # every wanted value must appear, each in any of its dash spellings
        groups = [[_value_test(mods, v) for v in _windash(w)] for w in wants]
        tests = [(lambda x, g=g: any(t(x) for t in g)) for g in groups]
    else:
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


# ---------------------------------------------------------------------------------------------------- the required-literal prefilter
# A requirement is None (nothing can be said: the rule stays a candidate) or a tree: ("atom", target, kind, literal) | ("and", [..]) | ("or", [..]). It is a NECESSARY condition of
# the predicate: wherever it is False the predicate is False.

_CONFUSABLE = frozenset("İıſK")  # the non-ASCII characters a case-insensitive regex equates with an ASCII letter (dotted/dotless i, long s, Kelvin sign)
Req = Any


def _literal_runs(pattern: str) -> tuple[list[str], bool]:
    """The wildcard-free runs of a Sigma value, read exactly as ``_wild`` reads it, and whether it has a wildcard."""
    runs: list[str] = []
    cur: list[str] = []
    wild = False
    i = 0
    while i < len(pattern):
        c = pattern[i]
        if c == "\\" and i + 1 < len(pattern) and pattern[i + 1] in "*?\\":
            cur.append(pattern[i + 1])
            i += 2
            continue
        if c in "*?":
            wild = True
            runs.append("".join(cur))
            cur = []
        else:
            cur.append(c)
        i += 1
    runs.append("".join(cur))
    return [r for r in runs if r], wild


def _r_and(*parts: Req) -> Req:
    kept = [p for p in parts if p is not None]
    return None if not kept else kept[0] if len(kept) == 1 else ("and", kept)


def _r_or(*parts: Req) -> Req:
    return None if not parts or any(p is None for p in parts) else parts[0] if len(parts) == 1 else ("or", list(parts))


def _atom(target: str, kind: str, want: Any) -> Req:  # noqa: ANN401
    """The requirement of one wanted value on one field: ``kind`` is contains | startswith | endswith | equals (the modifier, as ``_value_test`` reads it)."""
    runs, wild = _literal_runs(_as_text(want))
    if wild:
        ascii_runs = [r for r in runs if r.isascii()]
        if ascii_runs:
            return ("atom", target, "contains", max(ascii_runs, key=len).lower())  # every run must appear in the text
        literal = next((r for r in runs if not r.isascii()), "")
    else:
        literal = runs[0] if runs else ""
        if literal.isascii():
            return ("atom", target, kind, literal.lower())
    if literal and not (set(literal) & _CONFUSABLE):
        return ("atom", target, "nonascii", "")  # a non-ASCII character that equals no ASCII one: only non-ASCII text can hold it
    return None


def _field_req(key: str, want: Any) -> Req:  # noqa: ANN401
    name, *mods = key.split("|")
    mods = [m.lower() for m in mods]
    if any(m in mods for m in ("re", "cidr", "lt", "lte", "gt", "gte", "exists", "windash")):  # windash: the literal has other spellings, so no literal is necessary
        return None
    target = FIELD_MAP.get(name.lower())
    wants = want if isinstance(want, list) else [want]
    if target is None or not wants or any(w is None for w in wants):
        return None
    kind = "contains" if "contains" in mods else "startswith" if "startswith" in mods else "endswith" if "endswith" in mods else "equals"
    atoms = [_atom(target, kind, w) for w in wants]
    return _r_and(*atoms) if "all" in mods else _r_or(*atoms)


def _conjuncts(node: Req) -> list[Req]:
    if node is None:
        return []
    if node[0] == "and":
        return [c for n in node[1] for c in _conjuncts(n)]
    return [node]


def _alternatives(node: Req) -> list[tuple[str, str, str]] | None:
    """The atoms of an OR of atoms (nested ORs flattened) as (target, kind, literal); None when the node holds anything else or the atoms read different fields."""
    if node[0] == "atom":
        return [(node[1], node[2], node[3])]
    if node[0] != "or":
        return None
    out: list[tuple[str, str, str]] = []
    for child in node[1]:
        alts = _alternatives(child)
        if alts is None:
            return None
        out += alts
    return out if len({a[0] for a in out}) == 1 else None


def _clause_regex(alts: list[tuple[str, str, str]]) -> re.Pattern[str]:
    """One regex for an OR of literal checks over lower-cased ASCII text: a search succeeds exactly when one of the checks would."""
    parts = []
    for _target, kind, lit in alts:
        if kind == "nonascii":
            continue  # ASCII text (the only text a clause is applied to) cannot satisfy it
        e = re.escape(lit)
        if kind == "contains":
            parts.append(e)
        elif kind == "startswith":
            parts.append(r"\A" + e)
        elif kind == "endswith":
            parts.append(e + r"\n?\Z")
        else:  # equals: the full-match regex's ``$`` also accepts one trailing newline
            parts.append(r"\A" + e + r"\n?\Z")
    return re.compile("|".join(parts) if parts else r"(?!)")


def _tree_check(node: Req) -> Callable[[EventView], bool]:
    """A conjunct that is not an OR of literals over one field (an OR of ANDs, or an OR over several fields): evaluated as the tree it is."""
    tag = node[0]
    if tag in ("and", "or"):
        fns = [_tree_check(n) for n in node[1]]
        if tag == "and":
            return lambda view: all(f(view) for f in fns)
        return lambda view: any(f(view) for f in fns)
    _tag, target, kind, lit = node
    nl = lit + "\n"  # the full-match regex's ``$`` also accepts one trailing newline
    if kind == "nonascii":
        return lambda view: view.texts(target) is None
    if kind == "contains":
        return lambda view: (t := view.texts(target)) is None or any(lit in x for x in t)
    if kind == "startswith":
        return lambda view: (t := view.texts(target)) is None or any(x.startswith(lit) for x in t)
    if kind == "endswith":
        return lambda view: (t := view.texts(target)) is None or any(x.endswith(lit) or x.endswith(nl) for x in t)
    return lambda view: (t := view.texts(target)) is None or any(x == lit or x == nl for x in t)


def _compile_req(node: Req) -> Callable[[EventView], bool] | None:
    """The requirement as clauses: each an OR of literals over ONE field, answered by one regex search per value of the field (the common case, and fast), plus the conjuncts
    of any other shape as small trees. A rule is rejected when any clause fails; a requirement may always be weaker than the rule, never stronger."""
    clauses: list[tuple[str, re.Pattern[str]]] = []
    trees: list[Callable[[EventView], bool]] = []
    for c in _conjuncts(node):
        alts = _alternatives(c)
        if alts:
            clauses.append((alts[0][0], _clause_regex(alts)))
        else:
            trees.append(_tree_check(c))
    if not clauses and not trees:
        return None
    clauses.sort(key=lambda c: len(c[1].pattern))  # the shortest alternation first: it is the cheapest to refute with
    plan, extra = tuple(clauses), tuple(trees)

    def possible(view: EventView) -> bool:
        texts = view.texts
        for target, rx in plan:
            t = texts(target)
            if t is None:
                continue  # non-ASCII text: only the real predicate may decide
            for x in t:
                if rx.search(x):
                    break
            else:
                return False
        for tree in extra:
            if not tree(view):
                return False
        return True

    return possible


class _N:
    """A compiled piece of a rule: its predicate and its (optional) necessary-condition tree."""

    __slots__ = ("p", "r")

    def __init__(self, p: Callable[[Any], bool], r: Req = None) -> None:
        self.p, self.r = p, r


def _selection(sel: Any) -> _N:  # noqa: ANN401
    if isinstance(sel, dict):
        tests = [_field_test(str(k), v) for k, v in sel.items()]
        reqs = []
        for k, v in sel.items():
            try:
                reqs.append(_field_req(str(k), v))
            except Exception:  # noqa: BLE001 - a requirement is an optimisation: when in doubt there is none
                reqs.append(None)
        return _N(lambda ev: all(t(ev) for t in tests), _r_and(*reqs))
    if isinstance(sel, list):
        if sel and all(isinstance(i, dict) for i in sel):
            alts = [_selection(i) for i in sel]
            return _N(lambda ev: any(a.p(ev) for a in alts), _r_or(*[a.r for a in alts]))
        if sel and all(isinstance(i, str | int | float) for i in sel):
            return _N(_keyword_test(sel))
    if isinstance(sel, str):
        return _N(_keyword_test([sel]))
    raise UnsupportedRule(["a selection must be a mapping, a list of mappings or a list of keywords"])


def _both(a: _N, b: _N) -> _N:
    return _N(lambda ev: a.p(ev) and b.p(ev), _r_and(a.r, b.r))


def _either(a: _N, b: _N) -> _N:
    return _N(lambda ev: a.p(ev) or b.p(ev), _r_or(a.r, b.r))


_TOKEN = re.compile(r"\(|\)|[A-Za-z0-9_*]+")


def _parse_condition(text: str, sels: dict[str, _N]) -> _N:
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

    def names(spec: str) -> list[_N]:
        if spec.lower() == "them":
            found = list(sels.values())
        else:
            rx = re.compile("^" + re.escape(spec).replace(r"\*", ".*") + "$")
            found = [f for n, f in sels.items() if rx.match(n)]
        if not found:
            raise UnsupportedRule([f"condition refers to no selection: {spec}"])
        return found

    def primary() -> _N:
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
            return _N(lambda ev: not inner.p(ev))  # nothing is required of an event for a NOT to hold
        if t in ("1", "any", "all"):
            quant = take().lower()
            if peek() != "of":
                raise UnsupportedRule([f"expected 'of' after {quant}"])
            take()
            if peek() is None:
                raise UnsupportedRule(["expected a selection name after 'of'"])
            group = names(take())
            if quant == "all":
                return _N(lambda ev: all(g.p(ev) for g in group), _r_and(*[g.r for g in group]))
            return _N(lambda ev: any(g.p(ev) for g in group), _r_or(*[g.r for g in group]))
        name = take()
        if name not in sels:
            raise UnsupportedRule([f"condition refers to an unknown selection: {name}"])
        return sels[name]

    def and_expr() -> _N:
        left = primary()
        while peek() == "and":
            take()
            left = _both(left, primary())
        return left

    def or_expr() -> _N:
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
    sels: dict[str, _N] = {}
    for name, raw in det.items():
        if name in ("condition", "timeframe"):
            continue
        try:
            sels[str(name)] = _selection(raw)
        except UnsupportedRule as e:
            problems += [f"selection {name}: {p}" for p in e.problems]
    cond = det.get("condition")
    conds = cond if isinstance(cond, list) else [cond]
    parsed: list[_N] = []
    if not problems:
        for c in conds:
            try:
                parsed.append(_parse_condition(str(c), sels))
            except UnsupportedRule as e:
                problems += e.problems
    if problems:
        raise UnsupportedRule(problems)
    preds = [n.p for n in parsed]
    required = _compile_req(_r_or(*[n.r for n in parsed]))
    return Compiled(lambda ev: any(p(ev) for p in preds), list(sels), required)
