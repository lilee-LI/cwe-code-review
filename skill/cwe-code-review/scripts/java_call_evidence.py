"""Bounded source navigation for ordinary Java calls. A match identifies a declaration
in the snapshot. This is not javac overload resolution or runtime dispatch analysis.
Unsupported expressions and ambiguous receiver types do not get an inlined body.
"""
from __future__ import annotations

from bisect import bisect_right
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path
import re


_TOKEN = re.compile(
    r'//[^\n]*|/\*[\s\S]*?(?:\*/|\Z)|"""[\s\S]*?(?:"""|\Z)|'
    r'"(?:\\.|[^"\\\n])*"|\'(?:\\.|[^\'\\\n])*\'|'
    r'[A-Za-z_$][\w$]*|\d[\w.]*(?:[+-]\d+)?|\.\.\.|::|->|[^\s]'
)
_ID = re.compile(r"[A-Za-z_$][\w$]*\Z")
_PRIMITIVES = set("boolean byte short int long float double char void".split())
_LANG = set("Boolean Byte Short Integer Long Float Double Character String CharSequence Object Number Class".split())
_MOD = set("public private protected static final abstract synchronized native default strictfp volatile transient".split())
_FLOW = set("if for while switch catch try synchronized return throw new instanceof super this assert do case yield".split())


def _parts(tokens: list[str]) -> list[list[str]]:
    """Split declarators/arguments at top-level commas; unsupported expressions may stay opaque."""
    if not tokens:
        return []
    start = depth = 0
    parts = []
    for i, tok in enumerate(tokens):
        if tok in ("<", "(", "[", "{"):
            depth += 1
        elif tok in (">", ")", "]", "}"):
            depth = max(0, depth - 1)
        elif tok == "," and depth == 0:
            parts.append(tokens[start:i])
            start = i + 1
    return parts + [tokens[start:]]


def _type(tokens: list[str]) -> str | None:
    """Read a declared type and retain its generic spelling for evidence."""
    tokens = list(tokens)
    while tokens and tokens[0] in _MOD:
        tokens.pop(0)
    s = "".join(tokens)
    if not re.fullmatch(r"[\w$]+(?:\.[\w$]+)*(?:<[\w$.,<>?&\[\]]+>)?(?:\[\])*", s):
        return None
    return s if tokens and tokens[0] not in _FLOW else None


def _raw(s: str) -> str:
    return re.sub(r"<.*>", "", s)


@dataclass(eq=False)
class Owner:
    name: str
    fq: str
    opening: int
    closing: int
    inherits: bool


@dataclass(eq=False)
class Method:
    owner: Owner
    name: str
    params: list[tuple[str | None, str]]
    decl: int
    opening: int
    closing: int
    static: bool
    body: bool
    varargs: bool

    @property
    def signature(self):
        return self.name + "(" + ", ".join(t or "?" for t, _ in self.params) + ")"


class Unit:
    def __init__(self, path: str, text: str):
        self.path = path
        self.lines = text.splitlines()
        starts = [0, *(m.end() for m in re.finditer("\n", text))]
        self.t, self.line = [], []
        for m in _TOKEN.finditer(text):
            if m[0].startswith(("//", "/*")):
                continue
            self.t.append(m[0])
            self.line.append(bisect_right(starts, m.start()))
        t = self.t
        self.pairs, self.scope, self.paren = {}, [], []
        braces, parens, brackets = [], [], []
        for i, tok in enumerate(t):
            self.scope.append(braces[-1] if braces else -1)
            self.paren.append(parens[-1] if parens else -1)
            stack = braces if tok in "{}" else parens if tok in "()" else brackets
            if tok in ("{", "(", "["):
                stack.append(i)
            elif tok in ("}", ")", "]") and stack:
                j = stack.pop()
                self.pairs[i] = j
                self.pairs[j] = i
        self.package = ""
        self.imports, self.static_imports = {}, {}
        self.stars = []
        self.owners: dict[int, Owner] = {}
        self.opaque = set()
        self.lambda_params = defaultdict(list)
        for i, tok in enumerate(t):
            if tok == "->":
                if i and _ID.fullmatch(t[i-1]):
                    names = [t[i-1]]
                elif i and t[i-1] == ")" and i-1 in self.pairs:
                    names = [a[-1] for a in _parts(t[self.pairs[i-1]+1:i-1]) if a and _ID.fullmatch(a[-1])]
                else:
                    names = []
                end = i + 1
                if end < len(t) and t[end] == "{" and end in self.pairs:
                    end = self.pairs[end]
                else:
                    while end < len(t) and t[end] not in (",", ")", ";", "}"):
                        end = self.pairs.get(end, end) + 1 if t[end] in ("(", "[", "{") else end + 1
                for name in names:
                    self.lambda_params[name].append((i, end))
            if tok == "{" and i and t[i-1] == ")" and i-1 in self.pairs:
                k = self.pairs[i-1] - 1
                if k >= 0 and t[k] == ">":
                    depth = 1
                    k -= 1
                    while k >= 0 and depth:
                        depth += (t[k] == ">") - (t[k] == "<")
                        k -= 1
                while k >= 2 and t[k-1] == "." and _ID.fullmatch(t[k-2]):
                    k -= 2
                if k > 0 and t[k-1] == "new":
                    self.opaque.add(i)
            if tok in ("package", "import") and self.scope[i] == -1:
                try:
                    end = t.index(";", i + 1)
                except ValueError:
                    continue
                static = t[i + 1:i + 2] == ["static"]
                value = "".join(t[i + 1 + int(static):end])
                if tok == "package":
                    self.package = value
                elif value.endswith(".*") and not static:
                    self.stars.append(value[:-2])
                elif not value.endswith(".*"):
                    (self.static_imports if static else self.imports)[value.rsplit(".", 1)[-1]] = value
            if tok not in ("class", "record", "enum", "interface") or i + 1 >= len(t) or not _ID.fullmatch(t[i + 1]):
                continue
            j = i + 2
            while j < len(t) and t[j] not in ("{", ";", "}"):
                j += 1
            if j not in self.pairs or t[j] != "{":
                continue
            parent = self.owners.get(self.scope[j])
            if self.scope[j] != -1 and not parent:
                self.opaque.add(j)
                continue  # no binding for a local class
            prefix = parent.fq if parent else self.package
            name = t[i + 1]
            self.owners[j] = Owner(name, (prefix + "." if prefix else "") + name, j, self.pairs[j],
                                   any(x in ("extends", "implements") for x in t[i+2:j]))
        self.methods: list[Method] = []
        self.method_parens = set()
        self.variables = defaultdict(list)
        for i, tok in enumerate(t):
            if tok == "(" and self.scope[i] in self.owners and i in self.pairs and i > 0:
                self._method(i, self.owners[self.scope[i]])
            elif _ID.fullmatch(tok) and i and i+1 < len(t) and t[i+1] in ("=", ";", ":", ",", ")"):
                decl = self._var_type(i)
                if decl:
                    self.variables[tok].append((i, decl))

    def _method(self, i: int, owner: Owner):
        t = self.t
        name, j = t[i-1], self.pairs[i] + 1
        if not _ID.fullmatch(name) or name in _FLOW or (i >= 2 and t[i-2] in ("@", ".", "new")):
            return
        if j < len(t) and t[j] == "throws":
            while j < len(t) and t[j] not in ("{", ";", "}"):
                j += 1
        if j >= len(t) or t[j] not in ("{", ";") or (t[j] == "{" and j not in self.pairs):
            return
        start = i-1
        while start and t[start-1] not in (";", "}", "{"):
            start -= 1
        # Skip annotation arguments when checking for a field initializer or nested invocation.
        h = start
        header = []
        while h < i-1:
            if t[h] == "@":
                h += 2
                while h+1 < i-1 and t[h] == ".":
                    h += 2
                if h < i-1 and t[h] == "(" and h in self.pairs:
                    h = self.pairs[h] + 1
            else:
                header.append(t[h])
                h += 1
        if any(x in header for x in ("=", "(", "->", "new", "record", "class", "interface", "enum")):
            return
        if not header and name != owner.name:
            return
        params = []
        for arg in _parts(t[i+1:self.pairs[i]]):
            arr = []
            while arg[-2:] == ["[", "]"]:
                arr += ["[", "]"]
                arg = arg[:-2]
            if not arg or not _ID.fullmatch(arg[-1]):
                return
            params.append((_type(arg[:-1] + arr), arg[-1]))
        self.method_parens.add(i)
        self.methods.append(Method(owner, name, params, start, j, self.pairs.get(j, j),
                                   "static" in header, t[j] == "{", "..." in t[i+1:self.pairs[i]]))

    def _var_type(self, i: int) -> str | None:
        t = self.t
        j = i-1
        while j >= 1 and t[j-1:j+1] == ["[", "]"]:
            j -= 2
        if j >= 0 and t[j] == ">":
            level = 1
            j -= 1
            while j >= 0 and level:
                level += (t[j] == ">") - (t[j] == "<")
                j -= 1
        if j < 0 or not _ID.fullmatch(t[j]) or t[j] in _FLOW or t[j] in _MOD:
            return None
        while j >= 2 and t[j-1] == "." and _ID.fullmatch(t[j-2]):
            j -= 2
        if j and t[j-1] not in {"{", ";", "}", "(", ",", *_MOD}:
            return None
        if t[j] in {"package", "import", "var"}:
            return "?" if t[j] == "var" else None
        return _type(t[j:i])

    def _statement_end(self, start: int, limit: int, depth: int = 0):
        """Inclusive end of a loop body, including a dangling else. Abstain on unsupported forms."""
        t = self.t
        if start >= limit or depth > 24:
            return None
        head = t[start]
        if head == "{":
            return self.pairs.get(start)
        if head in ("if", "for", "while", "switch", "synchronized"):
            close = self.pairs.get(start + 1)
            if t[start + 1] != "(" or close is None:
                return None
            end = self._statement_end(close + 1, limit, depth + 1)
            if head == "if" and end is not None and end + 1 < limit and t[end + 1] == "else":
                return self._statement_end(end + 2, limit, depth + 1)
            return end
        if head in ("try", "do"):
            return None
        if _ID.fullmatch(head) and t[start + 1] == ":":
            return self._statement_end(start + 2, limit, depth + 1)
        i = start
        while i < limit:
            if t[i] == ";":
                return i
            if t[i] in ("(", "[", "{"):
                if i not in self.pairs:
                    return None
                i = self.pairs[i]
            i += 1
        return None

    def variable_type(self, name: str, call: int, method: Method, field_only: bool = False):
        if not field_only and any(lo < call <= hi for lo, hi in self.lambda_params.get(name, ())):
            return "?"
        scopes = {method.owner.opening}
        parent = self.scope[call]
        while parent > method.owner.opening:
            scopes.add(parent)
            parent = self.scope[parent]
        field = None
        for pos, typ in reversed(self.variables.get(name, ())):
            if self.scope[pos] == method.owner.opening and self.paren[pos] == -1:
                field = typ
            elif not field_only and method.opening < pos < call and self.scope[pos] in scopes:
                # Variables in a for/catch/try header are not visible beyond its statement.
                paren = self.paren[pos]
                if paren >= 0:
                    close = self.pairs.get(paren, -1)
                    if close < 0:
                        continue
                    if self.t[pos + 1:pos + 2] == [":"] and self.t[paren - 1] == "for" and call <= close:
                        # An enhanced-for variable starts in its body, after the iterable expression.
                        continue
                    if call > close:
                        end = self._statement_end(close + 1, method.closing)
                        if end is None:
                            return "?"  # No evidence that an outer field is visible again.
                        if call > end:
                            continue
                return typ
        if not field_only:
            for typ, var in method.params:
                if var == name:
                    return typ or "?"
        return field

    def argument(self, tokens: list[str], call: int, method: Method):
        if len(tokens) == 3 and tokens[:2] == ["this", "."]:
            return self.variable_type(tokens[2], call, method, True)
        if len(tokens) > 2 and tokens[0] == "new" and "(" in tokens and tokens[-1] == ")":
            p = tokens.index("(")
            level = 1
            for j in range(p+1, len(tokens)):
                level += (tokens[j] == "(") - (tokens[j] == ")")
                if not level:
                    return _type(tokens[1:p]) if j == len(tokens)-1 else None
            return None
        if len(tokens) != 1:
            return None
        s = tokens[0]
        if s.startswith('"'):
            return "java.lang.String"
        if s.startswith("'"):
            return "char"
        if s in ("true", "false"):
            return "boolean"
        if s == "null":
            return "null"
        if re.fullmatch(r"[0-9][0-9_]*[lL]?", s):
            return "long" if s[-1:].lower() == "l" else "int"
        if re.fullmatch(r"[0-9][0-9_]*\.[0-9_]+[dDfF]?", s):
            return "float" if s[-1:].lower() == "f" else "double"
        return self.variable_type(s, call, method) if _ID.fullmatch(s) else None


class JavaCallIndex:
    """Parse source on demand by owning type. Path discovery and parsed units are shared by all slices."""
    def __init__(self, repo: Path, files):
        self.repo = repo
        self.paths = defaultdict(list)
        for p in sorted(set(files)):
            if p.endswith(".java"):
                self.paths[Path(p).stem].append(p)
        self.units: dict[str, Unit] = {}

    def unit(self, path: str):
        if path not in self.units:
            self.units[path] = Unit(path, (self.repo / path).read_text(encoding="utf-8", errors="replace"))
        return self.units[path]

    def type_name(self, unit: Unit, typ: str | None):
        if not typ or typ == "?":
            return None
        typ = _raw(typ)
        if typ.endswith("[]"):
            base = self.type_name(unit, typ[:-2])
            return base + "[]" if base else None
        if "." in typ or typ in _PRIMITIVES or typ == "null":
            return typ
        if typ in unit.imports:
            return unit.imports[typ]
        local = {o.fq for o in unit.owners.values() if o.name == typ}
        if local:
            return next(iter(local)) if len(local) == 1 else None
        package_name = (unit.package + "." if unit.package else "") + typ
        if any(o.fq == package_name for p in self.paths.get(typ, ()) for o in self.unit(p).owners.values()):
            return package_name
        if typ in _LANG:
            return "java.lang." + typ if not unit.stars else None
        if len(unit.stars) == 1:
            return unit.stars[0] + "." + typ
        return None

    def definitions(self, unit: Unit, fq: str | None):
        if not fq:
            return []
        paths = set(self.paths.get(fq.rsplit(".", 1)[-1], ())) | {unit.path}
        return [(u, o) for p in sorted(paths) for u in [self.unit(p)] for o in u.owners.values() if o.fq == fq]

    def _resolve(self, u: Unit, method: Method, i: int):
        t = u.t
        symbol, receiver, j = t[i-1], "", i-2
        args = [u.argument(a, i, method) for a in _parts(t[i+1:u.pairs[i]])]
        static_receiver = False
        if j >= 0 and t[j] == ".":
            k = j-1
            if k >= 0 and _ID.fullmatch(t[k]):
                while k >= 2 and t[k-1] == "." and _ID.fullmatch(t[k-2]):
                    k -= 2
                receiver = "".join(t[k:j])
            else:
                receiver = "<expression>"
            if receiver == "this":
                fq = method.owner.fq
            elif receiver.startswith("this.") and receiver.count(".") == 1:
                fq = self.type_name(u, u.variable_type(receiver[5:], i, method, True))
            elif _ID.fullmatch(receiver):
                typ = u.variable_type(receiver, i, method)
                static_receiver = typ is None
                fq = self.type_name(u, receiver if static_receiver else typ)
            elif "." in receiver and receiver.split(".", 1)[0][:1].islower() and u.variable_type(receiver.split(".", 1)[0], i, method) is None:
                fq, static_receiver = receiver, True
            else:
                fq = None
        elif j >= 0 and t[j] == "new":
            receiver = "new " + symbol
            fq = self.type_name(u, symbol)
        else:
            fq = method.owner.fq
            if symbol in u.static_imports and not any(m.name == symbol and m.owner == method.owner for m in u.methods):
                fq, static_receiver = u.static_imports[symbol].rsplit(".", 1)[0], True
        edge = {"caller_file": u.path, "caller_symbol": method.signature, "call_line": u.line[i-1],
                "symbol": symbol, "receiver": receiver or "this", "argument_types": args, "status": "unresolved"}
        owners = self.definitions(u, fq)
        if len(owners) != 1:
            if len(owners) > 1:
                edge["status"] = "ambiguous"
            return edge, None
        v, owner = owners[0]
        candidates = [m for m in v.methods if m.owner is owner and m.name == symbol and
                      (not static_receiver or m.static) and len(m.params) == len(args) and not m.varargs]
        actual = [self.type_name(u, a) for a in args]
        matching = []
        for m in candidates:
            targets = [self.type_name(v, typ) for typ, _ in m.params]
            if all(a is not None and b is not None and (a == b or (a == "null" and b not in _PRIMITIVES))
                   for a, b in zip(actual, targets)):
                matching.append(m)
        vararg_competitor = any(m.owner is owner and m.name == symbol and m.varargs and
                                len(m.params) == len(args) for m in v.methods)
        if len(matching) != 1 or ("null" in actual and (owner.inherits or len(candidates) != 1 or vararg_competitor)):
            if len(matching) > 1 or (len(candidates) > 1 and (None in actual or "null" in actual)):
                edge["status"] = "ambiguous"
            return edge, None
        m = matching[0]
        if not m.body:
            return edge, None
        edge.update(status="matched", target={"file": v.path, "start_line": v.line[m.decl],
                    "end_line": v.line[m.closing], "signature": m.signature, "owner": m.owner.fq})
        return edge, (v, m)

    def calls(self, u: Unit, start: int, end: int, symbol=None, exact_method=None):
        for m in u.methods:
            if (not m.body or (exact_method is not None and m is not exact_method)
                    or (symbol and m.name != symbol) or u.line[m.opening] > end
                    or u.line[m.closing] < start):
                continue
            for i in range(m.opening+1, m.closing):
                if (u.t[i] != "(" or i not in u.pairs or not start <= u.line[i-1] <= end
                        or not _ID.fullmatch(u.t[i-1]) or u.t[i-1] in _FLOW or i in u.method_parens
                        or (i >= 2 and u.t[i-2] == "@")):
                    continue
                parent = u.scope[i]
                while parent > m.opening and parent not in u.opaque:
                    parent = u.scope[parent]
                if parent in u.opaque:
                    continue
                yield self._resolve(u, m, i)

    def callers(self, hits, path, start, end, name, limit):
        """Confirm candidate text hits against the declaration for this window."""
        out = []
        for h in hits:
            if not h["file"].endswith(".java"):
                continue
            for edge, target in self.calls(self.unit(h["file"]), h["line"], h["line"]):
                if target and edge["symbol"] == name and edge["target"]["file"] == path and (
                        start <= edge["target"]["start_line"] <= end):
                    out.append({**h, "signature": edge["target"]["signature"]})
                    break
            if len(out) >= limit:
                break
        return out

    def collect(self, path, start, end, changed, symbol, formatter, max_direct=4, max_nested=2, max_lines=45):
        direct = list(self.calls(self.unit(path), start, end, symbol))
        def priority(item):
            edge, target = item
            return (edge["call_line"] not in changed, target is None,
                    target is not None and target[0].path == edge["caller_file"], edge["call_line"])
        direct.sort(key=priority)
        blocks, inlined, edges, follow = [], [], [], []
        seen = set()
        def record(items, depth, budget, max_edges):
            count = 0
            for edge, target in items[:max_edges]:
                edge["depth"] = depth
                edges.append(edge)
                if target is None or count >= budget:
                    continue
                v, m = target
                loc = edge["target"]
                first, last = loc["start_line"], loc["end_line"]
                key = (v.path, m.opening)
                if key in seen or (v.path == path and start <= first <= last <= end):
                    continue
                seen.add(key)
                render_end = min(last, first + max_lines - 1)
                meta = {**loc, "symbol": m.name, "depth": depth, "call_line": edge["call_line"],
                        "caller_file": edge["caller_file"], "rendered_end_line": render_end}
                inlined.append(meta)
                count += 1
                block = f"--- Inlined Callee: {v.path}:{first}-{last} ({m.name}) ---\n" + formatter(v.lines, first, render_end)
                blocks.append(block + ("\n# ... truncated" if render_end < last else ""))
                if depth == 1:
                    follow.append((v, m, first, render_end))
        record(direct, 1, max_direct, 48)
        nested = []
        for v, m, first, last in follow:
            nested.extend(self.calls(v, first, last, exact_method=m))
        nested.sort(key=lambda item: (item[1] is None,))
        record(nested, 2, max_nested, 24)
        return blocks, inlined, edges
