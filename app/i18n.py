import html as _html
import json
import re

LANGS = ("tr", "en")
LANG_NAMES = {"tr": "Türkçe", "en": "English"}

_cache = {}


def norm(lang):
    lang = (lang or "").lower()[:2]
    return lang if lang in LANGS else "tr"


def _trie_regex(keys):
    trie = {}
    for k in keys:
        node = trie
        for ch in k:
            node = node.setdefault(ch, {})
        node[""] = True

    def build(node, depth):
        alts = []
        for ch in sorted((c for c in node if c != ""), key=lambda c: -len(node[c])):
            sub = build(node[ch], depth + 1)
            pre = re.escape(ch)
            if depth == 0 and (ch.isalnum() or ch == "_"):
                pre = r"(?<![\w])" + pre
            alts.append(pre + sub)
        if "" in node:
            alts.append("")
        if not alts:
            return ""
        if len(alts) == 1:
            return alts[0] if alts[0] == "" else "(?:" + alts[0] + ")"
        return "(?:" + "|".join(alts) + ")"

    return re.compile(build(trie, 0))


class _Table:
    def __init__(self, pairs, rules):
        self.map = {}
        for k, v in pairs:
            if k and k != v:
                self.map.setdefault(k, v)
        self.rx = _trie_regex(sorted(self.map, key=len, reverse=True)) if self.map else None
        self.rules = rules

    def apply(self, s):
        for rx, rep in self.rules:
            s = rx.sub(rep, s)
        if not self.rx:
            return s
        out, pos, i, n = [], 0, 0, len(s)
        while i < n:
            m = self.rx.search(s, i)
            if not m:
                break
            i = m.start()
            k = self._match_at(s, i, m.group(0))
            if k:
                out.append(s[pos:i])
                out.append(self.map[k])
                i += len(k)
                pos = i
            else:
                i += 1
        out.append(s[pos:])
        return "".join(out)

    def _match_at(self, s, i, k):
        while k:
            if k in self.map and (not (k[-1].isalnum() or k[-1] == "_")
                                  or i + len(k) >= len(s) or not (s[i + len(k)].isalnum() or s[i + len(k)] == "_")):
                return k
            k = self._shorter(k)
        return None

    def _shorter(self, k):
        for j in range(len(k) - 1, 0, -1):
            if k[:j] in self.map:
                return k[:j]
        return ""


def _jsv(s):
    return s.replace("'", "\\'").replace('"', '\\"').replace("\n", "\\n")


def _rules(kind):
    from i18n_en import PATTERNS
    W = r"(\x01\d+\x01|[^\s<>()'\"`\x01]+)"
    N = r"(\x01\d+\x01|[%\d][\d.,%]*)"
    rules = []
    for pat, rep in PATTERNS:
        p = re.escape(pat).replace(r"\{\#\}", N).replace(r"\{\}", W)
        if kind == "js":
            p = p.replace("\\\n", r"\\n").replace("'", r"\\?'").replace('"', r'\\?"')
            rep = _jsv(rep)
        elif kind == "html":
            p = p.replace("'", "(?:'|&\\#39;)").replace('"', '(?:"|&\\#34;|&quot;)')
        def mk(rep):
            parts = rep.replace("{#}", "{}").split("{}")

            def f(m, parts=parts):
                r = parts[0]
                for gi, part in enumerate(parts[1:], 1):
                    r += m.group(gi) + part
                return r
            return f
        rules.append((re.compile(p), mk(rep)))
    return rules


def table(kind):
    if kind in _cache:
        return _cache[kind]
    from i18n_en import EN
    pairs = []
    for k, v in EN.items():
        pairs.append((k, v))
        if kind == "html":
            ek, ev = _html.escape(k, quote=True), _html.escape(v, quote=True)
            if ek != k:
                pairs.append((ek, ev))
                pairs.append((k.replace("'", "&#39;").replace('"', "&#34;"), v.replace("'", "&#39;").replace('"', "&#34;")))
        if kind == "js":
            jv = _jsv(v)
            pairs[-1] = (k.replace("\n", "\\n"), jv)
            for a in ("'", '"'):
                if a in k:
                    pairs.append((k.replace("\n", "\\n").replace(a, "\\" + a), jv))
            if "'" in k and '"' in k:
                pairs.append((k.replace("\n", "\\n").replace("'", "\\'").replace('"', '\\"'), jv))
    t = _Table(pairs, _rules(kind))
    _cache[kind] = t
    return t


_DEC = re.compile(r"(?<![\d.,])(\d{1,3}(?:\.\d{3})+|\d+),(\d{1,2})(?![\d.,])")
_THOUS = re.compile(r"(?<![\d.,])(\d{1,3}(?:\.\d{3})+)(?![\d.,])")
_PCT = re.compile(r"%(\d+(?:[.,]\d+)?)")
_JSPCT = re.compile(r"%(\$\{[^{}]*(?:\{[^{}]*\}[^{}]*)*\})")


_POST = [(re.compile(r"(?<![\d.,])1 (hour|day|minute|second|row|service|check|vCenter)s\b"), r"1 \1"),
         (re.compile(r"(?<![\d.,])1 warnings\b"), "1 warning"),
         (re.compile(r"(?<![\d.,])1 new alarms\b"), "1 new alarm"), (re.compile(r"(?<![\d.,])1 alarms closed\b"), "1 alarm closed")]
_POST.insert(0, (re.compile(r"(?<![\w.,])(\d+) vCenter(?![\w'])"), r"\1 vCenters"))


def _numbers(s):
    for rx, rep in _POST:
        s = rx.sub(rep, s)
    s = _DEC.sub(lambda m: m.group(1).replace(".", ",") + "." + m.group(2), s)
    return _PCT.sub(lambda m: m.group(1) + "%", s)


def text(s, lang):
    if lang != "en" or not s or not isinstance(s, str):
        return s
    return _numbers(table("text").apply(s))


def js(src, lang):
    if lang != "en" or not src:
        return src
    return _JsLex(src).run()


DATA_KEYS = {"location", "description", "notes", "address", "sysname", "alias", "descr", "username", "annotation",
             "guest_os", "os", "ip", "host", "contact", "hostname", "display", "vm", "vcenter", "target", "title_raw",
             "web_url", "smtp_from", "smtp_to", "extra_emails", "community", "snmp_user", "cluster", "model", "serial"}
_KEY_BEFORE = re.compile(r"""["'](\w+)["']\s*:\s*$""")
_REGEX_PREV = set("(,=:[!&|?{};+-*%<>~^")


class _JsLex:
    def __init__(self, src):
        self.s, self.i, self.n = src, 0, len(src)

    def run(self, stop_at_brace=False):
        s, out, depth, last = self.s, [], 0, ""
        while self.i < self.n:
            c = s[self.i]
            if stop_at_brace:
                if c == "{":
                    depth += 1
                elif c == "}":
                    if depth == 0:
                        return "".join(out)
                    depth -= 1
            if c in "'\"":
                j = self._end_quote(c)
                body = s[self.i + 1:j]
                km = _KEY_BEFORE.search(s, max(0, self.i - 48), self.i)
                out.append(c + (body if km and km.group(1) in DATA_KEYS else _js_str(body)) + c)
                self.i = j + 1
                last = "x"
                continue
            if c == "`":
                out.append(self._template())
                last = "x"
                continue
            if c == "/" and self.i + 1 < self.n:
                nx = s[self.i + 1]
                if nx == "/":
                    j = s.find("\n", self.i)
                    j = self.n if j < 0 else j
                    out.append(s[self.i:j]); self.i = j
                    continue
                if nx == "*":
                    j = s.find("*/", self.i + 2)
                    j = self.n if j < 0 else j + 2
                    out.append(s[self.i:j]); self.i = j
                    continue
                if last in _REGEX_PREV or last == "" or last == "kw":
                    j = self._end_regex()
                    out.append(s[self.i:j]); self.i = j
                    last = "x"
                    continue
            if c.isalnum() or c in "_$":
                j = self.i
                while j < self.n and (s[j].isalnum() or s[j] in "_$"):
                    j += 1
                w = s[self.i:j]
                out.append(w); self.i = j
                last = "kw" if w in ("return", "typeof", "case", "in", "of", "void", "delete", "new") else "x"
                continue
            if c in ")]":
                last = "x"
            elif not c.isspace():
                last = c
            out.append(c)
            self.i += 1
        return "".join(out)

    def _end_quote(self, q):
        s, j = self.s, self.i + 1
        while j < self.n:
            if s[j] == "\\":
                j += 2
                continue
            if s[j] == q or s[j] == "\n":
                return j
            j += 1
        return self.n - 1

    def _end_regex(self):
        s, j, cls = self.s, self.i + 1, False
        while j < self.n:
            ch = s[j]
            if ch == "\\":
                j += 2
                continue
            if ch == "[":
                cls = True
            elif ch == "]":
                cls = False
            elif ch == "/" and not cls:
                j += 1
                while j < self.n and s[j].isalpha():
                    j += 1
                return j
            elif ch == "\n":
                return j
            j += 1
        return j

    def _template(self):
        s = self.s
        self.i += 1
        parts, exprs, buf = [], [], []
        while self.i < self.n:
            c = s[self.i]
            if c == "\\":
                buf.append(s[self.i:self.i + 2]); self.i += 2
                continue
            if c == "`":
                self.i += 1
                break
            if c == "$" and self.i + 1 < self.n and s[self.i + 1] == "{":
                self.i += 2
                code = self.run(stop_at_brace=True)
                self.i += 1
                exprs.append("${" + code + "}")
                buf.append(f"\x01{len(exprs) - 1}\x01")
                continue
            buf.append(c)
            self.i += 1
        body = _js_str("".join(buf))
        body = re.sub(r"\x01(\d+)\x01", lambda m: exprs[int(m.group(1))], body)
        return "`" + body + "`"


_UESC = re.compile(r"\\u([0-9a-fA-F]{4})")


def _js_str(body):
    apos = "\\u0027" in body
    if "\\u" in body:
        body = _UESC.sub(lambda m: chr(int(m.group(1), 16)) if int(m.group(1), 16) > 127 or m.group(1) == "0027"
                         else m.group(0), body)
    if re.search(r"[A-Za-zçğıöşüÇĞİÖŞÜ]{2}", body):
        body = table("js").apply(body)
    if apos:
        body = body.replace("'", "\\u0027")
    if "%" in body:
        body = _JSPCT.sub(r"\1%", _PCT_PLACE.sub(r"\1%", body))
    return body


_PCT_PLACE = re.compile(r"%(\x01\d+\x01)")


_SPLIT = re.compile(r"(<script\b[^>]*>.*?</script>|<style\b[^>]*>.*?</style>|<textarea\b[^>]*>.*?</textarea>|<pre\b[^>]*>.*?</pre>)",
                    re.S | re.I)
_TAG = re.compile(r"<[a-zA-Z][^<>]*>")
_ATTR = re.compile(r"""(\s[\w:-]+)=("[^"]*"|'[^']*')""")
_WS = re.compile(r"[ \t]*\n\s*")
_OK_ATTR = {" placeholder", " title", " aria-label", " alt", " data-confirm", " data-tip", " label", " content"}


def html(doc, lang):
    if lang != "en" or not doc:
        return doc
    parts = _SPLIT.split(doc)
    out = []
    for i, p in enumerate(parts):
        if i % 2:
            low = p[:10].lower()
            if low.startswith("<script"):
                m = re.match(r"(<script\b[^>]*>)(.*)(</script>)$", p, re.S | re.I)
                p = m.group(1) + js(m.group(2), lang) + m.group(3)
            elif low.startswith("<pre"):
                p = _markup(p)
            out.append(p)
        else:
            out.append(_markup(p))
    return "".join(out)


def _markup(p):
    masks = []

    def keep(m):
        masks.append(m.group(0))
        return f"\x00{len(masks) - 1}\x00"

    def tag(m):
        t = m.group(0)
        is_btn = re.match(r"<input\b", t, re.I) and re.search(r"""type=["']?(submit|button)""", t, re.I)
        def one(a):
            name = a.group(1).lower()
            if name in _OK_ATTR or (is_btn and name == " value"):
                return a.group(0)
            if name == " value":
                q = a.group(2)[0]
                raw = _html.unescape(a.group(2)[1:-1])
                from i18n_en import EN
                if raw in EN:
                    masks.append(f"{a.group(1)}={q}{_html.escape(EN[raw], quote=True)}{q}")
                    return f"\x00{len(masks) - 1}\x00"
            return keep(a)
        return _ATTR.sub(one, t)

    p = _TAG.sub(tag, p)
    p = _WS.sub(" ", p)
    p = _numbers(table("html").apply(p))
    return re.sub(r"\x00(\d+)\x00", lambda m: masks[int(m.group(1))], p)


def obj(o, lang):
    if lang != "en":
        return o
    if isinstance(o, str):
        return text(o, lang)
    if isinstance(o, list):
        return [obj(x, lang) for x in o]
    if isinstance(o, dict):
        return {k: (v if k in DATA_KEYS else obj(v, lang)) for k, v in o.items()}
    return o


def json_bytes(b, lang):
    if lang != "en":
        return b
    try:
        data = json.loads(b)
    except Exception:
        return b
    return json.dumps(obj(data, lang), ensure_ascii=False).encode()


def best_lang(accept_header):
    best, bq = None, -1.0
    for part in (accept_header or "").split(","):
        bits = part.strip().split(";")
        code = bits[0].strip().lower()[:2]
        q = 1.0
        for b in bits[1:]:
            if b.strip().startswith("q="):
                try:
                    q = float(b.strip()[2:])
                except ValueError:
                    q = 0
        if code in LANGS and q > bq:
            best, bq = code, q
        elif code and code != "*" and q > bq and best is None:
            best, bq = "en", q
    return best or "tr"
