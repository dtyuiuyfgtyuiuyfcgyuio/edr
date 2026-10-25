#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""sigma_to_edr.py - Convert a Sigma rule (YAML) into this repo's EDR rule JSON subset.

The EDR agent consumes a custom JSON rule subset (user/rule_engine.cpp), NOT
Sigma. This tool translates a supported Sigma subset into rule objects that
load cleanly into that engine. Pure tooling: it never touches product code.

Engine contract (verified against user/rule_engine.cpp, user/rule_engine.h and
user/rule_lint.cpp):
    rule := {
      "id":           non-empty string; duplicates are fatal. rule_lint wants
                      ^(?:EDR|SF)-\\d{3}$; the runtime loader downgrades a
                      format violation (bad_id) to a warning, but an empty id
                      or a duplicate id is fatal.
      "severity":     "critical" | "high" | "medium" | "low" (lint error otherwise)
      "action":       "log" | "alert" | "terminate" | "kill" | "delete_file"
                      ("block" is rejected by the loader)
      "condition":    "all" | "any" - across FIELDS; there is NO nesting
      "comments":     free text; ignored by the engine (metadata only)
      "mitre_attack": ["T1059.001", ...]; entries should match ^T\\d{4}(\\.\\d{3})?$
      "mitre_tactic": ["Execution", ...]
      "match":        { field: { "eq"?: str|int, "contains"?: non-empty str,
                                 "regex"?: non-empty str, "not_regex"?: non-empty str } }
    }
    - Multiple operators on one field are ANDed; fields combine per "condition"
      ("all" = AND across fields, "any" = OR across fields).
    - Regexes are std::regex ECMAScript; a leading "(?i)" selects
      case-insensitive matching. No scoped flags, no lookbehind.
    - Missing-field semantics (M3): predicates on a field absent from the
      event evaluate to false - including not_regex.
    - There is NO numeric score field and NO per-rule "enabled" switch. The
      score bands in rule_lint.cpp apply to event fields named "score" or
      "*_score"; a rule becomes active when its file is loaded/merged.

Sigma subset -> EDR mapping table:

    Sigma construct              EDR construct
    ----------------------------  ------------------------------------------------
    title                         -> comments ("Imported from Sigma rule ...")
    level                         -> severity: informational/low -> low,
                                     medium -> medium, high -> high,
                                     critical -> critical (missing -> medium;
                                     override with --severity-map)
    (no Sigma equivalent)         -> action, default "alert" (--action)
    tags attack.tNNNN[.MMM]       -> mitre_attack ["TNNNN[.MMM]"]
    tags attack.<tactic>          -> mitre_tactic [<Tactic Name>]
    logsource/description/author/ -> comments
    falsepositives/references
    status/date/related/other     -> dropped (noted in the conversion report)
    timeframe                     -> dropped with a warning (engine has no time
                                     windows; dropping can only broaden a rule)
    selection map                 -> match entries, fields ANDed
    selection list                -> implicit OR of the maps
    field: [v1, v2]               -> implicit OR of the values on that field
                                     (one alternation regex; still ONE entry
                                     when other fields are ANDed in the same
                                     selection - see the "(a or b) and c" row)
    keywords: [k1, k2]            -> OR of contains-style constraints on the
                                     --keyword-field (default "command_line")
    (plain) value, no wildcard    -> regex "(?i)^<escaped>$" (Sigma matches
                                     strings case-insensitively); native
                                     "eq" with --match-case
    (plain) value with * or ?     -> regex "(?i)^<glob>$" (* -> .*, ? -> .,
                                     everything else escaped)
    |contains                     -> regex "(?i)<escaped>" (native "contains"
                                     with --match-case)
    |contains|all [a, b]          -> regex "(?i)^(?=.*(?:a))(?=.*(?:b))"
    |startswith / |endswith       -> anchored regex (wildcards honored)
    |re                           -> regex pass-through, validated for the
                                     std::regex ECMAScript dialect
    field: null                   -> field-exists test: regex ".*" (a missing
                                     field never matches; a negated exists is
                                     NOT expressible and fails)
    sel1 and sel2                 -> one rule, condition "all"
    sel1 or sel2                  -> one rule, condition "any" (OR across fields)
    not sel                       -> not_regex on the affected fields
    1 of x / 1 of them            -> OR of the matching selections
    all of x / all of them        -> AND of the matching selections
    (a or b) and c                -> one rule, condition "all", WHEN the OR
                                     branches form a complete per-field
                                     cross product (every branch constrains
                                     the same fields and every combination
                                     of the per-field constraints occurs):
                                     each OR'd field then contributes ONE
                                     match entry with an alternation regex
                                     in which every alternative keeps its
                                     own anchors, e.g. Image|endswith:
                                     [a, b] ANDed with CommandLine|contains
                                     -> Image regex "(?i)(?:a$)|(?:b$)".
                                     Partial cross products or branches
                                     with different field sets -> hard
                                     error naming the fields.

Rule id policy (the loader requires a non-empty unique id):
    - EDR-NNN ids are curated by hand; this converter never invents one.
    - --id-start NNN allocates a sequential "SF-NNN" id (SF- is lint-clean and
      already used in rules/rules.json), skipping ids present in --existing.
    - --id assigns an explicit id.
    - Default (no flag): "SIG-<8 hex>" from the Sigma uuid (or a sha1 of the
      rule). The runtime loader accepts it (bad_id downgraded to a warning)
      but the standalone rule-lint reports bad_id; prefer --id-start.

Hard limitations (each is a precise error - never a silently weaker rule):
    - An OR across selections that constrain multiple fields is expressible
      only when the branches form a COMPLETE per-field cross product: every
      branch constrains the same field set and every combination of the
      per-field constraints occurs (e.g. a value list on one field ANDed
      with other fields inside ONE selection map, or "(sel_a or sel_b) and
      sel_c" where sel_a/sel_b differ only in one field's value). Each
      OR'd field then merges into ONE alternation regex with
      PER-ALTERNATIVE ANCHORING (contains stays unanchored, endswith/
      startswith keep their anchor, equality becomes a '^' zero-width
      branch), so operator mixes on one field - e.g. Image|contains in one
      branch and Image|endswith in another - merge provably correctly.
      Branches with different field sets or a partial cross product (only
      some combinations occur) stay errors naming the fields: per-field
      merging would also match combinations the Sigma rule excludes.
    - "N of x" with N >= 2 is not supported (only "1 of" / "all of").
    - Modifiers outside {contains, all, startswith, endswith, re, exists}
      (base64*, utf16*, wide, lt/gt/...) are rejected.
    - Mixing case-insensitive (Sigma string) and case-sensitive (|re) regex
      constraints on the SAME field cannot share one std::regex pattern -
      including alternatives merged into one OR alternation (std::regex
      has no per-part flags).

CLI:
    py -3.12 scripts/sigma_to_edr.py <input.yml> [--out out.json]
        [--out-mode standalone|merge-array] [--id-start NNN]
        [--existing rules/rules.json] [--keyword-field command_line]
        [--action alert] [--severity-map low=low,medium=medium,...]
        [--match-case] [--id SF-900] [--enable] [--max-terms 64]

Exit codes: 0 = conversion ok; 1 = invalid input / unsupported construct
(argparse usage errors exit 2 as usual). The human-readable conversion report
goes to stderr; stdout carries the rule JSON when --out is not given.

Python 3.8+ stdlib only. YAML input uses PyYAML when installed; otherwise a
conservative built-in parser handles the common Sigma YAML subset and tells
you to "pip install pyyaml" for anything outside it. Output is deterministic
(stable key order, no timestamps).
"""

import argparse
import fnmatch
import hashlib
import json
import re
import sys
from pathlib import Path

try:
    import yaml as _pyyaml  # optional; degrade gracefully
    HAS_PYYAML = True
except ImportError:  # pragma: no cover - exercised when PyYAML is absent
    _pyyaml = None
    HAS_PYYAML = False


DEFAULT_KEYWORD_FIELD = "command_line"
SEVERITIES = ("critical", "high", "medium", "low")
ACTIONS = ("log", "alert", "terminate", "kill", "delete_file")
CONDITIONS = ("all", "any")
DEFAULT_SEVERITY_MAP = {
    "informational": "low",
    "low": "low",
    "medium": "medium",
    "high": "high",
    "critical": "critical",
}
MAX_TERMS_DEFAULT = 64
SUPPORTED_MODIFIERS = ("contains", "all", "startswith", "endswith", "re", "exists")
ID_LINT_PATTERN = re.compile(r"^(?:EDR|SF)-\d{3}$")
MITRE_TECH_PATTERN = re.compile(r"^T\d{4}(\.\d{3})?$")
SIGMA_TECH_TAG = re.compile(r"^attack\.[Tt](\d{4})(?:\.(\d{3}))?$")
TACTIC_TAGS = {
    "initial_access": "Initial Access",
    "execution": "Execution",
    "persistence": "Persistence",
    "privilege_escalation": "Privilege Escalation",
    "defense_evasion": "Defense Evasion",
    "credential_access": "Credential Access",
    "discovery": "Discovery",
    "lateral_movement": "Lateral Movement",
    "collection": "Collection",
    "command_and_control": "Command and Control",
    "exfiltration": "Exfiltration",
    "impact": "Impact",
    "reconnaissance": "Reconnaissance",
    "resource_development": "Resource Development",
}
_RESERVED_SELECTION_NAMES = {"and", "or", "not", "of", "all", "them"}
_REGEX_META = set("\\^$.|?*+()[]{}")
STANDALONE_COMMENT = (
    "Imported from Sigma via scripts/sigma_to_edr.py. Custom JSON rule subset "
    "for user/rule_engine.cpp - NOT raw Sigma. Merge rules[] into the agent's "
    "rules file to activate."
)


class SigmaConvertError(ValueError):
    """Raised for invalid input or an unsupported Sigma construct."""


class ConvertResult(object):
    """Conversion outcome: the rule plus report data (all deterministic)."""

    def __init__(self, rule, warnings, notes):
        self.rule = rule
        self.warnings = list(warnings)
        self.notes = list(notes)


# ---------------------------------------------------------------------------
# Regex helpers (std::regex ECMAScript is the target dialect)
# ---------------------------------------------------------------------------

def escape_regex_literal(value):
    """Escape std::regex metacharacters so `value` matches literally."""
    return "".join("\\" + c if c in _REGEX_META else c for c in value)


def glob_to_regex_fragment(value):
    """Translate a Sigma glob value into an unanchored ECMAScript fragment."""
    out = []
    for c in value:
        if c == "*":
            out.append(".*")
        elif c == "?":
            out.append(".")
        elif c in _REGEX_META:
            out.append("\\" + c)
        else:
            out.append(c)
    return "".join(out)


def split_ci(pattern):
    """Split a leading "(?i)" flag: returns (body, had_flag)."""
    if pattern.startswith("(?i)"):
        return pattern[4:], True
    return pattern, False


def hoist_ci(patterns, field, where):
    """Hoist a common "(?i)" flag out of several patterns (mixed -> error)."""
    flags = [split_ci(p)[1] for p in patterns]
    if any(flags) and not all(flags):
        raise SigmaConvertError(
            "%s: field '%s' mixes case-insensitive and case-sensitive regex "
            "constraints; std::regex has no per-part flags - either add a "
            "leading '(?i)' to the |re value(s) or convert the remaining "
            "values to |re" % (where, field))
    return ("(?i)" if flags and flags[0] else ""), [split_ci(p)[0] for p in patterns]


def and_regexes(patterns, field, where):
    """AND-combine several search patterns into one (lookahead conjunction)."""
    prefix, parts = hoist_ci(patterns, field, where)
    return prefix + "^" + "".join("(?=.*(?:" + p + "))" for p in parts)


def or_regexes(patterns, field, where):
    """OR-combine several search patterns into one (alternation)."""
    prefix, parts = hoist_ci(patterns, field, where)
    return prefix + "|".join("(?:" + p + ")" for p in parts)


def check_regex_dialect(pattern, where):
    """Best-effort std::regex ECMAScript compatibility check; returns errors."""
    errors = []
    body = split_ci(pattern)[0]
    if re.search(r"\(\?i", body):
        errors.append("%s: mid-pattern '(?i' flags / scoped flags are not "
                      "supported by std::regex (only a leading '(?i)')" % where)
    if re.search(r"\(\?<", body):
        errors.append("%s: lookbehind / named groups '(?<' are not supported "
                      "by std::regex ECMAScript" % where)
    if re.search(r"\(\?>", body):
        errors.append("%s: atomic groups '(?>' are not supported" % where)
    if re.search(r"(?<!\\)[*+?}]\+", body):
        errors.append("%s: possessive quantifiers are not supported" % where)
    if "\\K" in body:
        errors.append("%s: '\\K' is not supported" % where)
    if re.search(r"\\[pP]\{", body):
        errors.append("%s: unicode property classes are not supported" % where)
    if "[[:" in body:
        errors.append("%s: POSIX classes are not supported" % where)
    if "\\Q" in body:
        errors.append("%s: '\\Q...\\E' quoting is not supported" % where)
    for anchor in ("\\A", "\\z", "\\Z"):
        if anchor in body:
            errors.append("%s: anchor '%s' is not supported by std::regex "
                          "ECMAScript" % (where, anchor))
    try:
        re.compile(pattern)
    except re.error as exc:
        errors.append("%s: regex does not compile: %s" % (where, exc))
    return errors


# ---------------------------------------------------------------------------
# Leaf value compilation: one Sigma value constraint -> one engine op
# ---------------------------------------------------------------------------

def compile_leaf(field, mods, value, match_case, where):
    """Compile one (modifiers, value) pair into a single (field, op, value).

    op is one of "eq", "ieq", "contains", "regex" - exactly one, so a negated
    atom is produced by negate_atom() from the positive form.
    """
    ci = "" if match_case else "(?i)"
    has_wildcards = isinstance(value, str) and ("*" in value or "?" in value)

    if "re" in mods:
        if len(mods) > 1:
            raise SigmaConvertError(
                "%s: '|re' on field '%s' cannot be combined with other "
                "modifiers" % (where, field))
        if not isinstance(value, str) or value == "":
            raise SigmaConvertError(
                "%s: '|re' value for field '%s' must be a non-empty string"
                % (where, field))
        return (field, "regex", value)

    if "exists" in mods:
        if len(mods) > 1:
            raise SigmaConvertError(
                "%s: '|exists' on field '%s' cannot be combined with other "
                "modifiers" % (where, field))
        if value is True:
            return (field, "regex", ".*")
        raise SigmaConvertError(
            "%s: '|exists: false' on field '%s' (field must be absent) is "
            "not expressible: the engine treats missing fields as "
            "non-matching (M3)" % (where, field))

    if value is None:
        if mods:
            raise SigmaConvertError(
                "%s: null values support no modifiers (field '%s')"
                % (where, field))
        # Field-exists semantics: regex ".*" matches any present value and
        # never matches a missing field (M3). Negation handled in negate_atom.
        return (field, "regex", ".*")

    if isinstance(value, bool):
        value = "true" if value else "false"
    if isinstance(value, float):
        if value.is_integer():
            value = int(value)
        else:
            raise SigmaConvertError(
                "%s: non-integer number %r on field '%s' is not supported"
                % (where, value, field))

    if "contains" in mods:
        if not isinstance(value, str):
            value = str(value)
        if has_wildcards:
            return (field, "regex", ci + glob_to_regex_fragment(value))
        if match_case:
            return (field, "contains", value)
        return (field, "regex", ci + escape_regex_literal(value))

    if "startswith" in mods:
        if not isinstance(value, str):
            raise SigmaConvertError(
                "%s: '|startswith' value for field '%s' must be a string"
                % (where, field))
        frag = glob_to_regex_fragment(value) if has_wildcards \
            else escape_regex_literal(value)
        return (field, "regex", ci + "^" + frag)

    if "endswith" in mods:
        if not isinstance(value, str):
            raise SigmaConvertError(
                "%s: '|endswith' value for field '%s' must be a string"
                % (where, field))
        frag = glob_to_regex_fragment(value) if has_wildcards \
            else escape_regex_literal(value)
        return (field, "regex", ci + frag + "$")

    # Plain equality (Sigma: case-insensitive unless --match-case).
    if isinstance(value, int):
        return (field, "eq", value)
    if has_wildcards:
        return (field, "regex", ci + "^" + glob_to_regex_fragment(value) + "$")
    if match_case:
        return (field, "eq", value)
    # Internal "ieq" kind: case-insensitive equality. It materializes as a
    # (?i)-anchored regex and lets OR-merges emit clean alternations like
    # "(?i)^(?:a|b)$" instead of per-value anchored patterns.
    return (field, "ieq", value)


def negate_atom(atom, where):
    """Negate one positive atom into a not_regex search pattern."""
    field, op, value = atom
    if op == "eq":
        return (field, "not_regex",
                "^" + escape_regex_literal(str(value)) + "$")
    if op == "ieq":
        return (field, "not_regex",
                "(?i)^" + escape_regex_literal(value) + "$")
    if op == "contains":
        return (field, "not_regex", escape_regex_literal(value))
    if op == "regex":
        if value == ".*":
            raise SigmaConvertError(
                "%s: a negated field-exists test (field must be absent) on "
                "field '%s' is not expressible: the engine treats missing "
                "fields as non-matching (M3)" % (where, field))
        return (field, "not_regex", value)
    raise SigmaConvertError("%s: cannot negate operator '%s'" % (where, op))


# ---------------------------------------------------------------------------
# Selection expansion
# ---------------------------------------------------------------------------

def split_field_modifiers(key):
    parts = key.split("|")
    return parts[0].strip(), [p.strip().lower() for p in parts[1:]]


def check_modifiers(mods, where):
    unknown = [m for m in mods if m not in SUPPORTED_MODIFIERS]
    if unknown:
        raise SigmaConvertError(
            "%s: unsupported field modifier(s) '|%s' - supported: %s. "
            "Encode the effect into the value or extend the converter."
            % (where, "|".join(unknown), ", ".join(SUPPORTED_MODIFIERS)))


def selection_to_expr(name, node, keyword_field, match_case, warnings):
    """Build a boolean expression over atoms for one Sigma selection.

    Atoms are (field, op, value) tuples; expression nodes are
    ("atom", atom) | ("and", [nodes]) | ("or", [nodes]). Negation is applied
    later (NNF), so everything here is positive.
    """
    if isinstance(node, list):
        if not node:
            raise SigmaConvertError(
                "selection '%s' is an empty list (matches nothing)" % name)
        maps = node
        multi = True
    elif isinstance(node, dict):
        maps = [node]
        multi = False
    else:
        raise SigmaConvertError(
            "selection '%s' must be a mapping or a list of mappings" % name)

    map_exprs = []
    for idx, m in enumerate(maps):
        where = "selection '%s'%s" % (name, ("[%d]" % idx) if multi else "")
        if not isinstance(m, dict) or not m:
            raise SigmaConvertError(
                "%s: each selection entry must be a non-empty mapping" % where)
        groups = []
        for key, raw in m.items():
            if not isinstance(key, str):
                raise SigmaConvertError(
                    "%s: field names must be strings" % where)
            field, mods = split_field_modifiers(key)
            if field == "keywords":
                # Sigma keywords match if any string appears in the event;
                # here "the event" is a single chosen field (default
                # command_line). Force contains semantics on that field.
                field = keyword_field
                mods = [x for x in mods if x == "all"]
                if "contains" not in mods:
                    mods.append("contains")
            check_modifiers([m2 for m2 in mods if m2 != "all"],
                            "%s field '%s'" % (where, key))
            values = raw if isinstance(raw, list) else [raw]
            if not values:
                raise SigmaConvertError(
                    "%s: field '%s' has an empty value list" % (where, key))
            if not isinstance(raw, list) and "all" in mods:
                warnings.append("%s: '|all' on a scalar value for field '%s' "
                                "ignored" % (where, key))
            atoms = [
                compile_leaf(field, [x for x in mods if x != "all"], v,
                             match_case=match_case, where=where)
                for v in values
            ]
            if isinstance(raw, list) and "all" in mods:
                groups.append(("and", [("atom", a) for a in atoms]))
            elif len(atoms) == 1:
                groups.append(("atom", atoms[0]))
            else:
                groups.append(("or", [("atom", a) for a in atoms]))
        map_exprs.append(("and", groups) if len(groups) != 1 else groups[0])

    if len(map_exprs) == 1:
        return map_exprs[0]
    return ("or", map_exprs)


# ---------------------------------------------------------------------------
# Condition grammar
# ---------------------------------------------------------------------------

def tokenize_condition(text):
    return text.replace("(", " ( ").replace(")", " ) ").split()


def parse_condition(text, selection_names):
    """Recursive-descent parser: precedence NOT > AND > OR, '1 of'/'all of'."""
    tokens = tokenize_condition(text)
    pos = [0]

    def peek():
        return tokens[pos[0]] if pos[0] < len(tokens) else None

    def take():
        tok = peek()
        pos[0] += 1
        return tok

    def parse_or():
        parts = [parse_and()]
        while peek() is not None and peek().lower() == "or":
            take()
            parts.append(parse_and())
        return parts[0] if len(parts) == 1 else ("or", parts)

    def parse_and():
        parts = [parse_not()]
        while peek() is not None and peek().lower() == "and":
            take()
            parts.append(parse_not())
        return parts[0] if len(parts) == 1 else ("and", parts)

    def parse_not():
        if peek() is not None and peek().lower() == "not":
            take()
            return ("not", parse_not())
        return parse_primary()

    def parse_of(count):
        tok = take()
        if tok is None:
            raise SigmaConvertError(
                "cannot parse condition %r: expected a selection name or "
                "'them' after 'of'" % text)
        if tok.lower() == "them":
            names = sorted(selection_names)
        else:
            names = [n for n in sorted(selection_names)
                     if fnmatch.fnmatchcase(n, tok)]
        if not names:
            raise SigmaConvertError(
                "condition pattern '%s' matches none of the selections %s"
                % (tok, sorted(selection_names)))
        if count == "all":
            parts = [("ref", n) for n in names]
            return parts[0] if len(parts) == 1 else ("and", parts)
        if count == 1:
            parts = [("ref", n) for n in names]
            return parts[0] if len(parts) == 1 else ("or", parts)
        raise SigmaConvertError(
            "'%s of' is not supported (only '1 of' and 'all of')" % count)

    def parse_primary():
        tok = peek()
        if tok is None:
            raise SigmaConvertError(
                "cannot parse condition %r: unexpected end" % text)
        if tok == "(":
            take()
            node = parse_or()
            if take() != ")":
                raise SigmaConvertError(
                    "cannot parse condition %r: missing ')'" % text)
            return node
        low = tok.lower()
        if low in ("and", "or", "of"):
            raise SigmaConvertError(
                "cannot parse condition %r: unexpected operator '%s'"
                % (text, tok))
        if re.fullmatch(r"\d+", tok):
            take()
            nxt = peek()
            if nxt is None or nxt.lower() != "of":
                raise SigmaConvertError(
                    "cannot parse condition %r: expected 'of' after '%s'"
                    % (text, tok))
            take()
            return parse_of(int(tok))
        if low == "all":
            take()
            nxt = peek()
            if nxt is None or nxt.lower() != "of":
                raise SigmaConvertError(
                    "cannot parse condition %r: expected 'of' after 'all'"
                    % text)
            take()
            return parse_of("all")
        take()
        return ("ref", tok)

    node = parse_or()
    if pos[0] != len(tokens):
        raise SigmaConvertError(
            "cannot parse condition %r: unexpected token '%s'"
            % (text, tokens[pos[0]]))
    return node


def collect_ref_names(node, out):
    kind = node[0]
    if kind == "ref":
        out.add(node[1])
    elif kind == "not":
        collect_ref_names(node[1], out)
    elif kind in ("and", "or"):
        for child in node[1]:
            collect_ref_names(child, out)


def resolve_refs(node, selection_exprs, where):
    kind = node[0]
    if kind == "ref":
        name = node[1]
        if name not in selection_exprs:
            raise SigmaConvertError(
                "%s: condition references unknown selection '%s' (defined: "
                "%s). Glob patterns like 'sel*' are only valid after "
                "'1 of'/'all of'." % (where, name,
                                      sorted(selection_exprs)))
        return selection_exprs[name]
    if kind == "not":
        return ("not", resolve_refs(node[1], selection_exprs, where))
    return (kind, [resolve_refs(c, selection_exprs, where) for c in node[1]])


def _to_nnf(node, where):
    """Push negations down to atoms; atoms become (field, op, value, negated)."""
    kind = node[0]
    if kind == "atom":
        return node
    if kind in ("and", "or"):
        return (kind, [_to_nnf(c, where) for c in node[1]])
    child = node[1]
    ckind = child[0]
    if ckind == "atom":
        return ("atom", negate_atom(child[1], where))
    if ckind == "not":
        return _to_nnf(child[1], where)
    if ckind == "and":
        return ("or", [_to_nnf(("not", c), where) for c in child[1]])
    return ("and", [_to_nnf(("not", c), where) for c in child[1]])


def to_dnf(node, limit, where):
    """Disjunctive normal form: list of terms, each a list of atoms."""
    kind = node[0]
    if kind == "atom":
        return [[node[1]]]
    if kind == "or":
        out = []
        for child in node[1]:
            out.extend(to_dnf(child, limit, where))
            if len(out) > limit:
                raise SigmaConvertError(
                    "%s: condition expands to more than %d DNF terms - not "
                    "representable as one flat rule; simplify the condition "
                    "or raise --max-terms" % (where, limit))
        return out
    if kind == "and":
        terms = [[]]
        for child in node[1]:
            child_terms = to_dnf(child, limit, where)
            terms = [t + s for t in terms for s in child_terms]
            if len(terms) > limit:
                raise SigmaConvertError(
                    "%s: condition expands to more than %d DNF terms - not "
                    "representable as one flat rule; simplify the condition "
                    "or raise --max-terms" % (where, limit))
        return terms
    raise SigmaConvertError("%s: unexpected node '%s'" % (where, kind))


# ---------------------------------------------------------------------------
# Term merging into the engine's flat predicate map
# ---------------------------------------------------------------------------

def _atom_sort_key(atom):
    field, op, value = atom
    return (field, op, json.dumps(value, sort_keys=True, ensure_ascii=True))


def merge_term_atoms(atoms, where):
    """Merge one DNF term (conjunction of atoms) into {field: predicate}."""
    byfield = {}
    order = []
    for atom in atoms:
        field, op, value = atom
        if field not in byfield:
            byfield[field] = []
            order.append(field)
        byfield[field].append((op, value))

    predicates = {}
    for field in order:
        ops = byfield[field]
        eq_vals = [v for (o, v) in ops if o == "eq"]
        ieq_vals = [v for (o, v) in ops if o == "ieq"]
        c_vals = [v for (o, v) in ops if o == "contains"]
        r_vals = [v for (o, v) in ops if o == "regex"]
        n_vals = [v for (o, v) in ops if o == "not_regex"]

        pred = {}
        for values in (eq_vals, ieq_vals):
            if not values:
                continue
            uniq = {json.dumps(v, sort_keys=True, ensure_ascii=True)
                    for v in values}
            if len(uniq) > 1:
                raise SigmaConvertError(
                    "%s: contradictory equality constraints on field '%s': "
                    "%s" % (where, field,
                            " vs ".join(sorted(str(x) for x in values))))
        if eq_vals:
            pred["eq"] = eq_vals[0]
        if ieq_vals:
            # Keep the internal "ieq" kind native so OR-merges across terms
            # can emit clean alternations; _materialize_ieq() turns it into
            # the final "(?i)^...$" regex. Identical duplicates were already
            # checked above, so one representative suffices.
            if not r_vals:
                pred["ieq"] = ieq_vals[0]
            else:
                r_vals = r_vals + [
                    "(?i)^" + escape_regex_literal(ieq_vals[0]) + "$"]
        if len(c_vals) > 1:
            # Only one native 'contains' per field; the rest fold into the
            # regex conjunction (match-case mode only - in the default mode
            # contains values are already case-insensitive regexes).
            r_vals = r_vals + [escape_regex_literal(v) for v in c_vals[1:]]
            c_vals = c_vals[:1]
        if c_vals:
            pred["contains"] = c_vals[0]
        if len(r_vals) == 1:
            pred["regex"] = r_vals[0]
        elif r_vals:
            pred["regex"] = and_regexes(r_vals, field, where)
        if len(n_vals) == 1:
            pred["not_regex"] = n_vals[0]
        elif n_vals:
            # AND of "no hit for N" == "no hit for N1|N2|..."
            pred["not_regex"] = or_regexes(n_vals, field, where)
        if not pred:
            raise SigmaConvertError(
                "%s: field '%s' produced no usable predicate" % (where, field))
        predicates[field] = pred
    return predicates


def _field_pred_search_components(pred, ci_flags, where, field):
    """One term's single-field predicate -> (positive, negative) components
    of an anchored zero-width conjunction pattern."""
    pos, neg = [], []
    if "eq" in pred:
        lit = escape_regex_literal(str(pred["eq"]))
        pos.append("(?=" + lit + "$)")
    if "ieq" in pred:
        ci_flags.append(True)
        pos.append("(?=" + escape_regex_literal(pred["ieq"]) + "$)")
    if "contains" in pred:
        pos.append("(?=.*" + escape_regex_literal(pred["contains"]) + ")")
    if "regex" in pred:
        body, flag = split_ci(pred["regex"])
        ci_flags.append(flag)
        pos.append("(?=.*(?:" + body + "))")
    if "not_regex" in pred:
        body, flag = split_ci(pred["not_regex"])
        ci_flags.append(flag)
        neg.append("(?!.*(?:" + body + "))")
    return pos, neg


def or_merge_field_preds(preds, field, where):
    """OR-combine several predicates of the SAME field into one regex."""
    if all(set(p.keys()) == {"eq"} and isinstance(p["eq"], (str, int))
           for p in preds):
        prefix, parts = hoist_ci(
            [escape_regex_literal(str(p["eq"])) for p in preds],
            field, where)
        return prefix + "^(?:" + "|".join(parts) + ")$"
    if all(set(p.keys()) == {"ieq"} for p in preds):
        return "(?i)^(?:" + "|".join(
            escape_regex_literal(p["ieq"]) for p in preds) + ")$"
    if all(set(p.keys()) == {"contains"} for p in preds):
        prefix, parts = hoist_ci(
            [escape_regex_literal(p["contains"]) for p in preds],
            field, where)
        return prefix + "|".join("(?:" + p + ")" for p in parts)
    if all(set(p.keys()) == {"regex"} for p in preds):
        return or_regexes([p["regex"] for p in preds], field, where)

    ci_flags = []
    branch_patterns = []
    for pred in preds:
        pos, neg = _field_pred_search_components(pred, ci_flags, where, field)
        branch_patterns.append("^" + "".join(pos + neg))
    if any(ci_flags) and not all(ci_flags):
        raise SigmaConvertError(
            "%s: field '%s' mixes case-insensitive and case-sensitive "
            "constraints across OR branches; std::regex has no per-branch "
            "flags - make the |re values case-insensitive with a leading "
            "'(?i)' (or use --match-case consistently)" % (where, field))
    prefix = "(?i)" if ci_flags and ci_flags[0] else ""
    return prefix + "|".join("(?:" + b + ")" for b in branch_patterns)


def _materialize_ieq(predicates, where):
    """Turn internal "ieq" entries into their final (?i)-anchored regex form."""
    for field, pred in predicates.items():
        if "ieq" not in pred:
            continue
        value = pred.pop("ieq")
        pattern = "(?i)^" + escape_regex_literal(value) + "$"
        if "regex" in pred:
            pred["regex"] = and_regexes([pred["regex"], pattern], field, where)
        else:
            pred["regex"] = pattern
        ordered = {}
        for key in ("eq", "contains", "regex", "not_regex"):
            if key in pred:
                ordered[key] = pred[key]
        predicates[field] = ordered


def merge_any_terms(term_predicates, where):
    """Map an all-single-field DNF onto condition "any" (OR across fields).

    Precondition, checked by the caller: every term constrains exactly one
    field. Multi-field branches are routed to merge_or_terms_by_field()
    first, so tripping the guard below means an internal invariant broke.
    """
    field_terms = {}
    for preds in term_predicates:
        if len(preds) != 1:
            raise SigmaConvertError(
                "%s: internal error: a multi-field term (%s) reached the "
                "single-field 'any' merge path"
                % (where, ", ".join(sorted(preds))))
        (field, pred), = preds.items()
        field_terms.setdefault(field, []).append(pred)

    match = {}
    for field, preds in field_terms.items():
        if len(preds) == 1:
            match[field] = preds[0]
        else:
            match[field] = {"regex": or_merge_field_preds(preds, field, where)}
    return match


def merge_or_terms_by_field(term_predicates, where):
    """Map a multi-term DNF with multi-field branches onto condition "all".

    A disjunction of conjunctions equals a per-field conjunction when the
    branches form a COMPLETE CROSS PRODUCT: every branch constrains the
    same field set, and the branches enumerate every combination of the
    per-field predicates - (A1 AND C) OR (A2 AND C) == (A1 OR A2) AND C.
    Each field then contributes exactly one match entry; fields with more
    than one distinct predicate OR-merge via or_merge_field_preds(), which
    anchors each alternative separately (endswith keeps its '$', startswith
    its '^', equality becomes a '^' zero-width branch), so operator mixes
    on one field merge provably correctly.

    Raises SigmaConvertError when the branches constrain different field
    sets, when only a partial cross product occurs (per-field merging would
    then also match combinations the Sigma rule excludes - never a weaker
    rule), or when or_merge_field_preds() cannot express a field's
    alternatives (e.g. case-sensitive |re mixed with case-insensitive
    values on the same field).
    """
    def pred_key(pred):
        return json.dumps(pred, sort_keys=True, ensure_ascii=True)

    field_sets = [frozenset(preds) for preds in term_predicates]
    fields = sorted(field_sets[0])
    for preds, fset in zip(term_predicates, field_sets):
        if fset != field_sets[0]:
            raise SigmaConvertError(
                "%s: the condition requires OR across selections that "
                "constrain different field sets ('%s' vs '%s'); the flat "
                "all/any engine cannot express that - split the Sigma rule "
                "into one rule per OR branch or simplify the condition."
                % (where, ", ".join(sorted(fset)), ", ".join(fields)))

    choices = {f: {} for f in fields}  # field -> {pred_key: pred}, ordered
    branch_keys = set()
    for preds in term_predicates:
        branch_keys.add(tuple(pred_key(preds[f]) for f in fields))
        for f in fields:
            choices[f].setdefault(pred_key(preds[f]), preds[f])

    # The branch set is always a subset of the per-field cross product and
    # every listed choice occurs in some branch, so equal cardinality means
    # the branches ARE the full cross product - the only shape for which
    # per-field OR-merging is semantically equal to the Sigma condition.
    combos = 1
    for f in fields:
        combos *= len(choices[f])
    if combos != len(branch_keys):
        shape = " x ".join("%d on '%s'" % (len(choices[f]), f) for f in fields)
        raise SigmaConvertError(
            "%s: the condition requires OR across selections that each "
            "constrain multiple fields (%s), but the branches form only a "
            "partial per-field cross product (%s => %d combinations, %d "
            "occur); per-field merging would also match combinations the "
            "Sigma rule excludes - split the Sigma rule into one rule per "
            "OR branch or simplify the condition."
            % (where, ", ".join(fields), shape, combos, len(branch_keys)))

    match = {}
    for f in fields:
        preds = list(choices[f].values())
        match[f] = preds[0] if len(preds) == 1 else \
            {"regex": or_merge_field_preds(preds, f, where)}
    return match


# ---------------------------------------------------------------------------
# Metadata: ids, tags, comments
# ---------------------------------------------------------------------------

def allocate_id(sigma, rule_id, id_start, existing_ids, notes):
    existing = set(existing_ids or ())
    if rule_id is not None:
        if rule_id in existing:
            raise SigmaConvertError(
                "explicit --id %s already exists in the existing rules file"
                % rule_id)
        return rule_id
    if id_start is not None:
        number = id_start
        while "SF-%03d" % number in existing:
            number += 1
            if number > 999:
                raise SigmaConvertError(
                    "--id-start allocation exhausted (SF-999 is the last "
                    "lint-clean slot)")
        return "SF-%03d" % number
    sigma_id = sigma.get("id")
    base = None
    if isinstance(sigma_id, str):
        hexpart = re.sub(r"[^0-9a-fA-F]", "", sigma_id)
        if len(hexpart) >= 8:
            base = hexpart[:8].lower()
    if base is None:
        payload = json.dumps(sigma, sort_keys=True, ensure_ascii=True)
        base = hashlib.sha1(payload.encode("utf-8")).hexdigest()[:8]
    generated = "SIG-" + base
    if generated in existing:
        raise SigmaConvertError(
            "generated id '%s' already exists in the existing rules file; "
            "pass --id or --id-start to choose another" % generated)
    notes.append(
        "id '%s' loads at runtime (the loader downgrades the bad_id format "
        "finding to a warning) but the standalone rule-lint reports it as "
        "bad_id; pass --id-start to allocate a lint-clean SF-NNN id"
        % generated)
    return generated


def map_tags(tags, warnings):
    techniques, tactics = [], []
    other = 0
    for tag in tags:
        if not isinstance(tag, str):
            other += 1
            continue
        tech = SIGMA_TECH_TAG.match(tag)
        if tech:
            value = "T" + tech.group(1)
            if tech.group(2):
                value += "." + tech.group(2)
            if value not in techniques:
                techniques.append(value)
            continue
        lower = tag.lower()
        if lower.startswith("attack."):
            tactic = TACTIC_TAGS.get(lower[len("attack."):])
            if tactic is None:
                warnings.append("unrecognized ATT&CK tag '%s' dropped" % tag)
            elif tactic not in tactics:
                tactics.append(tactic)
        else:
            other += 1
    if other:
        warnings.append("%d non-ATT&CK tag(s) dropped" % other)
    return techniques, tactics


def _join_list(items, sep="; "):
    return sep.join(str(x).strip() for x in items if str(x).strip())


def build_comments(sigma):
    lines = []
    head = "Imported from Sigma rule"
    if isinstance(sigma.get("id"), str) and sigma["id"].strip():
        head += " " + sigma["id"].strip()
    head += ": %s." % " ".join(str(sigma.get("title", "")).split())
    lines.append(head)
    description = sigma.get("description")
    if isinstance(description, str) and description.strip():
        lines.append(" ".join(description.split()))
    logsource = sigma.get("logsource")
    if isinstance(logsource, dict) and logsource:
        parts = ["%s=%s" % (k, " ".join(str(v).split()))
                 for k, v in logsource.items()
                 if isinstance(k, str) and isinstance(v, str) and v.strip()]
        if parts:
            lines.append("Sigma log source: " + ", ".join(parts))
    if isinstance(sigma.get("author"), str) and sigma["author"].strip():
        lines.append("Sigma author: " +
                     " ".join(sigma["author"].split()))
    falsepositives = sigma.get("falsepositives")
    if isinstance(falsepositives, list) and falsepositives:
        lines.append("Sigma false positives: " + _join_list(falsepositives))
    references = sigma.get("references")
    if isinstance(references, list) and references:
        lines.append("Sigma references: " + _join_list(references, " | "))
    return " ".join(lines)


# ---------------------------------------------------------------------------
# Loader-replica validation (validate_edr_rule) and lint-parity warnings
# ---------------------------------------------------------------------------

def validate_edr_rule(rule, existing_ids=None):
    """Replicate the constraints that make the RUNTIME loader reject a rule.

    Returns a list of error strings (empty means loadable). Checks mirror
    RuleEngine::ParseRulesSnapshot plus the lint findings that block loading
    (everything except bad_id format, which the loader downgrades).
    """
    errors = []
    if not isinstance(rule, dict):
        return ["rule must be a JSON object"]
    rule_id = rule.get("id")
    if not isinstance(rule_id, str) or rule_id == "":
        errors.append("id is required and must be a non-empty string (the "
                      "loader throws 'rule without id')")
    elif existing_ids is not None and rule_id in existing_ids:
        errors.append("id '%s' already exists (duplicate ids are fatal)"
                      % rule_id)
    severity = rule.get("severity", "low")
    if severity not in SEVERITIES:
        errors.append("severity '%s' not in %s" % (severity, list(SEVERITIES)))
    action = rule.get("action", "log")
    if action == "block":
        errors.append("action 'block' is not supported (log|alert|terminate|"
                      "kill|delete_file only)")
    elif action not in ACTIONS:
        errors.append("action '%s' not in %s" % (action, list(ACTIONS)))
    condition = rule.get("condition", "all")
    if condition not in CONDITIONS:
        errors.append("condition '%s' not in %s" % (condition, list(CONDITIONS)))

    match = rule.get("match")
    if not isinstance(match, dict) or not match:
        errors.append("'match' must be a non-empty object")
    else:
        for field, pred in match.items():
            if not isinstance(pred, dict):
                errors.append("predicate for field '%s' must be an object"
                              % field)
                continue
            if not pred:
                errors.append("field '%s' has no predicate operator" % field)
                continue
            if "eq" in pred:
                value = pred["eq"]
                ok = (isinstance(value, str) or
                      (isinstance(value, (int, float)) and
                       not isinstance(value, bool) and
                       float(value).is_integer()))
                if not ok:
                    errors.append("'eq' for field '%s' must be a string or "
                                  "integer" % field)
            for op in ("contains", "regex", "not_regex"):
                if op in pred:
                    value = pred[op]
                    if not isinstance(value, str) or value == "":
                        errors.append("'%s' for field '%s' must be a "
                                      "non-empty string" % (op, field))
            for op in ("regex", "not_regex"):
                if op in pred and isinstance(pred.get(op), str):
                    errors.extend(check_regex_dialect(
                        pred[op], "field '%s' %s" % (field, op)))

    for key in ("mitre_attack", "mitre_tactic"):
        if key in rule:
            value = rule[key]
            if not isinstance(value, list):
                errors.append("'%s' must be an array" % key)
            elif any(not isinstance(x, str) or x == "" for x in value):
                errors.append("'%s' entries must be non-empty strings" % key)
    return errors


def score_band_warnings(rule):
    """Replicate rule_lint's band_leak probe for score/*_score fields."""
    warnings = []
    comments = rule.get("comments", "")
    for field, pred in rule.get("match", {}).items():
        if not (field == "score" or field.endswith("_score")):
            continue
        if not isinstance(pred, dict):
            continue
        if "regex" not in pred and "not_regex" not in pred:
            continue
        try:
            rx = re.compile(pred["regex"]) if "regex" in pred else None
            nrx = re.compile(pred["not_regex"]) if "not_regex" in pred else None
        except re.error:
            continue
        eq_value = pred.get("eq")
        contains_value = pred.get("contains")
        lowest = None
        leak = False
        for score in range(101):
            text = str(score)
            if eq_value is not None and text != str(eq_value):
                continue
            if contains_value is not None and \
                    text.find(str(contains_value)) == -1:
                continue
            if rx is not None and not rx.search(text):
                continue
            if nrx is not None and nrx.search(text):
                continue
            if lowest is None:
                lowest = score
            if 50 <= score <= 54:
                leak = True
        if leak and "50" not in comments:
            warnings.append(
                "regex predicates on score field '%s' accept scores 50..54 "
                "(lowest accepted %s); rule-lint emits band_leak unless the "
                "rule comments document a 50+ floor" % (field, lowest))
    return warnings


# ---------------------------------------------------------------------------
# Top-level conversion
# ---------------------------------------------------------------------------

def convert_sigma_dict(sigma, keyword_field=DEFAULT_KEYWORD_FIELD,
                       action="alert", severity_map=None, match_case=False,
                       max_terms=MAX_TERMS_DEFAULT, rule_id=None,
                       id_start=None, existing_ids=None):
    """Convert one Sigma rule dict into an EDR rule dict.

    Returns a ConvertResult(.rule, .warnings, .notes); raises
    SigmaConvertError for anything the engine cannot express faithfully.
    """
    warnings, notes = [], []
    if not isinstance(sigma, dict):
        raise SigmaConvertError("Sigma rule must be a YAML mapping")
    title = sigma.get("title")
    if not isinstance(title, str) or not title.strip():
        raise SigmaConvertError("Sigma rule has no usable 'title' (a "
                                "non-empty string is required)")
    detection = sigma.get("detection")
    if not isinstance(detection, dict) or not detection:
        raise SigmaConvertError("Sigma rule is missing a 'detection' mapping")
    condition_text = detection.get("condition")
    if not isinstance(condition_text, str) or not condition_text.strip():
        raise SigmaConvertError("detection has no 'condition' string")
    if "timeframe" in detection:
        warnings.append(
            "detection.timeframe dropped: the engine has no time-window "
            "correlation; dropping a window can only broaden (never weaken) "
            "the rule")

    selections = {k: v for k, v in detection.items()
                  if k not in ("condition", "timeframe")}
    if not selections:
        raise SigmaConvertError("detection defines no selections")
    for name in selections:
        if name.lower() in _RESERVED_SELECTION_NAMES:
            raise SigmaConvertError(
                "selection name '%s' is reserved by the condition grammar"
                % name)

    severity_map_full = dict(DEFAULT_SEVERITY_MAP)
    if severity_map:
        severity_map_full.update(severity_map)
    for key, value in severity_map_full.items():
        if value not in SEVERITIES:
            raise SigmaConvertError(
                "severity mapping '%s=%s' is invalid (allowed: %s)"
                % (key, value, ", ".join(SEVERITIES)))
    level = sigma.get("level", "medium")
    if not isinstance(level, str) or level.lower() not in severity_map_full:
        raise SigmaConvertError(
            "unknown Sigma level '%s' (known: %s)"
            % (level, ", ".join(sorted(severity_map_full))))
    severity = severity_map_full[level.lower()]
    if action not in ACTIONS:
        raise SigmaConvertError(
            "action '%s' not in %s" % (action, ", ".join(ACTIONS)))

    where = "Sigma rule '%s'" % title.strip()
    selection_exprs = {}
    for name, node in selections.items():
        selection_exprs[name] = selection_to_expr(
            name, node, keyword_field, match_case, warnings)

    ast = parse_condition(condition_text, set(selection_exprs))
    referenced = set()
    collect_ref_names(ast, referenced)
    for name in sorted(set(selection_exprs) - referenced):
        warnings.append("selection '%s' is not referenced by the condition "
                        "(ignored)" % name)

    expr = resolve_refs(ast, selection_exprs, where)
    nnf = _to_nnf(expr, where)
    terms = to_dnf(nnf, max_terms, where)
    unique_terms = []
    seen_terms = set()
    for term in terms:
        key = tuple(sorted(_atom_sort_key(a) for a in term))
        if key not in seen_terms:
            seen_terms.add(key)
            unique_terms.append(term)

    if len(unique_terms) == 1:
        condition = "all"
        match = merge_term_atoms(unique_terms[0], where)
    else:
        term_preds = [merge_term_atoms(t, where) for t in unique_terms]
        if all(len(preds) == 1 for preds in term_preds):
            condition = "any"
            match = merge_any_terms(term_preds, where)
        else:
            # At least one OR branch constrains multiple fields. When the
            # branches form a complete per-field cross product the OR moves
            # inside each field (one alternation entry per field under a
            # flat "all"); anything else fails loudly inside.
            condition = "all"
            match = merge_or_terms_by_field(term_preds, where)
            notes.append(
                "condition OR fan-out of %d branches decomposed into a "
                "complete per-field cross product under engine 'all' (%d "
                "field(s))" % (len(unique_terms), len(match)))
    _materialize_ieq(match, where)

    rule_id_final = allocate_id(sigma, rule_id, id_start, existing_ids, notes)
    techniques, tactics = map_tags(sigma.get("tags") or [], warnings)
    comments = build_comments(sigma)

    rule = {
        "id": rule_id_final,
        "severity": severity,
        "action": action,
        "condition": condition,
    }
    if comments:
        rule["comments"] = comments
    if techniques:
        rule["mitre_attack"] = techniques
    if tactics:
        rule["mitre_tactic"] = tactics
    rule["match"] = match

    if condition == "any":
        notes.append("condition maps to engine 'any' (OR across %d field(s))"
                     % len(match))
        if "type" in match and "eq" in match["type"]:
            warnings.append(
                "condition 'any' with an 'eq' on field 'type' matches every "
                "event of that type (rule-lint over_match warning)")
    if any("not_regex" in p for p in match.values()):
        warnings.append(
            "rule uses not_regex: the engine treats a MISSING field as "
            "non-matching (M3), so negated constraints on absent fields "
            "evaluate to false (log backends would treat them as true)")
    if not tactics:
        notes.append("no ATT&CK tactic tags found; 'mitre_tactic' omitted "
                     "(rule-lint warns about a missing mitre_tactic)")

    errors = validate_edr_rule(rule, existing_ids=existing_ids)
    if errors:
        raise SigmaConvertError("generated rule rejected: %s"
                                % "; ".join(errors))
    warnings.extend(score_band_warnings(rule))
    return ConvertResult(rule=rule, warnings=warnings, notes=notes)


# ---------------------------------------------------------------------------
# YAML loading: PyYAML when available, else a conservative built-in subset
# ---------------------------------------------------------------------------

def _strip_yaml_comment(raw):
    in_single = in_double = False
    i = 0
    while i < len(raw):
        ch = raw[i]
        if in_single:
            if ch == "'":
                if i + 1 < len(raw) and raw[i + 1] == "'":
                    i += 2
                    continue
                in_single = False
        elif in_double:
            if ch == "\\":
                i += 2
                continue
            if ch == '"':
                in_double = False
        else:
            if ch == "'":
                in_single = True
            elif ch == '"':
                in_double = True
            elif ch == "#" and (i == 0 or raw[i - 1] in " \t"):
                return raw[:i].rstrip()
        i += 1
    return raw.rstrip()


_PYYAML_HINT = ("; the built-in mini YAML parser only covers the common "
                "Sigma subset - run 'pip install pyyaml' for full YAML support")


class _MiniYaml(object):
    """Line-based parser for the Sigma YAML subset (no PyYAML available).

    Supports: block mappings, block sequences (including sequences at the
    parent key's indentation), '- key: value' list-of-maps, single/double
    quoted scalars, plain scalars (including folded multi-line plain
    scalars), flow [a, b] lists and {k: v} maps, comments, a leading '---'
    marker. Everything else fails with a precise error plus the PyYAML
    hint - it never silently mis-parses.
    """

    def __init__(self, text):
        self.lines = []
        self.pos = 0
        seen_content = False
        for lineno, raw in enumerate(text.splitlines(), 1):
            if raw.lstrip(" ").startswith("\t"):
                raise SigmaConvertError(
                    "line %d: tabs are not allowed in indentation%s"
                    % (lineno, _PYYAML_HINT))
            line = _strip_yaml_comment(raw)
            stripped = line.strip()
            if not stripped:
                continue
            if stripped == "---":
                if seen_content:
                    raise SigmaConvertError(
                        "line %d: multi-document YAML is not supported%s"
                        % (lineno, _PYYAML_HINT))
                doc_started = True
                continue
            seen_content = True
            if stripped == "...":
                break
            if stripped.startswith("%"):
                continue
            if stripped.startswith(("&", "*")) or stripped.startswith("!"):
                raise SigmaConvertError(
                    "line %d: anchors/aliases/tags are not supported%s"
                    % (lineno, _PYYAML_HINT))
            self.lines.append((lineno, len(line) - len(line.lstrip(" ")),
                               stripped))

    # -- public entry ------------------------------------------------------
    def parse(self):
        if not self.lines:
            raise SigmaConvertError("YAML document is empty")
        node = self._parse_block(self.lines[0][1])
        if self.pos < len(self.lines):
            lineno, indent, content = self.lines[self.pos]
            raise SigmaConvertError(
                "line %d: unexpected content at column %d: '%s'%s"
                % (lineno, indent + 1, content, _PYYAML_HINT))
        return node

    # -- block structure ---------------------------------------------------
    def _parse_block(self, indent):
        lineno, _ind, content = self.lines[self.pos]
        if content == "-" or content.startswith("- "):
            return self._parse_seq(indent)
        if self._key_split(content) is not None:
            return self._parse_map(indent)
        self.pos += 1
        return self._scalar(content, lineno)

    def _parse_seq(self, indent):
        items = []
        while self.pos < len(self.lines):
            lineno, ind, content = self.lines[self.pos]
            if ind != indent or not (content == "-" or
                                     content.startswith("- ")):
                if ind > indent:
                    raise SigmaConvertError(
                        "line %d: unexpected deeper indentation inside a "
                        "sequence%s" % (lineno, _PYYAML_HINT))
                break
            self.pos += 1
            rest = content[1:].lstrip(" ")
            if rest == "":
                if self.pos < len(self.lines) and \
                        self.lines[self.pos][1] > indent:
                    items.append(self._parse_block(self.lines[self.pos][1]))
                else:
                    items.append(None)
                continue
            if self._key_split(rest) is not None:
                child_indent = indent + (len(content) - len(rest))
                # Re-anchor the item line as the first line of a nested
                # mapping and parse the map from there.
                self.lines[self.pos - 1] = (lineno, child_indent, rest)
                self.pos -= 1
                items.append(self._parse_map(child_indent))
            else:
                items.append(self._scalar(rest, lineno))
        return items

    def _parse_map(self, indent):
        result = {}
        while self.pos < len(self.lines):
            lineno, ind, content = self.lines[self.pos]
            if ind != indent:
                if ind > indent:
                    raise SigmaConvertError(
                        "line %d: bad indentation (expected column %d)%s"
                        % (lineno, indent + 1, _PYYAML_HINT))
                break
            if content == "-" or content.startswith("- "):
                break
            split = self._key_split(content)
            if split is None:
                raise SigmaConvertError(
                    "line %d: expected 'key: value', got '%s'%s"
                    % (lineno, content, _PYYAML_HINT))
            key_raw, inline = split
            key = self._key(key_raw, lineno)
            self.pos += 1
            if inline != "":
                is_plain = not inline.startswith(("'", '"', "[", "{"))
                result[key] = self._inline_value(inline, lineno)
                # Folded multi-line plain scalar: deeper-indented follow-up
                # lines continue the value (joined with single spaces).
                while self.pos < len(self.lines) and \
                        self.lines[self.pos][1] > indent:
                    ln2, _ind2, c2 = self.lines[self.pos]
                    if not is_plain:
                        raise SigmaConvertError(
                            "line %d: unexpected deeper indentation after a "
                            "quoted/flow value%s" % (ln2, _PYYAML_HINT))
                    if self._key_split(c2) is not None or c2 == "-" or \
                            c2.startswith("- "):
                        raise SigmaConvertError(
                            "line %d: unsupported content inside a multi-line "
                            "plain scalar: '%s'%s"
                            % (ln2, c2, _PYYAML_HINT))
                    result[key] = "%s %s" % (result[key], c2)
                    self.pos += 1
                continue
            if self.pos < len(self.lines):
                _ln2, ind2, c2 = self.lines[self.pos]
                if ind2 > indent:
                    result[key] = self._parse_block(ind2)
                    continue
                if ind2 == indent and (c2 == "-" or c2.startswith("- ")):
                    result[key] = self._parse_seq(indent)
                    continue
            result[key] = None
        return result

    # -- scalars and flow collections ---------------------------------------
    def _key_split(self, content):
        """Return (key, inline_value) if content is 'key: ...', else None."""
        in_single = in_double = False
        i = 0
        n = len(content)
        while i < n:
            ch = content[i]
            if in_single:
                if ch == "'":
                    if i + 1 < n and content[i + 1] == "'":
                        i += 2
                        continue
                    in_single = False
            elif in_double:
                if ch == "\\":
                    i += 2
                    continue
                if ch == '"':
                    in_double = False
            else:
                if ch == "'":
                    in_single = True
                elif ch == '"':
                    in_double = True
                elif ch == ":" and (i + 1 == n or content[i + 1] in " \t"):
                    return content[:i], content[i + 1:].strip()
            i += 1
        return None

    def _key(self, raw, lineno):
        raw = raw.strip()
        if raw.startswith("'") and raw.endswith("'") and len(raw) >= 2:
            return raw[1:-1].replace("''", "'")
        if raw.startswith('"') and raw.endswith('"') and len(raw) >= 2:
            return self._double_quoted(raw, lineno)
        return raw

    def _inline_value(self, token, lineno):
        if token.startswith("["):
            return self._flow_seq(token, lineno)
        if token.startswith("{"):
            return self._flow_map(token, lineno)
        return self._scalar(token, lineno)

    def _split_flow_items(self, token, lineno, close_ch, what):
        if not token.endswith(close_ch):
            raise SigmaConvertError(
                "line %d: multi-line flow %s are not supported%s"
                % (lineno, what, _PYYAML_HINT))
        inner = token[1:-1]
        if not inner.strip():
            return []
        items = []
        buf = []
        in_single = in_double = False
        i = 0
        while i < len(inner):
            ch = inner[i]
            if in_single:
                buf.append(ch)
                if ch == "'" and (i + 1 >= len(inner) or inner[i + 1] != "'"):
                    in_single = False
            elif in_double:
                buf.append(ch)
                if ch == "\\":
                    buf.append(inner[i + 1])
                    i += 2
                    continue
                if ch == '"':
                    in_double = False
            elif ch == "'":
                in_single = True
                buf.append(ch)
            elif ch == '"':
                in_double = True
                buf.append(ch)
            elif ch in "[{":
                raise SigmaConvertError(
                    "line %d: nested flow collections are not supported%s"
                    % (lineno, _PYYAML_HINT))
            elif ch in "]}":
                raise SigmaConvertError(
                    "line %d: unbalanced '%s' in flow %s%s"
                    % (lineno, ch, what, _PYYAML_HINT))
            elif ch == ",":
                items.append("".join(buf).strip())
                buf = []
            else:
                buf.append(ch)
            i += 1
        if in_single or in_double:
            raise SigmaConvertError(
                "line %d: unterminated quote in flow %s%s"
                % (lineno, what, _PYYAML_HINT))
        items.append("".join(buf).strip())
        return [x for x in items if x != ""]

    def _flow_seq(self, token, lineno):
        return [self._scalar(item, lineno)
                for item in self._split_flow_items(token.strip(), lineno,
                                                   "]", "sequence")]

    def _flow_map(self, token, lineno):
        token = token.strip()
        result = {}
        for item in self._split_flow_items(token, lineno, "}", "mapping"):
            split = self._key_split(item)
            if split is None:
                raise SigmaConvertError(
                    "line %d: flow mapping entry must be 'key: value', got "
                    "'%s'%s" % (lineno, item, _PYYAML_HINT))
            key_raw, inline = split
            key = self._key(key_raw, lineno)
            result[key] = self._inline_value(inline, lineno) if inline else None
        return result

    def _double_quoted(self, token, lineno):
        if len(token) < 2 or not token.endswith('"'):
            raise SigmaConvertError(
                "line %d: malformed double-quoted string%s"
                % (lineno, _PYYAML_HINT))
        out = []
        i = 1
        while i < len(token) - 1:
            ch = token[i]
            if ch == "\\":
                if i + 1 >= len(token) - 1:
                    raise SigmaConvertError(
                        "line %d: dangling backslash in double-quoted "
                        "string%s" % (lineno, _PYYAML_HINT))
                nxt = token[i + 1]
                escapes = {"\\": "\\", '"': '"', "n": "\n", "t": "\t",
                           "r": "\r", "0": "\0"}
                if nxt not in escapes:
                    raise SigmaConvertError(
                        "line %d: unsupported escape '\\%s'%s"
                        % (lineno, nxt, _PYYAML_HINT))
                out.append(escapes[nxt])
                i += 2
                continue
            out.append(ch)
            i += 1
        return "".join(out)

    def _scalar(self, token, lineno):
        token = token.strip()
        if token == "":
            return None
        if token.startswith("'"):
            if len(token) < 2 or not token.endswith("'"):
                raise SigmaConvertError(
                    "line %d: malformed single-quoted string%s"
                    % (lineno, _PYYAML_HINT))
            return token[1:-1].replace("''", "'")
        if token.startswith('"'):
            return self._double_quoted(token, lineno)
        if token in ("null", "Null", "NULL", "~"):
            return None
        if token in ("true", "True", "false", "False"):
            return token.lower() == "true"
        if token[0] in "|>":
            raise SigmaConvertError(
                "line %d: block scalars are not supported%s"
                % (lineno, _PYYAML_HINT))
        if token[0] in "&*!":
            raise SigmaConvertError(
                "line %d: anchors/aliases/tags are not supported%s"
                % (lineno, _PYYAML_HINT))
        if re.fullmatch(r"-?\d+", token):
            return int(token)
        if re.fullmatch(r"-?\d+\.\d*", token):
            return float(token)
        return token


def parse_mini_yaml(text):
    """Parse the Sigma YAML subset without PyYAML (raises SigmaConvertError)."""
    return _MiniYaml(text).parse()


def parse_sigma_yaml(text):
    """Load one Sigma document; PyYAML when available, mini parser otherwise."""
    if HAS_PYYAML:
        try:
            docs = [d for d in _pyyaml.safe_load_all(text) if d is not None]
        except _pyyaml.YAMLError as exc:
            raise SigmaConvertError("invalid YAML: %s" % exc)
        if len(docs) != 1:
            raise SigmaConvertError(
                "expected exactly one YAML document, found %d" % len(docs))
        return docs[0]
    return parse_mini_yaml(text)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def _parse_severity_map(text):
    if not text:
        return None
    mapping = {}
    for pair in text.split(","):
        pair = pair.strip()
        if not pair:
            continue
        if "=" not in pair:
            raise SigmaConvertError(
                "--severity-map entries must look like level=severity, got "
                "'%s'" % pair)
        key, value = pair.split("=", 1)
        mapping[key.strip().lower()] = value.strip().lower()
    return mapping


def _load_existing_ids(path):
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8-sig"))
    except OSError as exc:
        raise SigmaConvertError("cannot read --existing file: %s" % exc)
    except ValueError as exc:
        raise SigmaConvertError("--existing file is not valid JSON: %s" % exc)
    if isinstance(data, dict):
        data = data.get("rules")
    if not isinstance(data, list):
        raise SigmaConvertError(
            "--existing file must contain a 'rules' array or be an array")
    ids = set()
    for entry in data:
        if isinstance(entry, dict) and isinstance(entry.get("id"), str):
            ids.add(entry["id"])
    return ids


def _report_line(text):
    if isinstance(text, bytes):
        text = text.decode("utf-8", "replace")
    return text.encode(sys.stderr.encoding or "utf-8", "replace").decode(
        sys.stderr.encoding or "utf-8", "replace")


def _emit_report(result, args):
    err = sys.stderr
    err.write("sigma_to_edr: conversion ok: %s\n" % result.rule.get("id"))
    err.write("sigma_to_edr: condition=%s over %d field(s): %s\n"
              % (result.rule["condition"], len(result.rule["match"]),
                 ", ".join(result.rule["match"])))
    ops = sorted({op for pred in result.rule["match"].values()
                  for op in pred})
    err.write("sigma_to_edr: operators used: %s\n" % ", ".join(ops))
    if args.enable:
        err.write("sigma_to_edr: warning: --enable is a no-op: the engine "
                  "has no per-rule enabled field; a converted rule becomes "
                  "active only when its file is loaded/merged into the "
                  "agent's rules\n")
    for note in result.notes:
        err.write("sigma_to_edr: note: %s\n" % _report_line(note))
    for warning in result.warnings:
        err.write("sigma_to_edr: warning: %s\n" % _report_line(warning))


def build_arg_parser():
    parser = argparse.ArgumentParser(
        prog="sigma_to_edr.py",
        description="Convert a Sigma YAML rule into the EDR custom JSON rule "
                    "subset (see the module docstring for the full mapping "
                    "table).",
        epilog="Supported Sigma subset: selections (map / list of maps / "
               "keywords), modifiers contains|contains|all|endswith|"
               "startswith|re|exists, value lists (implicit OR), null "
               "(field-exists), wildcards * ? (glob -> anchored regex), "
               "conditions with and/or/not/parentheses and '1 of'/'all of' "
               "with name patterns or 'them'. Anything the flat "
               "all/any engine cannot express fails with a precise error - "
               "the converter never emits a weaker rule.",
        formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("input", help="Sigma rule YAML file")
    parser.add_argument("--out", metavar="FILE",
                        help="write the result to FILE instead of stdout")
    parser.add_argument("--out-mode", choices=("standalone", "merge-array"),
                        default="standalone",
                        help="with --out: 'standalone' writes a loadable "
                             "{comment, rules:[...]} file (default), "
                             "'merge-array' writes a bare JSON array for "
                             "programmatic merging")
    parser.add_argument("--id", metavar="ID",
                        help="explicit rule id (EDR-NNN ids are curated; "
                             "prefer SF-NNN via --id-start)")
    parser.add_argument("--id-start", type=int, metavar="NNN",
                        help="allocate a sequential SF-NNN id starting at "
                             "NNN, skipping ids present in --existing")
    parser.add_argument("--existing", metavar="RULES_JSON",
                        help="rules file to check id collisions against "
                             "(top-level {'rules': [...]} or a bare array)")
    parser.add_argument("--keyword-field",
                        default=DEFAULT_KEYWORD_FIELD, metavar="FIELD",
                        help="event field that Sigma 'keywords' match "
                             "against (default: %(default)s)")
    parser.add_argument("--action", choices=ACTIONS, default="alert",
                        help="EDR action for the converted rule "
                             "(default: %(default)s; Sigma has no "
                             "equivalent)")
    parser.add_argument("--severity-map", metavar="LEVEL=SEV,...",
                        help="override the level->severity mapping "
                             "(default: informational=low,low=low,"
                             "medium=medium,high=high,critical=critical)")
    parser.add_argument("--match-case", action="store_true",
                        help="emit native case-sensitive eq/contains "
                             "operators instead of Sigma's default "
                             "case-insensitive (?i) regex matching")
    parser.add_argument("--max-terms", type=int, default=MAX_TERMS_DEFAULT,
                        metavar="N",
                        help="upper bound on DNF expansion (default: "
                             "%(default)s)")
    parser.add_argument("--enable", action="store_true",
                        help="no-op: the engine has no per-rule enabled "
                             "field; kept for spec compatibility and "
                             "reported as a warning")
    return parser


def main(argv=None):
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    if args.out_mode != "standalone" and not args.out:
        parser.error("--out-mode requires --out")
    if args.id_start is not None and not (0 <= args.id_start <= 999):
        parser.error("--id-start must be between 0 and 999")
    if args.max_terms < 1:
        parser.error("--max-terms must be >= 1")

    try:
        text = Path(args.input).read_text(encoding="utf-8-sig")
    except OSError as exc:
        sys.stderr.write("sigma_to_edr: error: cannot read input: %s\n" % exc)
        return 1

    try:
        sigma = parse_sigma_yaml(text)
        existing_ids = _load_existing_ids(args.existing) \
            if args.existing else None
        result = convert_sigma_dict(
            sigma,
            keyword_field=args.keyword_field,
            action=args.action,
            severity_map=_parse_severity_map(args.severity_map),
            match_case=args.match_case,
            max_terms=args.max_terms,
            rule_id=args.id,
            id_start=args.id_start,
            existing_ids=existing_ids,
        )
    except SigmaConvertError as exc:
        sys.stderr.write("sigma_to_edr: error: %s\n" % _report_line(str(exc)))
        return 1

    _emit_report(result, args)
    payload = json.dumps(result.rule, indent=2, ensure_ascii=True)
    if not args.out:
        sys.stdout.write(payload + "\n")
        return 0

    if args.out_mode == "standalone":
        document = {"comment": STANDALONE_COMMENT, "rules": [result.rule]}
    else:
        document = [result.rule]
    try:
        with open(args.out, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(json.dumps(document, indent=2, ensure_ascii=False))
            handle.write("\n")
    except OSError as exc:
        sys.stderr.write("sigma_to_edr: error: cannot write output: %s\n"
                         % exc)
        return 1
    sys.stderr.write("sigma_to_edr: wrote %s (%s)\n"
                     % (args.out, args.out_mode))
    return 0


if __name__ == "__main__":
    sys.exit(main())
