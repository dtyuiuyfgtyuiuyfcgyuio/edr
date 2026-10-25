#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Tests for scripts/sigma_to_edr.py (Sigma subset -> EDR rule converter).

Runs on the stdlib only: conversion tests drive convert_sigma_dict() with
dicts built via json.loads / literals, so they never need PyYAML. YAML tests
use the built-in mini parser and, when PyYAML happens to be installed, one
end-to-end YAML test (skipped cleanly otherwise).

Run from the repo root:
    py -3.12 tests/sigma_to_edr_tests.py
    py -3.12 -m unittest tests.sigma_to_edr_tests
"""
import importlib.util
import json
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPT_PATH = REPO_ROOT / "scripts" / "sigma_to_edr.py"

_spec = importlib.util.spec_from_file_location("sigma_to_edr", SCRIPT_PATH)
sigma_to_edr = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(sigma_to_edr)

convert = sigma_to_edr.convert_sigma_dict
validate = sigma_to_edr.validate_edr_rule
SigmaConvertError = sigma_to_edr.SigmaConvertError
HAS_PYYAML = sigma_to_edr.HAS_PYYAML


def convert_or_fail(sigma, **kwargs):
    """convert_sigma_dict that raises AssertionError on failure."""
    try:
        return convert(sigma, **kwargs)
    except SigmaConvertError as exc:
        raise AssertionError("conversion failed unexpectedly: %s" % exc)


def expect_error(testcase, sigma, fragment, **kwargs):
    with testcase.assertRaises(SigmaConvertError) as ctx:
        convert(sigma, **kwargs)
    testcase.assertIn(fragment, str(ctx.exception))


def base_sigma(**overrides):
    sigma = {
        "title": "Test rule",
        "id": "11111111-2222-3333-4444-555555555555",
        "logsource": {"product": "windows", "service": "process_creation"},
        "detection": {
            "selection": {"CommandLine|contains": "-enc"},
            "condition": "selection",
        },
        "level": "high",
    }
    sigma.update(overrides)
    return sigma


# ---------------------------------------------------------------------------
# Field modifiers
# ---------------------------------------------------------------------------

class ModifierTests(unittest.TestCase):
    def sigma_with_field(self, key, value, condition="selection"):
        return {"title": "t",
                "detection": {"selection": {key: value},
                              "condition": condition}}

    def test_plain_scalar_is_case_insensitive_regex_by_default(self):
        result = convert_or_fail(self.sigma_with_field("Image", "cmd.exe"))
        pred = result.rule["match"]["Image"]
        self.assertEqual(pred, {"regex": "(?i)^cmd\\.exe$"})

    def test_plain_scalar_native_eq_with_match_case(self):
        result = convert_or_fail(self.sigma_with_field("Image", "cmd.exe"),
                                 match_case=True)
        self.assertEqual(result.rule["match"]["Image"], {"eq": "cmd.exe"})

    def test_wildcards_become_anchored_regex_with_escapes(self):
        value = "a.(b)[c]{d}$^+|x?y*z\\e"
        result = convert_or_fail(self.sigma_with_field("CommandLine", value))
        pred = result.rule["match"]["CommandLine"]
        self.assertEqual(
            pred,
            {"regex": "(?i)^a\\.\\(b\\)\\[c\\]\\{d\\}\\$\\^\\+\\|x.y.*z\\\\e$"})

    def test_question_mark_matches_exactly_one_char(self):
        result = convert_or_fail(self.sigma_with_field("Image", "cm?.exe"))
        pred = result.rule["match"]["Image"]
        self.assertEqual(pred, {"regex": "(?i)^cm.\\.exe$"})

    def test_integer_value_keeps_numeric_eq(self):
        result = convert_or_fail(self.sigma_with_field("DstPort", 4444))
        self.assertEqual(result.rule["match"]["DstPort"], {"eq": 4444})

    def test_contains_default_is_case_insensitive_regex(self):
        result = convert_or_fail(
            self.sigma_with_field("CommandLine|contains", "-ENC "))
        self.assertEqual(result.rule["match"]["CommandLine"],
                         {"regex": "(?i)-ENC "})

    def test_contains_native_with_match_case(self):
        result = convert_or_fail(
            self.sigma_with_field("CommandLine|contains", "-enc "),
            match_case=True)
        self.assertEqual(result.rule["match"]["CommandLine"],
                         {"contains": "-enc "})

    def test_contains_with_wildcards_uses_glob_fragment(self):
        result = convert_or_fail(
            self.sigma_with_field("CommandLine|contains", "a*b.c"))
        self.assertEqual(result.rule["match"]["CommandLine"],
                         {"regex": "(?i)a.*b\\.c"})

    def test_contains_all_merges_into_lookahead_conjunction(self):
        result = convert_or_fail(
            self.sigma_with_field("CommandLine|contains|all", ["-enc", "iex"]))
        self.assertEqual(
            result.rule["match"]["CommandLine"],
            {"regex": "(?i)^(?=.*(?:-enc))(?=.*(?:iex))"})

    def test_startswith_and_endswith_are_anchored_regex(self):
        result = convert_or_fail(
            self.sigma_with_field("Image|endswith", "\\cmd.exe"))
        self.assertEqual(result.rule["match"]["Image"],
                         {"regex": "(?i)\\\\cmd\\.exe$"})
        result = convert_or_fail(
            self.sigma_with_field("CommandLine|startswith", "powershell"))
        self.assertEqual(result.rule["match"]["CommandLine"],
                         {"regex": "(?i)^powershell"})

    def test_endswith_wildcards(self):
        result = convert_or_fail(
            self.sigma_with_field("Image|endswith", "*.tmp"))
        self.assertEqual(result.rule["match"]["Image"],
                         {"regex": "(?i).*\\.tmp$"})

    def test_re_passes_through_and_validates(self):
        result = convert_or_fail(
            self.sigma_with_field("Image|re", "(?i)(^|[\\\\/])cmd\\.exe$"))
        self.assertEqual(result.rule["match"]["Image"],
                         {"regex": "(?i)(^|[\\\\/])cmd\\.exe$"})

    def test_re_list_becomes_alternation(self):
        result = convert_or_fail(
            self.sigma_with_field("Image|re", ["a\\.exe", "b\\.exe"]))
        self.assertEqual(result.rule["match"]["Image"],
                         {"regex": "(?:a\\.exe)|(?:b\\.exe)"})

    def test_re_all_list_becomes_conjunction(self):
        result = convert_or_fail(
            self.sigma_with_field("Image|re|all", ["a\\.exe", "b\\.exe"]))
        self.assertEqual(
            result.rule["match"]["Image"],
            {"regex": "^(?=.*(?:a\\.exe))(?=.*(?:b\\.exe))"})

    def test_base64_modifier_rejected(self):
        expect_error(self, self.sigma_with_field(
            "CommandLine|base64offset|contains", "sw1"),
            "unsupported field modifier")

    def test_wide_modifier_rejected(self):
        expect_error(self, self.sigma_with_field(
            "CommandLine|utf16|wide", "x"), "unsupported field modifier")

    def test_null_maps_to_field_exists(self):
        result = convert_or_fail(self.sigma_with_field("ParentImage", None))
        self.assertEqual(result.rule["match"]["ParentImage"],
                         {"regex": ".*"})

    def test_exists_modifier(self):
        result = convert_or_fail(
            self.sigma_with_field("ParentImage|exists", True))
        self.assertEqual(result.rule["match"]["ParentImage"],
                         {"regex": ".*"})

    def test_exists_false_rejected(self):
        expect_error(self, self.sigma_with_field(
            "ParentImage|exists", False), "not expressible")

    def test_value_list_is_implicit_or(self):
        result = convert_or_fail(
            self.sigma_with_field("Image", ["a.exe", "b.exe"]))
        self.assertEqual(result.rule["match"]["Image"],
                         {"regex": "(?i)^(?:a\\.exe|b\\.exe)$"})

    def test_value_list_with_all_requires_all_values(self):
        result = convert_or_fail(
            self.sigma_with_field("CommandLine|contains|all",
                                  ["-enc", " -w "]))
        self.assertEqual(
            result.rule["match"]["CommandLine"],
            {"regex": "(?i)^(?=.*(?:-enc))(?=.*(?: -w ))"})

    def test_scalar_with_all_flag_warns(self):
        result = convert_or_fail(
            self.sigma_with_field("CommandLine|all", "-enc"))
        self.assertTrue(any("|all' on a scalar" in w
                            for w in result.warnings))

    def test_keywords_target_command_line_by_default(self):
        sigma = {"title": "t",
                 "detection": {"selection": {"keywords": ["mimikatz",
                                                          "sekurlsa"]},
                               "condition": "selection"}}
        result = convert_or_fail(sigma)
        self.assertEqual(
            result.rule["match"]["command_line"],
            {"regex": "(?i)(?:mimikatz)|(?:sekurlsa)"})

    def test_keywords_field_override(self):
        sigma = {"title": "t",
                 "detection": {"selection": {"keywords": ["mimikatz"]},
                               "condition": "selection"}}
        result = convert_or_fail(sigma, keyword_field="script_block_text")
        self.assertEqual(result.rule["match"]["script_block_text"],
                         {"regex": "(?i)mimikatz"})


# ---------------------------------------------------------------------------
# Condition grammar
# ---------------------------------------------------------------------------

class ConditionTests(unittest.TestCase):
    def test_and_merges_fields_under_all(self):
        sigma = {"title": "t", "detection": {
            "sel1": {"Image|endswith": "cmd.exe"},
            "sel2": {"CommandLine|contains": "/c"},
            "condition": "sel1 and sel2"}}
        result = convert_or_fail(sigma)
        self.assertEqual(result.rule["condition"], "all")
        self.assertEqual(sorted(result.rule["match"]),
                         ["CommandLine", "Image"])

    def test_or_maps_to_any(self):
        sigma = {"title": "t", "detection": {
            "sel1": {"Image|endswith": "cmd.exe"},
            "sel2": {"EventID": 4688},
            "condition": "sel1 or sel2"}}
        result = convert_or_fail(sigma)
        self.assertEqual(result.rule["condition"], "any")
        self.assertEqual(result.rule["match"]["EventID"], {"eq": 4688})

    def test_not_single_field_becomes_not_regex(self):
        sigma = {"title": "t", "detection": {
            "sel": {"ParentImage|endswith": "explorer.exe"},
            "condition": "not sel"}}
        result = convert_or_fail(sigma)
        self.assertEqual(result.rule["condition"], "all")
        self.assertEqual(result.rule["match"]["ParentImage"],
                         {"not_regex": "(?i)explorer\\.exe$"})
        self.assertTrue(any("M3" in w for w in result.warnings))

    def test_not_of_and_expands_via_de_morgan(self):
        sigma = {"title": "t", "detection": {
            "sel": {"Image": "a.exe", "CommandLine": "x"},
            "condition": "not sel"}}
        result = convert_or_fail(sigma)
        # not (a and b) == (not a) or (not b): two single-field terms -> any
        self.assertEqual(result.rule["condition"], "any")
        self.assertEqual(result.rule["match"],
                         {"Image": {"not_regex": "(?i)^a\\.exe$"},
                          "CommandLine": {"not_regex": "(?i)^x$"}})

    def test_one_of_them(self):
        sigma = {"title": "t", "detection": {
            "sel1": {"Image": "a.exe"},
            "sel2": {"Image": "b.exe"},
            "condition": "1 of them"}}
        result = convert_or_fail(sigma)
        self.assertEqual(result.rule["condition"], "any")
        self.assertEqual(result.rule["match"],
                         {"Image": {"regex": "(?i)^(?:a\\.exe|b\\.exe)$"}})

    def test_one_of_pattern_same_field_merges(self):
        sigma = {"title": "t", "detection": {
            "sel_a": {"CommandLine|contains": "-enc"},
            "sel_b": {"CommandLine|contains": "-w hidden"},
            "condition": "1 of sel_*"}}
        result = convert_or_fail(sigma)
        self.assertEqual(result.rule["condition"], "any")
        self.assertEqual(
            result.rule["match"]["CommandLine"],
            {"regex": "(?i)(?:-enc)|(?:-w hidden)"})

    def test_one_of_pattern_across_fields(self):
        sigma = {"title": "t", "detection": {
            "sel_image": {"Image|endswith": "cmd.exe"},
            "sel_cli": {"CommandLine|contains": "/c"},
            "condition": "1 of sel_*"}}
        result = convert_or_fail(sigma)
        self.assertEqual(result.rule["condition"], "any")
        self.assertEqual(sorted(result.rule["match"]),
                         ["CommandLine", "Image"])

    def test_all_of_pattern(self):
        sigma = {"title": "t", "detection": {
            "sel_a": {"Image|endswith": "cmd.exe"},
            "sel_b": {"CommandLine|contains": "/c"},
            "condition": "all of sel_*"}}
        result = convert_or_fail(sigma)
        self.assertEqual(result.rule["condition"], "all")
        self.assertEqual(sorted(result.rule["match"]),
                         ["CommandLine", "Image"])

    def test_parentheses_or_and_expands_to_all(self):
        # (a or b) and c == (Image: a|b) AND c: the OR branches differ only
        # in Image's value, so they form a complete per-field cross product
        # and convert to ONE flat "all" rule (previously a hard error).
        sigma = {"title": "t", "detection": {
            "a": {"Image": "a.exe"},
            "b": {"Image": "b.exe"},
            "c": {"CommandLine": "x"},
            "condition": "(a or b) and c"}}
        result = convert_or_fail(sigma)
        self.assertEqual(result.rule["condition"], "all")
        self.assertEqual(
            result.rule["match"],
            {"Image": {"regex": "(?i)^(?:a\\.exe|b\\.exe)$"},
             "CommandLine": {"regex": "(?i)^x$"}})
        self.assertTrue(any("cross product" in n for n in result.notes))

    def test_selection_list_of_single_field_maps_or_merges(self):
        sigma = {"title": "t", "detection": {
            "selection": [{"Image": "a.exe"}, {"Image": "b.exe"}],
            "condition": "selection"}}
        result = convert_or_fail(sigma)
        self.assertEqual(result.rule["condition"], "any")
        self.assertEqual(result.rule["match"]["Image"],
                         {"regex": "(?i)^(?:a\\.exe|b\\.exe)$"})

    def test_selection_list_of_multi_field_maps_is_rejected(self):
        sigma = {"title": "t", "detection": {
            "selection": [{"Image": "a.exe", "CommandLine": "x"},
                          {"Image": "b.exe", "CommandLine": "y"}],
            "condition": "selection"}}
        with self.assertRaises(SigmaConvertError) as ctx:
            convert(sigma)
        self.assertIn("multiple fields", str(ctx.exception))

    def test_selection_list_with_and_not_filter_merges_per_field(self):
        # (I=a OR I=b) AND CL!=good expands to two terms that share the
        # CommandLine negation - a complete cross product (1 CL choice), so
        # it converts to "all" with an Image alternation plus the
        # not_regex filter, exactly equivalent to the Sigma condition
        # (previously a hard error).
        sigma = {"title": "t", "detection": {
            "selection": [{"Image": "a.exe"}, {"Image": "b.exe"}],
            "filter": {"CommandLine": "good"},
            "condition": "selection and not filter"}}
        result = convert_or_fail(sigma)
        self.assertEqual(result.rule["condition"], "all")
        self.assertEqual(
            result.rule["match"],
            {"Image": {"regex": "(?i)^(?:a\\.exe|b\\.exe)$"},
             "CommandLine": {"not_regex": "(?i)^good$"}})
        self.assertTrue(any("M3" in w for w in result.warnings))

    def test_two_of_is_rejected(self):
        sigma = {"title": "t", "detection": {
            "sel1": {"Image": "a.exe"},
            "sel2": {"Image": "b.exe"},
            "condition": "2 of them"}}
        expect_error(self, sigma, "'2 of' is not supported")

    def test_unknown_selection_reference(self):
        sigma = {"title": "t", "detection": {
            "selection": {"Image": "a.exe"},
            "condition": "selection and missing_sel"}}
        with self.assertRaises(SigmaConvertError) as ctx:
            convert(sigma)
        self.assertIn("unknown selection 'missing_sel'", str(ctx.exception))

    def test_pattern_matching_no_selection(self):
        sigma = {"title": "t", "detection": {
            "selection": {"Image": "a.exe"},
            "condition": "1 of other_*"}}
        with self.assertRaises(SigmaConvertError) as ctx:
            convert(sigma)
        self.assertIn("matches none of the selections", str(ctx.exception))

    def test_empty_selection_list(self):
        sigma = {"title": "t", "detection": {
            "selection": [], "condition": "selection"}}
        expect_error(self, sigma, "empty list")

    def test_empty_selection_map(self):
        sigma = {"title": "t", "detection": {
            "selection": {}, "condition": "selection"}}
        expect_error(self, sigma, "non-empty mapping")

    def test_unused_selection_warns(self):
        sigma = {"title": "t", "detection": {
            "selection": {"Image": "a.exe"},
            "unused": {"CommandLine": "x"},
            "condition": "selection"}}
        result = convert_or_fail(sigma)
        self.assertTrue(any("not referenced" in w for w in result.warnings))

    def test_negated_selection_is_not_flagged_unused(self):
        sigma = {"title": "t", "detection": {
            "selection": {"Image": "a.exe"},
            "filter": {"ParentImage|endswith": "explorer.exe"},
            "condition": "selection and not filter"}}
        result = convert_or_fail(sigma)
        self.assertFalse(any("filter" in w and "not referenced" in w
                             for w in result.warnings))

    def test_duplicate_condition_terms_are_deduplicated(self):
        sigma = {"title": "t", "detection": {
            "sel": {"Image": "a.exe"},
            "condition": "sel or sel"}}
        result = convert_or_fail(sigma)
        self.assertEqual(result.rule["condition"], "all")

    def test_reserved_selection_name_rejected(self):
        sigma = {"title": "t", "detection": {
            "them": {"Image": "a.exe"}, "condition": "them"}}
        expect_error(self, sigma, "reserved")

    def test_negated_eq_uses_not_regex(self):
        sigma = {"title": "t", "detection": {
            "sel": {"Image": "a.exe"}, "condition": "not sel"}}
        result = convert_or_fail(sigma, match_case=True)
        self.assertEqual(result.rule["match"]["Image"],
                         {"not_regex": "^a\\.exe$"})

    def test_contradictory_eq_rejected(self):
        sigma = {"title": "t", "detection": {
            "selection": {"Image|all": ["a.exe", "b.exe"]},
            "condition": "selection"}}
        with self.assertRaises(SigmaConvertError) as ctx:
            convert(sigma, match_case=True)
        self.assertIn("contradictory equality", str(ctx.exception))

    def test_dnf_explosion_guard(self):
        sigma = {"title": "t", "detection": {
            "a": {"Image": ["1", "2", "3", "4", "5", "6", "7", "8"]},
            "b": {"CommandLine": ["1", "2", "3", "4", "5", "6", "7", "8"]},
            "condition": "a and b"}}
        with self.assertRaises(SigmaConvertError) as ctx:
            convert(sigma, max_terms=16)
        self.assertIn("DNF terms", str(ctx.exception))

    def test_timeframe_is_dropped_with_warning(self):
        sigma = {"title": "t", "detection": {
            "selection": {"Image": "a.exe"},
            "condition": "selection", "timeframe": "15m"}}
        result = convert_or_fail(sigma)
        self.assertTrue(any("timeframe" in w for w in result.warnings))


# ---------------------------------------------------------------------------
# OR fan-out grouped by field: complete per-field cross products under "all"
# ---------------------------------------------------------------------------

class OrGroupingByFieldTests(unittest.TestCase):
    """(A1 AND C) OR (A2 AND C) == (A1 OR A2) AND C.

    A DNF whose branches form a complete per-field cross product converts
    to ONE flat "all" rule: each OR'd field contributes a single match
    entry whose regex alternates the branch predicates with per-alternative
    anchoring; fields with one choice pass through unchanged. Anything else
    (different field sets, partial cross products, per-field mixes
    std::regex cannot express) fails loudly - never a weaker rule.

    Anchoring correctness is additionally verified by compiling the emitted
    regexes with Python's re and matching representative strings. The
    engine uses std::regex ECMAScript; for the constructs the converter
    emits (literals, '(?i)', '^'/'$', alternation, non-capturing groups,
    lookaheads) the two dialects agree, so re is a faithful oracle here.
    """

    def test_value_list_endswith_and_contains_in_one_selection(self):
        # The headline case: implicit OR of |endswith values on Image ANDed
        # with CommandLine|contains inside ONE selection map.
        sigma = {"title": "t", "detection": {
            "selection": {"Image|endswith": ["\\sc.exe", "\\psexec.exe"],
                          "CommandLine|contains": "create"},
            "condition": "selection"}}
        result = convert_or_fail(sigma)
        self.assertEqual(result.rule["condition"], "all")
        self.assertEqual(
            result.rule["match"],
            {"Image": {"regex": "(?i)(?:\\\\sc\\.exe$)|(?:\\\\psexec\\.exe$)"},
             "CommandLine": {"regex": "(?i)create"}})
        self.assertTrue(any("cross product" in n for n in result.notes))

    def test_or_field_selection_anded_with_plain_selection(self):
        # sel_a carries the OR'd field, sel_b is plain - same cross product
        # as the single-selection case, reached via 'sel_a and sel_b'.
        sigma = {"title": "t", "detection": {
            "sel_a": {"Image|endswith": ["\\sc.exe", "\\wmic.exe"]},
            "sel_b": {"CommandLine|contains": "create"},
            "condition": "sel_a and sel_b"}}
        result = convert_or_fail(sigma)
        self.assertEqual(result.rule["condition"], "all")
        self.assertEqual(
            result.rule["match"]["Image"],
            {"regex": "(?i)(?:\\\\sc\\.exe$)|(?:\\\\wmic\\.exe$)"})
        self.assertEqual(result.rule["match"]["CommandLine"],
                         {"regex": "(?i)create"})

    def test_value_lists_on_both_fields_form_full_cross_product(self):
        # 2 x 2 = 4 DNF branches, all combinations occur -> both fields
        # merge into one alternation entry each under "all".
        sigma = {"title": "t", "detection": {
            "selection": {"Image": ["a.exe", "b.exe"],
                          "CommandLine": ["x", "y"]},
            "condition": "selection"}}
        result = convert_or_fail(sigma)
        self.assertEqual(result.rule["condition"], "all")
        self.assertEqual(
            result.rule["match"],
            {"Image": {"regex": "(?i)^(?:a\\.exe|b\\.exe)$"},
             "CommandLine": {"regex": "(?i)^(?:x|y)$"}})

    def test_same_field_contains_and_endswith_merge_per_alternative(self):
        # Operator mix on ONE field across OR branches: contains stays
        # unanchored, endswith keeps its '$' - each alternative anchored
        # separately inside the alternation, verified against Python re.
        sigma = {"title": "t", "detection": {
            "selection": [{"Image|contains": "svc"},
                          {"Image|endswith": "\\wmic.exe"}],
            "filter": {"CommandLine|contains": "create"},
            "condition": "selection and filter"}}
        result = convert_or_fail(sigma)
        self.assertEqual(result.rule["condition"], "all")
        self.assertEqual(
            result.rule["match"]["Image"],
            {"regex": "(?i)(?:svc)|(?:\\\\wmic\\.exe$)"})
        self.assertEqual(result.rule["match"]["CommandLine"],
                         {"regex": "(?i)create"})
        pattern = result.rule["match"]["Image"]["regex"]
        for value in ("C:\\tools\\svcmon.exe", "C:\\Windows\\wmic.exe",
                      "SVCCTRL host"):
            self.assertIsNotNone(re.search(pattern, value), value)
        for value in ("C:\\Windows\\notepad.exe", "C:\\tools\\wmic.exe.bak",
                      "xwmic.exe"):
            self.assertIsNone(re.search(pattern, value), value)

    def test_same_field_equality_and_endswith_merge_via_zero_width(self):
        # Plain equality (case-insensitive) in one branch, |endswith in the
        # other: the fallback merge emits '^'-anchored zero-width branches,
        # so the equality alternative matches the WHOLE value only.
        sigma = {"title": "t", "detection": {
            "selection": [{"Image": "a.exe"},
                          {"Image|endswith": "\\rundll32.exe"}],
            "filter": {"CommandLine": "x"},
            "condition": "selection and filter"}}
        result = convert_or_fail(sigma)
        self.assertEqual(result.rule["condition"], "all")
        self.assertEqual(
            result.rule["match"]["Image"],
            {"regex": "(?i)(?:^(?=a\\.exe$))"
                      "|(?:^(?=.*(?:\\\\rundll32\\.exe$)))"})
        pattern = result.rule["match"]["Image"]["regex"]
        for value in ("a.exe", "A.EXE", "C:\\sys\\rundll32.exe"):
            self.assertIsNotNone(re.search(pattern, value), value)
        for value in ("xa.exe", "a.exe.bak", "rundll32.exe"):
            self.assertIsNone(re.search(pattern, value), value)

    def test_case_sensitive_re_mixed_with_values_on_one_field_rejected(self):
        # Per-alternative anchoring cannot fix a case-flag mix: |re is
        # case-sensitive, plain values are not, and one std::regex pattern
        # carries only one leading "(?i)".
        sigma = {"title": "t", "detection": {
            "selection": [{"Image|re": "a\\.exe$", "CommandLine": "x"},
                          {"Image": "b.exe", "CommandLine": "x"}],
            "condition": "selection"}}
        with self.assertRaises(SigmaConvertError) as ctx:
            convert(sigma)
        self.assertIn("case-insensitive and case-sensitive",
                      str(ctx.exception))
        self.assertIn("Image", str(ctx.exception))

    def test_partial_cross_product_is_rejected(self):
        # Only 2 of the 4 per-field combinations occur; per-field merging
        # would also match (a.exe AND y) - must stay a loud error.
        sigma = {"title": "t", "detection": {
            "a": {"Image": "a.exe", "CommandLine": "x"},
            "b": {"Image": "b.exe", "CommandLine": "y"},
            "condition": "a or b"}}
        with self.assertRaises(SigmaConvertError) as ctx:
            convert(sigma)
        self.assertIn("multiple fields", str(ctx.exception))
        self.assertIn("partial per-field cross product", str(ctx.exception))
        self.assertIn("Image", str(ctx.exception))

    def test_or_branches_with_different_field_sets_rejected(self):
        sigma = {"title": "t", "detection": {
            "a": {"Image": "a.exe", "CommandLine": "x"},
            "b": {"Image": "b.exe"},
            "condition": "a or b"}}
        with self.assertRaises(SigmaConvertError) as ctx:
            convert(sigma)
        self.assertIn("different field sets", str(ctx.exception))

    def test_not_of_or_group_on_one_field_de_morgan(self):
        # not (A or B) == not A and not B: one conjunction term; the two
        # not_regex entries on one field merge into a single alternation.
        sigma = {"title": "t", "detection": {
            "a": {"Image|contains": "tmp"},
            "b": {"Image|contains": "temp"},
            "condition": "not (a or b)"}}
        result = convert_or_fail(sigma)
        self.assertEqual(result.rule["condition"], "all")
        self.assertEqual(result.rule["match"]["Image"],
                         {"not_regex": "(?i)(?:tmp)|(?:temp)"})
        self.assertTrue(any("M3" in w for w in result.warnings))


# ---------------------------------------------------------------------------
# Metadata: level, action, ids, tags, comments
# ---------------------------------------------------------------------------

class MetadataTests(unittest.TestCase):
    def test_level_mapping(self):
        for level, severity in [("informational", "low"), ("low", "low"),
                                ("medium", "medium"), ("high", "high"),
                                ("critical", "critical")]:
            sigma = base_sigma(level=level)
            result = convert_or_fail(sigma)
            self.assertEqual(result.rule["severity"], severity)

    def test_missing_level_defaults_to_medium(self):
        sigma = base_sigma()
        del sigma["level"]
        self.assertEqual(convert_or_fail(sigma).rule["severity"], "medium")

    def test_unknown_level_rejected(self):
        expect_error(self, base_sigma(level="catastrophic"),
                     "unknown Sigma level")

    def test_custom_severity_map(self):
        result = convert_or_fail(base_sigma(level="medium"),
                                 severity_map={"medium": "high"})
        self.assertEqual(result.rule["severity"], "high")

    def test_invalid_severity_map_value(self):
        with self.assertRaises(SigmaConvertError):
            convert(base_sigma(), severity_map={"low": "extreme"})

    def test_default_id_is_deterministic_sig_hash(self):
        first = convert_or_fail(base_sigma())
        second = convert_or_fail(base_sigma())
        self.assertEqual(first.rule["id"], second.rule["id"])
        self.assertTrue(first.rule["id"].startswith("SIG-"))
        self.assertEqual(len(first.rule["id"]), len("SIG-") + 8)
        # Derived from the Sigma uuid's leading hex digits.
        self.assertTrue(first.rule["id"].startswith("SIG-11111111"))

    def test_default_id_uses_content_hash_without_uuid(self):
        sigma = base_sigma()
        del sigma["id"]
        first = convert_or_fail(sigma)
        second = convert_or_fail(sigma)
        self.assertEqual(first.rule["id"], second.rule["id"])
        self.assertTrue(first.rule["id"].startswith("SIG-"))
        # Not the uuid-derived prefix (there is no uuid any more).
        self.assertNotEqual(first.rule["id"], "SIG-11111111")

    def test_id_start_allocates_sf_ids(self):
        result = convert_or_fail(base_sigma(), id_start=100)
        self.assertEqual(result.rule["id"], "SF-100")
        # The bad_id lint note only applies to the SIG- default policy.
        self.assertFalse(any("bad_id" in n for n in result.notes))

    def test_id_start_skips_existing(self):
        result = convert_or_fail(base_sigma(), id_start=100,
                                 existing_ids={"SF-100", "SF-101"})
        self.assertEqual(result.rule["id"], "SF-102")

    def test_id_start_exhaustion(self):
        existing = {"SF-%03d" % n for n in range(100, 1000)}
        with self.assertRaises(SigmaConvertError) as ctx:
            convert(base_sigma(), id_start=100, existing_ids=existing)
        self.assertIn("exhausted", str(ctx.exception))

    def test_explicit_id(self):
        result = convert_or_fail(base_sigma(), rule_id="SF-900")
        self.assertEqual(result.rule["id"], "SF-900")

    def test_explicit_id_collision(self):
        with self.assertRaises(SigmaConvertError) as ctx:
            convert(base_sigma(), rule_id="SF-900", existing_ids={"SF-900"})
        self.assertIn("already exists", str(ctx.exception))

    def test_technique_tags_preserve_subtechniques(self):
        sigma = base_sigma(tags=["attack.t1059.001", "attack.t1059",
                                 "attack.T1218.011"])
        result = convert_or_fail(sigma)
        self.assertEqual(result.rule["mitre_attack"],
                         ["T1059.001", "T1059", "T1218.011"])

    def test_tactic_tags_map_to_names(self):
        sigma = base_sigma(tags=["attack.execution", "attack.defense_evasion"])
        result = convert_or_fail(sigma)
        self.assertEqual(result.rule["mitre_tactic"],
                         ["Execution", "Defense Evasion"])

    def test_unknown_attack_tag_warns_and_other_tags_dropped(self):
        sigma = base_sigma(tags=["attack.execution", "attack.frehtgn",
                                 "carbanak-fre", "gotag"])
        result = convert_or_fail(sigma)
        self.assertEqual(result.rule["mitre_tactic"], ["Execution"])
        self.assertTrue(any("attack.frehtgn" in w for w in result.warnings))
        self.assertTrue(any("2 non-ATT&CK tag(s)" in w
                            for w in result.warnings))

    def test_missing_tactics_noted(self):
        result = convert_or_fail(base_sigma())
        self.assertNotIn("mitre_tactic", result.rule)
        self.assertTrue(any("mitre_tactic" in n for n in result.notes))

    def test_comments_include_title_description_and_logsource(self):
        sigma = base_sigma(description="Hunts encoded PowerShell.",
                           falsepositives=["Admin scripts"],
                           references=["https://example.com/a"])
        result = convert_or_fail(sigma)
        comments = result.rule["comments"]
        self.assertIn("Imported from Sigma rule "
                      "11111111-2222-3333-4444-555555555555: Test rule.",
                      comments)
        self.assertIn("Hunts encoded PowerShell.", comments)
        self.assertIn("product=windows", comments)
        self.assertIn("Admin scripts", comments)
        self.assertIn("https://example.com/a", comments)

    def test_action_default_and_override(self):
        self.assertEqual(convert_or_fail(base_sigma()).rule["action"],
                         "alert")
        self.assertEqual(convert_or_fail(base_sigma(), action="log")
                         .rule["action"], "log")

    def test_invalid_action_rejected(self):
        with self.assertRaises(SigmaConvertError):
            convert(base_sigma(), action="block")


# ---------------------------------------------------------------------------
# validate_edr_rule (loader-replica schema self-check)
# ---------------------------------------------------------------------------

class ValidateTests(unittest.TestCase):
    def valid_rule(self):
        return {
            "id": "SF-999",
            "severity": "high",
            "action": "alert",
            "condition": "all",
            "match": {"command_line": {"regex": "(?i)^x$"}},
        }

    def test_valid_rule_has_no_errors(self):
        self.assertEqual(validate(self.valid_rule()), [])

    def test_missing_id(self):
        rule = self.valid_rule()
        del rule["id"]
        errors = validate(rule)
        self.assertTrue(any("id is required" in e for e in errors))

    def test_duplicate_id_against_existing(self):
        errors = validate(self.valid_rule(), existing_ids={"SF-999"})
        self.assertTrue(any("already exists" in e for e in errors))

    def test_bad_severity(self):
        rule = self.valid_rule()
        rule["severity"] = "extreme"
        self.assertTrue(any("severity" in e for e in validate(rule)))

    def test_block_action_rejected(self):
        rule = self.valid_rule()
        rule["action"] = "block"
        self.assertTrue(any("'block'" in e for e in validate(rule)))

    def test_empty_match(self):
        rule = self.valid_rule()
        rule["match"] = {}
        self.assertTrue(any("'match'" in e for e in validate(rule)))

    def test_empty_predicate(self):
        rule = self.valid_rule()
        rule["match"] = {"command_line": {}}
        self.assertTrue(any("no predicate operator" in e
                            for e in validate(rule)))

    def test_empty_contains(self):
        rule = self.valid_rule()
        rule["match"] = {"command_line": {"contains": ""}}
        self.assertTrue(any("'contains'" in e for e in validate(rule)))

    def test_bad_eq_type(self):
        rule = self.valid_rule()
        rule["match"] = {"command_line": {"eq": [1]}}
        self.assertTrue(any("'eq'" in e for e in validate(rule)))

    def test_uncompilable_regex(self):
        rule = self.valid_rule()
        rule["match"] = {"command_line": {"regex": "(?i)^x$)"}}
        self.assertTrue(any("does not compile" in e for e in validate(rule)))

    def test_lookbehind_rejected_as_std_regex_incompatible(self):
        rule = self.valid_rule()
        rule["match"] = {"command_line": {"regex": "(?<=a)b"}}
        self.assertTrue(any("lookbehind" in e for e in validate(rule)))

    def test_possessive_quantifier_rejected(self):
        rule = self.valid_rule()
        rule["match"] = {"command_line": {"regex": "a*+b"}}
        self.assertTrue(any("possessive" in e for e in validate(rule)))

    def test_escaped_possessive_lookalike_is_allowed(self):
        rule = self.valid_rule()
        rule["match"] = {"command_line": {"regex": "\\*+b"}}
        self.assertEqual(validate(rule), [])

    def test_mitre_attack_must_be_array_of_strings(self):
        rule = self.valid_rule()
        rule["mitre_attack"] = "T1059"
        self.assertTrue(any("array" in e for e in validate(rule)))
        rule["mitre_attack"] = ["T1059", ""]
        self.assertTrue(any("non-empty strings" in e for e in validate(rule)))


# ---------------------------------------------------------------------------
# Round-trip sanity: converted rules pass the loader-replica validation
# ---------------------------------------------------------------------------

class RoundTripTests(unittest.TestCase):
    SAMPLES = [
        {"title": "enc ps", "id": "0b8165de-7726-42d1-8ca7-586bdace1cd6",
         "logsource": {"product": "windows", "service": "process_creation"},
         "detection": {"sel_img": {"Image|endswith": "\\powershell.exe"},
                       "sel_cli": {"CommandLine|contains": "-enc"},
                       "condition": "all of sel_*"},
         "tags": ["attack.t1059.001", "attack.execution"], "level": "high"},
        {"title": "rundll parent", "id": "ac79f139-6a26-4d1d-ae8d-51c92dd49b7f",
         "detection": {"sel": {"Image|endswith": "\\rundll32.exe"},
                       "filter": {"ParentImage|endswith": "\\explorer.exe"},
                       "condition": "sel and not filter"},
         "level": "medium"},
        {"title": "ports", "id": "5a5b7a2b-10b8-4b5a-a086-cdcb4d1d7e33",
         "detection": {"selection": {"DstPort": [4444, 6666, 1337]},
                       "condition": "selection"}},
        {"title": "keywords", "id": "94a21c9e-3a19-4cd1-9bb2-51e1be7a5b1c",
         "detection": {"selection": {"keywords": ["mimikatz", "lsass"]},
                       "condition": "selection"}, "level": "critical"},
        {"title": "or of fields", "id": "c24f0b3a-27b5-4d26-ae1b-84a9d3e2b9a1",
         "detection": {"sel1": {"Image": "a.exe"}, "sel2": {"Image": "b.exe"},
                       "sel3": {"CommandLine": "evil"},
                       "condition": "1 of them"}},
        {"title": "no parent", "id": "7f4a12e0-5b7b-4b1a-9f9e-2b6b1c0d5e44",
         "detection": {"selection": {"ParentImage": None},
                       "condition": "selection"}},
    ]

    def test_all_samples_validate_and_are_deterministic(self):
        for index, sigma in enumerate(self.SAMPLES):
            with self.subTest(sample=index):
                first = convert_or_fail(sigma, id_start=500 + index)
                second = convert_or_fail(sigma, id_start=500 + index)
                self.assertEqual(first.rule, second.rule)
                self.assertEqual(validate(first.rule, existing_ids=set()), [])

    def test_keys_are_ordered_deterministically(self):
        rule = convert_or_fail(self.SAMPLES[0], id_start=1).rule
        self.assertEqual(list(rule.keys()),
                         ["id", "severity", "action", "condition",
                          "comments", "mitre_attack", "mitre_tactic",
                          "match"])


# ---------------------------------------------------------------------------
# YAML: mini parser always; PyYAML end-to-end when installed
# ---------------------------------------------------------------------------

MINI_YAML_DOC = """
# A Sigma rule with the usual shaping.
title: Suspicious Encoded PowerShell
id: 0b8165de-7726-42d1-8ca7-586bdace1cd6
status: stable
description: |
  This block scalar is unsupported by the mini parser.
logsource:
    product: windows
    service: process_creation
detection:
    selection_img:
        Image|endswith: '\\powershell.exe'
    selection_cli:
        CommandLine|contains:
            - '-enc'
            - ' -w hidden'
    condition: selection_img and selection_cli
falsepositives:
    - Legitimate admin scripts
tags:
    - attack.t1059.001
    - attack.execution
level: high
"""


class MiniYamlTests(unittest.TestCase):
    def parse(self, text):
        return sigma_to_edr.parse_mini_yaml(text)

    def test_basic_mapping_scalars_and_comments(self):
        doc = self.parse("title: My rule  # trailing comment\n"
                         "level: high\n"
                         "count: 42\n"
                         "ratio: 1.5\n"
                         "nothing: null\n"
                         "flag: true\n")
        self.assertEqual(doc, {"title": "My rule", "level": "high",
                               "count": 42, "ratio": 1.5, "nothing": None,
                               "flag": True})

    def test_quoted_strings_preserve_backslashes(self):
        doc = self.parse("a: 'C:\\Windows\\System32\\cmd.exe'\n"
                         'b: "C:\\\\Temp\\\\x"\n'
                         "c: C:\\Program Files\\x\n")
        self.assertEqual(doc["a"], "C:\\Windows\\System32\\cmd.exe")
        self.assertEqual(doc["b"], "C:\\Temp\\x")
        self.assertEqual(doc["c"], "C:\\Program Files\\x")

    def test_nested_map_and_block_sequence(self):
        doc = self.parse("detection:\n"
                         "  selection:\n"
                         "    Image: 'x.exe'\n"
                         "    CommandLine|contains:\n"
                         "      - a\n"
                         "      - b\n"
                         "tags:\n"
                         "- attack.t1059\n")
        self.assertEqual(doc["detection"]["selection"]["Image"], "x.exe")
        self.assertEqual(doc["detection"]["selection"]["CommandLine|contains"],
                         ["a", "b"])
        self.assertEqual(doc["tags"], ["attack.t1059"])

    def test_sequence_at_parent_indent(self):
        doc = self.parse("tags:\n- a\n- b\nlevel: high\n")
        self.assertEqual(doc, {"tags": ["a", "b"], "level": "high"})

    def test_list_of_maps(self):
        doc = self.parse("selection:\n"
                         "  - Image: 'a.exe'\n"
                         "    CommandLine: 'x'\n"
                         "  - Image: 'b.exe'\n")
        self.assertEqual(doc["selection"],
                         [{"Image": "a.exe", "CommandLine": "x"},
                          {"Image": "b.exe"}])

    def test_flow_sequence_and_map(self):
        doc = self.parse("a: [one, 'two, three', 3]\n"
                         "b: {k1: v1, k2: 'v 2'}\n"
                         "c: []\n")
        self.assertEqual(doc["a"], ["one", "two, three", 3])
        self.assertEqual(doc["b"], {"k1": "v1", "k2": "v 2"})
        self.assertEqual(doc["c"], [])

    def test_document_marker_and_blank_lines(self):
        doc = self.parse("---\ntitle: t\n\nlevel: low\n")
        self.assertEqual(doc, {"title": "t", "level": "low"})

    def test_block_scalar_rejected_with_pyyaml_hint(self):
        with self.assertRaises(SigmaConvertError) as ctx:
            self.parse("description: |\n  text\n")
        self.assertIn("pip install pyyaml", str(ctx.exception))

    def test_tab_indentation_rejected(self):
        with self.assertRaises(SigmaConvertError) as ctx:
            self.parse("a:\n\tb: 1\n")
        self.assertIn("tabs", str(ctx.exception))

    def test_multi_document_rejected(self):
        with self.assertRaises(SigmaConvertError) as ctx:
            self.parse("title: a\n---\ntitle: b\n")
        self.assertIn("multi-document", str(ctx.exception))

    def test_anchors_rejected(self):
        with self.assertRaises(SigmaConvertError):
            self.parse("a: &anchor value\n")


@unittest.skipUnless(HAS_PYYAML, "PyYAML not installed")
class PyYamlEndToEndTests(unittest.TestCase):
    def test_yaml_document_converts(self):
        sigma = sigma_to_edr.parse_sigma_yaml(MINI_YAML_DOC)
        self.assertEqual(sigma["title"], "Suspicious Encoded PowerShell")
        result = convert_or_fail(sigma, id_start=10)
        self.assertEqual(validate(result.rule, existing_ids=set()), [])


# ---------------------------------------------------------------------------
# CLI integration (uses the built-in mini parser; no PyYAML required)
# ---------------------------------------------------------------------------

CLI_SIGMA = """\
title: Suspicious rundll32 launcher
id: 3f12b0fd-4a2b-4c7e-9d71-1f0f9f2c3b11
logsource:
    product: windows
    service: process_creation
detection:
    selection:
        Image|endswith: '\\rundll32.exe'
        CommandLine|contains: 'javascript'
    condition: selection
tags:
    - attack.t1218.011
level: high
"""


class CliTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="sigma_to_edr_tests_")
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.input = self.root / "rule.yml"
        self.input.write_text(CLI_SIGMA, encoding="utf-8")

    def run_cli(self, *extra):
        return subprocess.run(
            [sys.executable, str(SCRIPT_PATH), str(self.input)] + list(extra),
            cwd=str(REPO_ROOT), capture_output=True, encoding="utf-8",
            errors="replace", timeout=60)

    def test_stdout_json_and_stderr_report(self):
        proc = self.run_cli("--id-start", "20")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        rule = json.loads(proc.stdout)
        self.assertEqual(rule["id"], "SF-020")
        self.assertEqual(rule["condition"], "all")
        self.assertIn("conversion ok: SF-020", proc.stderr)
        self.assertEqual(validate(rule, existing_ids=set()), [])

    def test_out_standalone_and_merge_array(self):
        out = self.root / "standalone.json"
        proc = self.run_cli("--id-start", "1", "--out", str(out))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stdout, "")
        document = json.loads(out.read_text(encoding="utf-8"))
        self.assertIn("rules", document)
        self.assertEqual(len(document["rules"]), 1)
        self.assertIn("Imported from Sigma", document["comment"])

        out2 = self.root / "merge.json"
        proc = self.run_cli("--id-start", "2", "--out", str(out2),
                            "--out-mode", "merge-array")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        merge_document = json.loads(out2.read_text(encoding="utf-8"))
        self.assertIsInstance(merge_document, list)
        expected = json.loads(out.read_text(encoding="utf-8"))["rules"][0]
        expected["id"] = "SF-002"
        self.assertEqual(merge_document, [expected])

    def test_existing_collision_is_skipped(self):
        existing = self.root / "existing.json"
        existing.write_text(json.dumps(
            {"rules": [{"id": "SF-001"}]}), encoding="utf-8")
        proc = self.run_cli("--id-start", "1", "--existing",
                            str(existing))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(json.loads(proc.stdout)["id"], "SF-002")

    def test_bad_sigma_exits_1_with_actionable_message(self):
        bad = self.root / "bad.yml"
        bad.write_text("title: broken\n"
                       "detection:\n"
                       "  selection:\n"
                       "    CommandLine|base64: x\n"
                       "  condition: selection\n", encoding="utf-8")
        proc = subprocess.run(
            [sys.executable, str(SCRIPT_PATH), str(bad)],
            cwd=str(REPO_ROOT), capture_output=True, encoding="utf-8",
            errors="replace", timeout=60)
        self.assertEqual(proc.returncode, 1)
        self.assertIn("unsupported field modifier", proc.stderr)
        self.assertIn("base64", proc.stderr)

    def test_unsupported_condition_exits_1(self):
        # A partial cross product: only 2 of the 4 Image x CommandLine
        # combinations occur, so per-field merging would broaden the rule -
        # the converter must fail loudly. (The former "(a or b) and c"
        # single-field-OR shape now converts successfully under "all".)
        bad = self.root / "complex.yml"
        bad.write_text("title: complex\n"
                       "detection:\n"
                       "  a: {Image: a.exe, CommandLine: x}\n"
                       "  b: {Image: b.exe, CommandLine: y}\n"
                       "  condition: a or b\n", encoding="utf-8")
        proc = subprocess.run(
            [sys.executable, str(SCRIPT_PATH), str(bad)],
            cwd=str(REPO_ROOT), capture_output=True, encoding="utf-8",
            errors="replace", timeout=60)
        self.assertEqual(proc.returncode, 1)
        self.assertIn("multiple fields", proc.stderr)

    def test_missing_input_file_exits_1(self):
        proc = subprocess.run(
            [sys.executable, str(SCRIPT_PATH),
             str(self.root / "nope.yml")],
            cwd=str(REPO_ROOT), capture_output=True, encoding="utf-8",
            errors="replace", timeout=60)
        self.assertEqual(proc.returncode, 1)
        self.assertIn("cannot read input", proc.stderr)

    def test_enable_flag_reports_noop(self):
        proc = self.run_cli("--id-start", "3", "--enable")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("--enable is a no-op", proc.stderr)

    def test_help_documents_subset(self):
        proc = subprocess.run(
            [sys.executable, str(SCRIPT_PATH), "--help"],
            cwd=str(REPO_ROOT), capture_output=True, encoding="utf-8",
            errors="replace", timeout=60)
        self.assertEqual(proc.returncode, 0)
        for needle in ("contains", "1 of", "all of", "--id-start",
                       "--keyword-field", "wildcard"):
            self.assertIn(needle, proc.stdout + proc.stderr)


if __name__ == "__main__":
    unittest.main(verbosity=2)
