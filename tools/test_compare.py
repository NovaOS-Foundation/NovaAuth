#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Counterexamples for the differential comparison, without execution of guest code."""
import copy
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import compare


class Evidence(unittest.TestCase):
    def setUp(self):
        self.left = dict(records={"host": dict(flags=["-O"], passed=["one", "one"])},
                         distinct_products={"file": "a"}, headers={"kernel": "aarch64"})
        self.right = copy.deepcopy(self.left)

    def test_equal(self):
        self.assertEqual(compare.compare(self.left, self.right)["files"], 1)

    def test_same_count_different_file(self):
        self.right["distinct_products"] = {"other": "a"}
        self.assertRaises(ValueError, compare.compare, self.left, self.right)

    def test_changed_hash(self):
        self.right["distinct_products"]["file"] = "b"
        self.assertRaises(ValueError, compare.compare, self.left, self.right)

    def test_changed_flags(self):
        self.right["records"]["host"]["flags"] = []
        self.assertRaises(ValueError, compare.compare, self.left, self.right)

    def test_dropped_repeat(self):
        self.right["records"]["host"]["passed"].pop()
        self.assertRaises(ValueError, compare.compare, self.left, self.right)

    def test_changed_isa(self):
        self.right["headers"]["kernel"] = "x86_64"
        self.assertRaises(ValueError, compare.compare, self.left, self.right)


if __name__ == "__main__":
    unittest.main()
