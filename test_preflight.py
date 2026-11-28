import unittest

from app.preflight import IssueBag, analyse_csv, compare_schemas


class PreflightTests(unittest.TestCase):
    def test_valid_csv_passes(self):
        result = analyse_csv(b"id,email\n1,a@example.com\n2,b@example.com\n")
        self.assertEqual(result["verdict"], "pass")
        self.assertEqual(result["summary"]["rows"], 2)
        self.assertEqual(result["summary"]["columns"], 2)

    def test_ragged_row_fails(self):
        result = analyse_csv(b"id,email\n1,a@example.com\n2\n")
        self.assertEqual(result["verdict"], "fail")
        self.assertIn("ragged_row", [item["code"] for item in result["issues"]])

    def test_schema_checks(self):
        schema = {
            "columns": {
                "id": {"type": "integer", "required": True, "unique": True},
                "email": {"type": "email", "required": True},
            },
            "strict": True,
        }
        result = analyse_csv(b"id,email\n1,a@example.com\n1,bad\n", schema=schema)
        codes = [item["code"] for item in result["issues"]]
        self.assertIn("duplicate_value", codes)
        self.assertIn("invalid_type", codes)
        self.assertEqual(result["verdict"], "fail")

    def test_formula_injection_warning(self):
        result = analyse_csv(b"name,formula\nA,=HYPERLINK(\"x\")\n")
        codes = [item["code"] for item in result["issues"]]
        self.assertIn("formula_injection_risk", codes)
        self.assertEqual(result["verdict"], "warn")

    def test_schema_compare(self):
        result = compare_schemas(
            {"user_id": "integer", "email": "email"},
            {"userId": "string", "email": "email", "phone": "string"},
        )
        self.assertIn({"source": "user_id", "target": "userId", "normalized": "user_id"}, result["renamed"])
        self.assertEqual(result["extra_in_target"], ["phone"])
        self.assertEqual(len(result["type_conflicts"]), 1)

    def test_negative_formula_injection_warning(self):
        result = analyse_csv(b"value\n-2+3+cmd|' /C calc'!A0\n")
        codes = [item["code"] for item in result["issues"]]
        self.assertIn("formula_injection_risk", codes)

    def test_negative_number_is_not_formula(self):
        result = analyse_csv(b"value\n-42.5\n")
        codes = [item["code"] for item in result["issues"]]
        self.assertNotIn("formula_injection_risk", codes)

    def test_blank_row_fails_required_schema(self):
        result = analyse_csv(b"id\n\n", schema={"columns": {"id": {"required": True}}})
        codes = [item["code"] for item in result["issues"]]
        self.assertIn("blank_row", codes)
        self.assertEqual(result["verdict"], "fail")

    def test_max_rows_counts_data_rows(self):
        result = analyse_csv(b"id\n1\n2\n", max_rows=1)
        self.assertEqual(result["summary"]["rows"], 1)
        self.assertTrue(result["summary"]["truncated"])

    def test_top_level_required_is_not_a_column_setting(self):
        result = analyse_csv(b"id,name\n1,A\n", schema={"required": ["email"]})
        codes = [item["code"] for item in result["issues"]]
        self.assertIn("missing_required_column", codes)

    def test_string_false_required_is_false(self):
        result = analyse_csv(b"id\n\n", schema={"columns": {"id": {"required": "false"}}})
        codes = [item["code"] for item in result["issues"]]
        self.assertNotIn("missing_required_value", codes)

    def test_issue_cap_retains_errors(self):
        header = "name," + ",".join(f"c{index}" for index in range(60))
        row = "A," + ",".join("=cmd" for _ in range(60))
        result = analyse_csv((header + "\n" + row + "\n8\n").encode())
        codes = [item["code"] for item in result["issues"]]
        self.assertLessEqual(len(result["issues"]), 50)
        self.assertGreater(result["issue_count"], 50)
        self.assertIn("ragged_row", codes)
        self.assertIn("formula_injection_risk", result["counts_by_code"])

    def test_malformed_quoted_csv_raises(self):
        with self.assertRaises(ValueError):
            analyse_csv(b"id,name\n1,\"unterminated\n")

    def test_too_many_columns_raises(self):
        payload = ("," .join(f"c{index}" for index in range(1001)) + "\n").encode()
        with self.assertRaises(ValueError):
            analyse_csv(payload)

    def test_invalid_required_shape_raises(self):
        with self.assertRaises(ValueError):
            analyse_csv(b"id\n1\n", schema={"required": 5})

    def test_required_string_is_not_iterated_as_characters(self):
        with self.assertRaises(ValueError):
            analyse_csv(b"id\n1\n", schema={"required": "email"})

    def test_normalized_schema_collision_raises(self):
        with self.assertRaises(ValueError):
            analyse_csv(b"id\n1\n", schema={"columns": {"user_id": "integer", "userId": "integer"}})

    def test_strict_reports_unknown_header_once(self):
        result = analyse_csv(b"id,extra\n1,A\n", schema={"columns": {"id": "integer"}, "strict": True})
        self.assertEqual(result["counts_by_code"].get("unexpected_column"), 1)

    def test_short_row_reports_missing_required_value(self):
        schema = {"columns": {"id": {"type": "integer", "required": True}, "email": {"required": True}}}
        result = analyse_csv(b"id,email\n1\n", schema=schema)
        codes = [item["code"] for item in result["issues"]]
        self.assertIn("missing_required_value", codes)

    def test_strict_integer_rejects_underscores(self):
        result = analyse_csv(b"id\n1_000\n", schema={"columns": {"id": "integer"}})
        codes = [item["code"] for item in result["issues"]]
        self.assertIn("invalid_type", codes)

    def test_pii_regex_ignores_company(self):
        result = analyse_csv(b"company\nAcme\n")
        self.assertNotIn("pii_like_column", result["counts_by_code"])

    def test_compare_rejects_normalized_collisions(self):
        with self.assertRaises(ValueError):
            compare_schemas({"user_id": "integer", "userId": "integer"}, {"email": "email"})

    def test_distinct_issue_cap_preserves_high_severity(self):
        bag = IssueBag()
        for index in range(30):
            bag.add(f"warning_{index}", "warning", "warning")
        bag.add("critical", "error", "critical")
        codes = [item["code"] for item in bag.items]
        self.assertLessEqual(len(codes), 50)
        self.assertIn("critical", codes)
        self.assertEqual(bag.counts_by_code["warning_0"], 1)
        self.assertEqual(bag.counts_by_code["critical"], 1)

    def test_multiple_examples_per_code_are_kept(self):
        bag = IssueBag()
        for index in range(5):
            bag.add("invalid_type", "error", "bad", line=index)
        self.assertEqual(bag.counts_by_code["invalid_type"], 5)
        self.assertEqual(len(bag.items), 3)

    def test_header_only_csv_warns(self):
        result = analyse_csv(b"id,name\n")
        self.assertEqual(result["verdict"], "warn")
        self.assertEqual(result["counts_by_code"].get("no_data_rows"), 1)

    def test_invalid_header_fails(self):
        result = analyse_csv(b"!!!,id\n1,2\n")
        codes = [item["code"] for item in result["issues"]]
        self.assertIn("invalid_header", codes)

    def test_invalid_schema_type_raises(self):
        with self.assertRaises(ValueError):
            analyse_csv(b"id\n1\n", schema={"columns": {"id": "not_a_type"}})

    def test_invalid_delimiter_raises(self):
        with self.assertRaises(ValueError):
            analyse_csv(b"id\n1\n", delimiter="\n")

    def test_invalid_strict_value_raises(self):
        with self.assertRaises(ValueError):
            analyse_csv(b"id\n1\n", schema={"strict": "ture"})

    def test_header_formula_injection_warning(self):
        result = analyse_csv(b'=HYPERLINK("x"),id\n1,2\n')
        codes = [item["code"] for item in result["issues"]]
        self.assertIn("formula_injection_risk", codes)

    def test_long_cell_is_skipped_without_regex_backtracking(self):
        value = "-" + "1" * 5000 + "x"
        result = analyse_csv(("value\n" + value + "\n").encode())
        codes = [item["code"] for item in result["issues"]]
        self.assertIn("oversized_cell", codes)


if __name__ == "__main__":
    unittest.main()
