import copy
import unittest

import controlmap


class ControlMapTests(unittest.TestCase):
    def test_repo_is_consistent(self):
        self.assertEqual(controlmap.check(), [])

    def test_missing_resource_is_reported(self):
        data = copy.deepcopy(controlmap.load())
        data["controls"][0]["resources"].append("aws_nothing.here")
        self.assertTrue(any("aws_nothing.here" in p for p in controlmap.check(data)))

    def test_missing_test_is_reported(self):
        data = copy.deepcopy(controlmap.load())
        data["controls"][0]["tests"].append("no_such_run")
        self.assertTrue(any("no_such_run" in p for p in controlmap.check(data)))

    def test_missing_framework_is_reported(self):
        data = copy.deepcopy(controlmap.load())
        data["controls"][0]["soc2"] = []
        self.assertTrue(any("SOC 2" in p for p in controlmap.check(data)))

    def test_control_without_any_check_is_reported(self):
        data = copy.deepcopy(controlmap.load())
        data["controls"][0]["tests"] = []
        self.assertTrue(any("no test and no static check" in p for p in controlmap.check(data)))

    def test_secret_literal_pattern_matches(self):
        self.assertTrue(controlmap.SECRET_LITERAL.search('password = "hunter2hunter2"'))
        self.assertFalse(controlmap.SECRET_LITERAL.search('name = "${var.name}/app"'))

    def test_site_is_current(self):
        self.assertEqual(controlmap.PAGE.read_text(), controlmap.render())


if __name__ == "__main__":
    unittest.main()
