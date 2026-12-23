from pathlib import Path
import runpy
import sys
import unittest
import xml.etree.ElementTree as ElementTree


ROOT = Path(__file__).resolve().parents[1]
GENERATOR = runpy.run_path(str(ROOT / "tools" / "generate-menu-preview.py"))
SOURCE = (ROOT / "scripts" / "tvm-manager.sh").read_text(encoding="utf-8")
COMMON_SOURCE = (ROOT / "scripts" / "tvm-common.sh").read_text(encoding="utf-8")
VERSION = (ROOT / "VERSION").read_text(encoding="utf-8").strip()


class MenuPreviewTests(unittest.TestCase):
    def test_real_menu_contains_all_actions(self):
        menu = "\n".join(GENERATOR["menu_lines"](SOURCE, COMMON_SOURCE, VERSION))
        for action in range(19):
            self.assertIn(f"[{action:02d}] ", menu)
        self.assertNotIn("下一步", menu)
        self.assertIn(GENERATOR["DEMO_STATUS"][0], menu)

    def test_menu_edit_changes_preview(self):
        changed = SOURCE.replace("综合状态体检", "测试菜单修改")
        preview = GENERATOR["render_preview"](changed, COMMON_SOURCE, VERSION)
        self.assertIn("测试菜单修改", preview)
        self.assertNotEqual(preview, GENERATOR["render_preview"](SOURCE, COMMON_SOURCE, VERSION))

    def test_version_is_read_without_duplication(self):
        preview = GENERATOR["render_preview"](SOURCE, COMMON_SOURCE, "9.8.7")
        self.assertIn("v9.8.7 experimental", preview)

    def test_version_label_edit_changes_preview(self):
        changed = COMMON_SOURCE.replace("experimental（预发布，未真机验证）", "preview-test")
        preview = GENERATOR["render_preview"](SOURCE, changed, VERSION)
        self.assertIn(f"v{VERSION} preview-test", preview)
        self.assertNotIn("未真机验证", preview)

    def test_svg_is_safe_and_deterministic(self):
        preview = GENERATOR["render_preview"](SOURCE, COMMON_SOURCE, VERSION)
        self.assertEqual(preview, GENERATOR["render_preview"](SOURCE, COMMON_SOURCE, VERSION))
        root = ElementTree.fromstring(preview)
        allowed = {"svg", "title", "desc", "metadata", "rect", "g", "path", "text"}
        for element in root.iter():
            self.assertIn(element.tag.rsplit("}", 1)[-1], allowed)
            self.assertFalse(any(name.startswith("on") for name in element.attrib))
            self.assertNotIn("href", element.attrib)
        self.assertIn("所有状态均为示例", preview)
        changed = SOURCE.replace("综合状态体检", "<script>menu</script>")
        escaped = GENERATOR["render_preview"](changed, COMMON_SOURCE, VERSION)
        self.assertIn("&lt;script&gt;menu&lt;/script&gt;", escaped)
        self.assertNotIn("<script>", escaped)

    def test_missing_renderer_fails(self):
        with self.assertRaisesRegex(ValueError, "real tsm_menu_render"):
            GENERATOR["extract_renderer"]("tsm_menu_render() { :; }\n")

    def test_missing_version_label_fails(self):
        with self.assertRaisesRegex(ValueError, "TSM_VERSION_LABEL"):
            GENERATOR["version_label"]("", VERSION)
        with self.assertRaisesRegex(ValueError, "Unsupported shell expansion"):
            GENERATOR["version_label"]('TSM_VERSION_LABEL="v$TSM_VERSION $UNKNOWN"\n', VERSION)

    def test_unexpected_menu_width_fails(self):
        changed = SOURCE.replace("W = 70", "W = 69")
        with self.assertRaisesRegex(ValueError, "72-column"):
            GENERATOR["menu_lines"](changed, COMMON_SOURCE, VERSION)

    def test_committed_preview_is_current(self):
        expected = GENERATOR["render_preview"](SOURCE, COMMON_SOURCE, VERSION).encode("utf-8")
        self.assertEqual((ROOT / "docs" / "menu-preview.svg").read_bytes(), expected)


class AssertionLinesResult(unittest.TextTestResult):
    def addSuccess(self, test):
        super().addSuccess(test)
        self.stream.writeln(f"ok - menu preview: {test.id().rsplit('.', 1)[-1]}")

    def addFailure(self, test, err):
        super().addFailure(test, err)
        self.stream.writeln(f"FAIL - menu preview: {test.id().rsplit('.', 1)[-1]}")

    def addError(self, test, err):
        super().addError(test, err)
        self.stream.writeln(f"FAIL - menu preview: {test.id().rsplit('.', 1)[-1]}")


if __name__ == "__main__":
    unittest.main(testRunner=unittest.TextTestRunner(
        stream=sys.stdout, resultclass=AssertionLinesResult, verbosity=0,
    ))
