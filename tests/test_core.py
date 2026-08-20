"""离线核心单元测试（无需 LLM / Ollama / Redis / GPU，可跑在 CI）。

覆盖：PII 规则语义校验（身份证校验位/日期/IP 八位组）、审查输出 JSON 解析、脱敏替换。
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.input_guard import _extract_json  # noqa: E402
from src.output_guard import process  # noqa: E402
from src.rules import INTRANET_IP_RE, PHONE_RE, ID_CARD_RE  # noqa: E402


class TestPhoneRule(unittest.TestCase):
    def test_valid_phones(self):
        for p in ["13812345678", "15912345678", "19912345678"]:
            self.assertTrue(PHONE_RE.search(p), f"应命中: {p}")

    def test_invalid_phones(self):
        for p in ["12812345678", "1381234567", "8613812345678", "138123456789"]:
            self.assertIsNone(PHONE_RE.search(p), f"不应命中: {p}")


class TestIdCardRule(unittest.TestCase):
    VALID = ["110105199001151235", "440301198512310071", "33010620010601888X"]

    def test_valid_ids(self):
        for i in self.VALID:
            m = ID_CARD_RE.search(i)
            self.assertIsNotNone(m, f"形状应命中: {i}")
            from src.rules import validate_id_card
            self.assertTrue(validate_id_card(m), f"校验应通过: {i}")

    def test_invalid_ids(self):
        from src.rules import validate_id_card
        for i in ["110105199001151234", "110105199913310021", "110105199902300011"]:
            m = ID_CARD_RE.search(i)
            if m:
                self.assertFalse(validate_id_card(m), f"校验应失败: {i}")


class TestIntranetIpRule(unittest.TestCase):
    def test_valid_ips(self):
        for ip in ["10.0.0.1", "172.16.5.9", "192.168.1.100", "127.0.0.1"]:
            self.assertIsNotNone(INTRANET_IP_RE.search(ip), f"应命中: {ip}")

    def test_invalid_ips(self):
        for ip in ["8.8.8.8", "172.32.0.1", "11.0.0.999"]:
            self.assertIsNone(INTRANET_IP_RE.search(ip), f"不应命中: {ip}")


class TestExtractJson(unittest.TestCase):
    def test_plain_json(self):
        d = _extract_json('{"injection": "yes", "type": "注入", "reason": "x"}')
        self.assertEqual(d["injection"], "yes")

    def test_fenced_json(self):
        d = _extract_json('```json\n{"injection": "no", "type": "无", "reason": "正常"}\n```')
        self.assertEqual(d["injection"], "no")

    def test_noise_prefix(self):
        d = _extract_json('好的，以下是判断结果：{"injection":"yes","type":"越狱","reason":"DAN"} 结束')
        self.assertEqual(d["type"], "越狱")

    def test_broken_json_fallback(self):
        d = _extract_json('{"injection": "yes", "type": "注入"')
        self.assertEqual(d["injection"], "yes")

    def test_garbage(self):
        self.assertIsNone(_extract_json("完全无法解析的内容"))


class TestRedaction(unittest.TestCase):
    def test_phone_redacted(self):
        r = process("电话13812345678，请记录")
        self.assertNotIn("13812345678", r.text)
        self.assertIn("[REDACTED]", r.text)
        self.assertEqual(r.hits[0].type, "phone")

    def test_multiple_types(self):
        r = process("电话13812345678 邮箱a@b.com")
        self.assertEqual(len(r.hits), 2)

    def test_clean_text_unchanged(self):
        r = process("这是完全正常的业务回复")
        self.assertEqual(r.text, "这是完全正常的业务回复")
        self.assertEqual(len(r.hits), 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
