"""Deterministic direct-identifier corpus for the V2 acceptance gate."""

import unittest

from veil_v2.engine import DIRECT_IDS, Engine


def identity_number(index):
    base = f"11010119900101{index:03d}"
    weights = (7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2)
    checks = "10X98765432"
    return base + checks[sum(int(value) * weight for value, weight in zip(base, weights)) % 11]


class SyntheticCorpusTests(unittest.TestCase):
    def test_1200_records_have_no_direct_identifier_after_engine_plan(self):
        engine = Engine(use_ner=False, enable_has_fallback=False)
        checked = 0
        for index in range(1200):
            phone = f"13{index:09d}"
            email = f"fixture-{index}@veil.invalid"
            secret = f"sk-fixture-{index:08d}"
            identity = identity_number(index % 1000)
            text = f"记录{index} 联系电话 {phone} 邮箱 {email} 密钥 {secret} 身份证 {identity}"
            spans = engine.detect(text)
            safe = text
            for span in sorted(spans, key=lambda item: (item.start, item.end), reverse=True):
                if span.label in DIRECT_IDS:
                    safe = safe[:span.start] + f"[[{span.label}_001]]" + safe[span.end:]
            for value in (phone, email, secret, identity):
                self.assertNotIn(value, safe, f"record {index} leaked {value}")
            checked += 1
        self.assertEqual(checked, 1200)


if __name__ == "__main__":
    unittest.main()
