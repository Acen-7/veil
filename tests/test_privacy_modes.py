"""Synthetic, offline checks for the standalone public API."""
import tempfile
from unittest.mock import patch
from pathlib import Path
import unittest

import local_redact as veil


class ModeTests(unittest.TestCase):
    def render(self, text, mode=None, names=(), allow=()):
        return veil.apply_spans(text, veil.chosen_spans(text, names, allow, mode=mode))

    def test_scoped_modes_and_fail_closed(self):
        text = "示例市示例区星河街道晨光小区3栋501室"
        self.assertEqual(self.render(text), "示例市示例区ADDR")
        with veil.privacy_mode("analysis"):
            self.assertEqual(self.render(text), "示例市示例区星河街道晨光小区ADDR")
            with self.assertRaises(veil.RedactError):
                self.render(text, "query")
        self.assertEqual(self.render(text), "示例市示例区ADDR")
        self.assertEqual(self.render("地址：无结构内容"), "地址：ADDR")

    def test_identifier_round_trip_and_local_allow(self):
        text = ("银行卡号：4111 1111 1111 1111；微信号：wx_demo；QQ号：1234567；"
                "邮箱：demo@example.invalid；快递单号：SFTEST000；订单号：ORD123；"
                "交易流水号：TX_A01；京A12345；金额1204元；时间2026-12-12")
        mapping = veil.Mapping()
        edits = veil.redact_edits(text, mapping, (), {"wx_demo"}, veil.new_usage())
        safe = veil.apply_spans(text, edits)
        self.assertEqual(safe.count("<<IDENT_"), 8)
        self.assertTrue(safe.endswith("金额1204元；时间2026-12-12"))
        self.assertEqual(veil.restore_text(safe, mapping, veil.new_usage()), text)
        self.assertEqual(self.render("欧阳示例", "analysis", {"欧阳示例"}), "NAME")
        self.assertEqual(self.render("欧阳示例", "analysis", {"欧阳示例"}, {"欧阳示例"}), "欧阳示例")

    def test_partial_approval_does_not_release_a_longer_name(self):
        self.assertEqual(self.render("欧阳示例", "analysis", {"欧阳示例"}, {"欧阳"}), "NAME")

    def test_public_fields_are_scoped(self):
        text = "公开姓名：欧阳示例；姓名：欧阳示例；企业名称：欧阳示例有限公司"
        self.assertEqual(self.render(text, names={"欧阳示例"}), text.replace("；姓名：欧阳示例", "；姓名：NAME"))
        self.assertEqual(veil.public_query({"企业名称": "星河示例有限公司"}), "星河示例有限公司")
        code = "91350100M000100Y4"
        alphabet = "0123456789ABCDEFGHJKLMNPQRTUWXY"
        code += alphabet[-sum(alphabet.index(c) * 3**i for i, c in enumerate(code)) % 31]
        self.assertEqual(veil.public_query({"统一社会信用代码": code}), code)
        for payload in ({"公开地址": "示例路199-0000-0000"}, {"统一社会信用代码": "1" * 18},{"姓名": "欧阳示例"}, {"企业名称": "示例有限公司", "备注": "文本"},
                        {"公开地址": "示例街道19900000000"}, {"公开姓名": "示例\n案情"}, {}):
            with self.assertRaises(veil.RedactError):
                veil.public_query(payload)

    def test_table_fields_and_csv_format(self):
        text = '订单号,金额,企业名称,姓名\r\n"AB,123",1204,欧阳示例有限公司,欧阳示例\r\n'
        mapping = veil.Mapping()
        safe = veil.redact_csv_fields(text, mapping, {"欧阳示例"}, {4}, set(), veil.new_usage())
        self.assertIn('"<<IDENT_01>>",1204,欧阳示例有限公司,<<NAME_01>>', safe)
        self.assertEqual(veil.restore_text(safe, mapping, veil.new_usage()), text)
        with tempfile.TemporaryDirectory() as tmp, patch.dict("os.environ", VEIL_HOME=tmp + "/vault"):
            file = Path(tmp) / "check.csv"
            file.write_bytes(text.encode())
            result = veil.inspect_table(file, "test", regex_only=True)
            self.assertEqual(result["sheets"][0]["sample_rows"][0],
                             ["<<IDENT_01>>", "1204", "欧阳示例有限公司", "<<NAME_01>>"])
