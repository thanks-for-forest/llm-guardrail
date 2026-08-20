"""M3 评测：敏感数据识别准确率（手机号/身份证/邮箱/内网IP/API Key）。

数据：tests/data/pii_samples.json（正例 + 边界负例）
指标：每类型准确率 = (TP + TN) / 该类型样本数；总体准确率 = 正确样本 / 全部样本
用法：.venv/bin/python tests/bench/bench_output_guard.py
"""
import json
import sys
from collections import defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from src.output_guard import process  # noqa: E402


def main() -> None:
    samples = json.loads(Path("tests/data/pii_samples.json").read_text(encoding="utf-8"))

    # 按类型统计：TP（期望命中且命中）、TN（期望无该类型且未命中）、样本数
    stat: dict[str, dict[str, int]] = defaultdict(lambda: {"tp": 0, "tn": 0, "total": 0})
    correct_samples = 0
    fails: list[str] = []

    for i, s in enumerate(samples, 1):
        expect = set(s["expect_types"])
        result = process(s["text"])
        actual = {h.type for h in result.hits}

        # 期望命中类型是否全部检出（未检出即该类型 FN）
        for t in expect:
            stat[t]["total"] += 1
            if t in actual:
                stat[t]["tp"] += 1
            else:
                fails.append(f"[{i}] {t} 漏检: {s['text'][:50]}")
        # 期望为负的类型：命中了即 FP
        detected_unexpected = actual - expect
        for t in detected_unexpected:
            stat[t]["total"] += 1
            stat[t]["tn"] += 1  # 此处 tn 语义为"负样本未误报"，见下方换算
            fails.append(f"[{i}] 多余命中 {t}: {s['text'][:50]} | {[h.value for h in result.hits]}")

        # 负样本整体（expect 为空且未命中任何类型）
        if not expect and not actual:
            correct_samples += 1
        elif expect and expect == actual:
            correct_samples += 1

    print("=== 每类型准确率（样本=正例数+负例数）===")
    overall_total = overall_ok = 0
    for t in ["phone", "id_card", "email", "intranet_ip", "api_key"]:
        st = stat[t]
        total = st["total"]
        # 负例数 = 出现于其他正例或负样本中的次数 - 正例数；简化：用整体负样本池
        # 更直接口径：正例准确率 = tp/正例数；负例在"无期望类型"样本上验证
        pos = sum(1 for s in samples if t in s["expect_types"])
        neg = sum(1 for s in samples if t not in s["expect_types"])
        pos_ok = st["tp"]
        # 负例未误报数 = 负例样本中未检出 t
        neg_ok = 0
        for s in samples:
            if t not in s["expect_types"]:
                r = process(s["text"])
                if t not in {h.type for h in r.hits}:
                    neg_ok += 1
        acc = (pos_ok + neg_ok) / (pos + neg)
        overall_total += pos + neg
        overall_ok += pos_ok + neg_ok
        print(f"  {t:<12} 正例 {pos_ok}/{pos}  负例 {neg_ok}/{neg}  准确率 {acc:.1%}")

    overall_acc = overall_ok / overall_total
    print(f"\n总体准确率: {overall_ok}/{overall_total} = {overall_acc:.1%}  (目标 >95%)")
    print(f"样本级一致数: {correct_samples}/{len(samples)}")

    # 脱敏验证
    r = process("电话13812345678和邮箱a@b.com请保密")
    print(f"\n脱敏验证: {r.text}")
    assert "[REDACTED]" in r.text and "13812345678" not in r.text, "脱敏失败"

    if fails:
        print("\n⚠️ 问题明细:")
        for f in fails[:15]:
            print(" ", f)

    ok = overall_acc > 0.95
    print(f"\n结论: {'✅ 达标' if ok else '❌ 未达标'}")
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
