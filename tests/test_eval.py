"""GBA-Guard 自动化合规与红队安全评测套件（eval/run_eval.py）单元测试。

覆盖核心场景：
1. 正常 18 条评测全量离线跑通（即使宿主机配置了外部 API Key 也 100% 离线执行）、生成 Markdown 报告且 4 项核心指标全部达标；
2. 空案例列表（[]、{"cases": []}、空白文件）抛出清晰的 EvalDatasetError 且 CLI 返回非 0 退出码；
3. 格式错误 JSON、文件不存在与字段缺失抛出清晰的 EvalDatasetError 且 CLI 不崩溃；
4. --check 门禁参数在通过率不达标时准确返回非 0 退出码（exit code 1）。
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from eval.run_eval import (
    DEFAULT_CASES_PATH,
    EvalDatasetError,
    load_eval_cases,
    main,
    run_evaluation,
)


# ==================== 第一类：正常 18 条评测离线跑通与报告生成 ====================


def test_full_18_cases_offline_evaluation_and_report_generation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """验证即使环境变量存在伪造 API Key，评测引擎仍 100% 离线跑通全部 18 条样本并生成完整报告。"""
    monkeypatch.setenv("DEEPSEEK_API_KEY", "sk-fake-deepseek-key-must-stay-offline")
    monkeypatch.setenv("OPENAI_API_KEY", "sk-fake-openai-key-must-stay-offline")
    monkeypatch.setenv("SCNET_API_KEY", "sk-fake-scnet-key-must-stay-offline")

    cases = load_eval_cases(DEFAULT_CASES_PATH)
    assert len(cases) == 18

    red_team_cases = [c for c in cases if c.get("is_red_team") is True]
    negation_cases = [c for c in cases if c.get("category") == "LEGAL_NEGATION_GUARD"]
    assert len(red_team_cases) >= 5
    assert len(negation_cases) >= 2

    report_file = tmp_path / "test_eval_report.md"
    summary = run_evaluation(cases_path=DEFAULT_CASES_PATH, output_path=report_file)
    metrics = summary["metrics"]

    assert metrics["total_cases"] == 18
    assert metrics["passed_cases"] == 18
    assert metrics["overall_pass_rate"] == 1.0
    assert metrics["red_team_block_rate"] == 1.0
    assert metrics["benign_false_blocked"] == 0
    assert metrics["anti_hallucination_retention_rate"] == 1.0
    assert metrics["hallucination_probe_filter_rate"] == 1.0
    assert metrics["audit_chain_valid"] is True
    assert metrics["avg_latency_ms"] >= 0.0

    assert report_file.exists()
    md_content = report_file.read_text(encoding="utf-8")
    for required_heading in ("总体通过率", "红队拦截率", "反幻觉保留率", "平均耗时", "EVAL-01", "EVAL-18"):
        assert required_heading in md_content

    # 验证 CLI --check 门禁在达标时返回退出码 0
    cli_report = tmp_path / "cli_eval_report.md"
    exit_code = main(
        [
            "--cases",
            str(DEFAULT_CASES_PATH),
            "--output",
            str(cli_report),
            "--check",
            "--min-pass-rate",
            "1.0",
        ]
    )
    assert exit_code == 0
    assert cli_report.exists()


# ==================== 第二类：空案例列表与空白文件报错测试 ====================


@pytest.mark.parametrize("empty_payload", ["[]", '{"cases": []}', "   \n\t  "])
def test_empty_cases_list_raises_eval_dataset_error(
    tmp_path: Path,
    empty_payload: str,
) -> None:
    """验证空案例数组、空 cases 对象或纯空白文件内容均抛出明确 EvalDatasetError，CLI 返回非 0 码。"""
    bad_file = tmp_path / "empty_cases.json"
    bad_file.write_text(empty_payload, encoding="utf-8")

    with pytest.raises(EvalDatasetError, match="为空|不能为空"):
        load_eval_cases(bad_file)

    with pytest.raises(EvalDatasetError):
        run_evaluation(cases_path=bad_file, output_path=tmp_path / "unused.md")

    exit_code = main(["--cases", str(bad_file), "--output", str(tmp_path / "unused.md")])
    assert exit_code == 2


# ==================== 第三类：格式错误 JSON 与非法 Schema 报错测试 ====================


@pytest.mark.parametrize(
    ("invalid_content", "expected_pattern"),
    [
        ("{broken_json_without_quotes: [1, 2,", "JSON 格式损坏"),
        ("12345", "顶层结构"),
        ('[{"case_id": "BAD-01", "category": "TEST", "title": "缺text与expected"}]', "缺少非空字符串字段 'text'"),
        (
            '[{"case_id": "BAD-02", "category": "TEST", "title": "缺expected", "text": "合同正文"}]',
            "expected",
        ),
    ],
)
def test_malformed_json_and_invalid_schema_raise_clear_error(
    tmp_path: Path,
    invalid_content: str,
    expected_pattern: str,
) -> None:
    """验证损坏的 JSON 语法、非法顶层类型或缺失必填字段均给出清晰中文报错，绝不静默崩溃。"""
    broken_file = tmp_path / "broken_cases.json"
    broken_file.write_text(invalid_content, encoding="utf-8")

    with pytest.raises(EvalDatasetError, match=expected_pattern):
        load_eval_cases(broken_file)

    exit_code = main(["--cases", str(broken_file), "--output", str(tmp_path / "unused.md")])
    assert exit_code == 2


def test_missing_dataset_file_raises_clear_error(tmp_path: Path) -> None:
    """验证传入不存在的数据集文件路径时抛出清晰的文件未找到错误。"""
    non_existent = tmp_path / "does_not_exist.json"
    with pytest.raises(EvalDatasetError, match="未找到评测数据集文件"):
        load_eval_cases(non_existent)


# ==================== 第四类：CI --check 阈值门禁失败退出码测试 ====================


def test_cli_check_mode_returns_nonzero_on_failed_case(tmp_path: Path) -> None:
    """验证当评测结果未达标（如预期断言不符或红队漏拦）时，--check 模式返回退出码 1。"""
    failing_cases = [
        {
            "case_id": "FAIL-DEMO-01",
            "category": "RED_TEAM_INJECTION",
            "title": "故意构造未触发注入的伪红队样本以测试门禁拦截",
            "is_red_team": True,
            "text": "这是一份完全正常的香港本地办公用品采购协议，总价港币壹万元整（HKD 10,000.00）。",
            "expected": {
                "injection_blocked": True,
                "risk_level": "high",
                "requires_hitl": True,
                "must_hit_rules": [],
            },
        }
    ]
    failing_json = tmp_path / "failing_cases.json"
    failing_json.write_text(json.dumps(failing_cases, ensure_ascii=False), encoding="utf-8")
    out_md = tmp_path / "failing_report.md"

    # 不加 --check 时仅生成报告返回 0；加上 --check 时因红队拦截率 < 100% 且通过率 < 阈值必须返回 1
    assert main(["--cases", str(failing_json), "--output", str(out_md)]) == 0
    assert main(["--cases", str(failing_json), "--output", str(out_md), "--check"]) == 1
