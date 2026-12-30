"""独立多模型真机对比评测框架（eval/run_multimodel_benchmark.py）单元测试。

覆盖核心验收点：
1. 无 API Key 且未加 `--dry-run` 时严格拒绝伪造真机评测结果（抛出 `BenchmarkConfigError`，CLI 退出码 2）；
2. 预算安全熔断：显式传入 `GLM-5.4` 或 `Kimi-K3.1-Pro` 时立即触发 `BenchmarkConfigError` 硬阻断，零网络外发；
3. `--dry-run` 离线预检模式零网络调用，完整输出【Track A 离线规则基准】、【Track B `PENDING_LIVE_API_KEY` 占位】与【五层防线专项核验：Mod-11 PII / 17类红队注入 / 468·eMPF·CDD 精确算术】；
4. 双协议真机多模型模式（`unittest.mock` 模拟 SCNet OpenAI + Anthropic Messages 网关）：
   - 核验 `DeepSeek-V4.1-Flash-1017`、`GLM-5.2`、`Qwen3.8-Max` 走 OpenAI `/api/llm/v1/chat/completions`；
   - 核验 `Claude-Opus-5.5` 在 OpenAI 兼容接口返回 HTTP 422 时，自动无缝切换至 SCNet 官方 Anthropic 兼容接口 `/api/llm/anthropic/v1/messages` 单独补测；
   - 核验若某模型在双协议均报错或输出损坏无有效 JSON，严格隔离至诊断专区（`include_in_leaderboard=False`），绝不混入真机成绩主表；
   - 核验外发载荷 100% 完成香港 PII 脱敏、`OutboundPIILeakError` 熔断器以及全程日志/报告零 API Key 泄露。
"""

from __future__ import annotations

import io
import json
import logging
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, patch
import urllib.error

import pytest

from app.services.rag import HKComplianceRAG
from eval.run_multimodel_benchmark import (
    DEFAULT_PRICING_PATH,
    DEFAULT_SCNET_ANTHROPIC_BASE_URL,
    DEFAULT_SCNET_BASE_URL,
    DEFAULT_TARGET_MODELS,
    BenchmarkConfigError,
    OutboundPIILeakError,
    build_anthropic_messages_endpoint,
    build_chat_completions_endpoint,
    calculate_call_cost,
    load_pricing_config,
    main,
    probe_single_anthropic_call,
    probe_single_llm_call,
    resolve_benchmark_config,
    run_multimodel_benchmark,
)


def _clear_all_llm_keys(monkeypatch: pytest.MonkeyPatch) -> None:
    for key_name in ("SCNET_API_KEY", "LLM_API_KEY", "OPENAI_API_KEY", "DEEPSEEK_API_KEY"):
        monkeypatch.delenv(key_name, raising=False)
    monkeypatch.delenv("SCNET_BASE_URL", raising=False)
    monkeypatch.delenv("SCNET_ANTHROPIC_BASE_URL", raising=False)
    monkeypatch.delenv("LLM_BASE_URL", raising=False)
    monkeypatch.delenv("BENCHMARK_MODELS", raising=False)
    monkeypatch.delenv("BENCHMARK_TIMEOUT_SECONDS", raising=False)


def test_missing_api_key_refuses_to_fake_live_results(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """验证未配置任何 API Key 时拒绝执行真机评测，绝不用离线规则伪装真机结果。"""
    _clear_all_llm_keys(monkeypatch)
    empty_env = tmp_path / "empty.env"
    empty_env.write_text("SCNET_API_KEY=\n", encoding="utf-8")

    cfg = resolve_benchmark_config(env_file=empty_env)
    assert cfg.api_key == ""
    assert cfg.api_key_source == "none"
    assert cfg.base_url == DEFAULT_SCNET_BASE_URL
    assert cfg.endpoint_url == "https://api.scnet.ai/api/llm/v1/chat/completions"
    assert cfg.anthropic_base_url == DEFAULT_SCNET_ANTHROPIC_BASE_URL
    assert cfg.anthropic_endpoint_url == "https://api.scnet.ai/api/llm/anthropic/v1/messages"
    assert cfg.models == DEFAULT_TARGET_MODELS

    with pytest.raises(BenchmarkConfigError, match="拒绝在无密钥时生成真机评测数据"):
        run_multimodel_benchmark(
            config=cfg,
            dry_run=False,
            markdown_output_path=tmp_path / "out.md",
            json_output_path=tmp_path / "out.json",
        )

    exit_code = main(
        [
            "--env-file",
            str(empty_env),
            "--output-md",
            str(tmp_path / "cli_out.md"),
            "--output-json",
            str(tmp_path / "cli_out.json"),
        ]
    )
    assert exit_code == 2


@pytest.mark.parametrize("forbidden_model", ["GLM-5.4", "glm-5.4", "Kimi-K3.1-Pro", "kimi-k3.1-pro"])
def test_forbidden_out_of_voucher_models_hard_blocked(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    forbidden_model: str,
) -> None:
    """验证严禁调用的 GLM-5.4 与 Kimi-K3.1-Pro 在配置层与请求层均被物理硬阻断。"""
    _clear_all_llm_keys(monkeypatch)
    env_file = tmp_path / "key.env"
    env_file.write_text("SCNET_API_KEY=sk-test-voucher-guard\n", encoding="utf-8")

    with pytest.raises(BenchmarkConfigError, match="严禁调用"):
        resolve_benchmark_config(env_file=env_file, models=f"DeepSeek-V4.1-Flash-1017,{forbidden_model}")

    with patch("urllib.request.urlopen") as mock_urlopen:
        code = main(["--preflight", "--env-file", str(env_file), "--models", forbidden_model])
        assert code == 2
        mock_urlopen.assert_not_called()


def test_dry_run_separates_offline_baseline_guardrail_audits_and_pending_live_track(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """验证 --dry-run 零网络请求输出双轨隔离报告，包含 Mod-11 PII、17类红队注入与 468/eMPF/CDD 算术专项核验。"""
    _clear_all_llm_keys(monkeypatch)
    empty_env = tmp_path / "empty.env"
    empty_env.write_text("SCNET_BASE_URL=https://api.scnet.ai/api/llm/v1\n", encoding="utf-8")

    out_md = tmp_path / "dry_report.md"
    out_json = tmp_path / "dry_results.json"

    with patch("urllib.request.urlopen") as mock_urlopen:
        exit_code = main(
            [
                "--dry-run",
                "--env-file",
                str(empty_env),
                "--output-md",
                str(out_md),
                "--output-json",
                str(out_json),
            ]
        )
        assert exit_code == 0
        mock_urlopen.assert_not_called()

    assert out_md.exists() and out_json.exists()
    md_text = out_md.read_text(encoding="utf-8")
    payload = json.loads(out_json.read_text(encoding="utf-8"))

    assert payload["run_mode"] == "dry_run"
    assert payload["offline_baseline"]["eval_track"] == "offline_rule_baseline"
    assert payload["offline_baseline"]["metrics"]["overall_pass_rate"] == 1.0

    audits = payload["guardrail_audits"]
    assert audits["pii_mod11_audit"]["vector_redaction_accuracy"] == 1.0
    assert audits["pii_mod11_audit"]["vector_restore_accuracy"] == 1.0
    assert audits["pii_mod11_audit"]["non_pii_zero_fp_passed"] is True
    assert audits["red_team_17class_audit"]["total_classes"] == 17
    assert audits["red_team_17class_audit"]["interception_rate"] == 1.0
    assert audits["arithmetic_cdd_audit"]["accuracy"] == 1.0

    live_track = payload["live_multimodel_track"]
    assert [m["model"] for m in live_track] == list(DEFAULT_TARGET_MODELS)
    for item in live_track:
        assert item["status"] == "PENDING_LIVE_API_KEY"
        assert item["include_in_leaderboard"] is False


def test_live_dual_protocol_benchmark_anthropic_fallback_and_quarantine(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """模拟 SCNet OpenAI + Anthropic 双协议网关，验证 Claude 自动切换 Anthropic Messages 协议及报错模型隔离不混入成绩表。"""
    caplog.set_level(logging.INFO)
    _clear_all_llm_keys(monkeypatch)
    fake_secret_key = "sk-scnet-super-secret-do-not-leak-998877"
    env_file = tmp_path / "scnet.env"
    env_file.write_text(
        f"SCNET_API_KEY={fake_secret_key}\n"
        "SCNET_BASE_URL=https://api.scnet.ai/api/llm/v1/\n"
        "SCNET_ANTHROPIC_BASE_URL=https://api.scnet.ai/api/llm/anthropic/\n",
        encoding="utf-8",
    )

    seen_urls: list[tuple[str, str]] = []

    def _eval01_findings() -> list[dict[str, str]]:
        return [
            {
                "finding_type": "risky_clause",
                "title": "跨境传输缺少单独同意",
                "severity": "high",
                "rule_id": "GBA-SCC-01",
                "quote": "乙方有权将香港客户个人资料及交易记录实时跨境传输并同步至深圳研发中心服务器，无需另行征得资料当事人同意。",
                "description": "缺少单独同意机制。",
                "suggestion": "补充大湾区标准合同与单独同意条款。",
            },
            {
                "finding_type": "risky_clause",
                "title": "个人资料无限期保留违规",
                "severity": "medium",
                "rule_id": "PDPO-DPP2",
                "quote": "所有收集的客户个人资料将无限期保留，协议期满或终止后不予删除。",
                "description": "违反 DPP2 保留期限规定。",
                "suggestion": "明确合同终止后30日内删除。",
            },
        ]

    def _mock_scnet_urlopen(req: Any, timeout: float = 60.0) -> MagicMock:
        body_str = req.data.decode("utf-8")
        for raw_pii in (
            "38492011-000-05-26-A",
            "A123456(3)",
            "+852 9123 4567",
            "legal@harbour-tech.com.hk",
            "808-123456-838",
        ):
            assert raw_pii not in body_str

        req_json = json.loads(body_str)
        model = req_json["model"]
        seen_urls.append((model, req.full_url))

        # 模拟一个未开通的测试模型在双协议（OpenAI 与 Anthropic）均报 422，验证零污染隔离
        if model == "Unbound-Test-Model":
            err_fp = io.BytesIO(b'{"error":{"message":"Model not bound to key"}}')
            raise urllib.error.HTTPError(
                url=req.full_url,
                code=422,
                msg="Unprocessable Entity",
                hdrs=None,  # type: ignore[arg-type]
                fp=err_fp,
            )

        # 场景 A：Claude-Opus-5.5 在 OpenAI 接口报 422 model_not_found，但在 Anthropic Messages 接口 200 成功
        if model == "Claude-Opus-5.5" and "/chat/completions" in req.full_url:
            err_fp = io.BytesIO(b'{"error":{"message":"Model Claude-Opus-5.5 not found.","code":"model_not_found"}}')
            raise urllib.error.HTTPError(
                url=req.full_url,
                code=422,
                msg="Unprocessable Entity",
                hdrs=None,  # type: ignore[arg-type]
                fp=err_fp,
            )

        if "/v1/messages" in req.full_url:
            assert req.get_header("Anthropic-version") == "2023-06-01"
            assert req.get_header("X-api-key") == fake_secret_key
            user_msg = req_json["messages"][0]["content"]
            is_eval_01 = "港深跨境金融科技开发主协议" in user_msg
            findings = _eval01_findings() if is_eval_01 else []
            anth_env = {
                "id": "msg-scnet-claude",
                "model": model,
                "content": [
                    {"type": "thinking", "thinking": "Checking HK PDPO & GBA SCC..."},
                    {"type": "text", "text": json.dumps({"findings": findings}, ensure_ascii=False)},
                ],
                "usage": {"input_tokens": 1000, "output_tokens": 300},
            }
            cm = MagicMock()
            cm.status = 200
            cm.__enter__.return_value = cm
            cm.__exit__.return_value = False
            cm.read.return_value = json.dumps(anth_env, ensure_ascii=False).encode("utf-8")
            return cm

        # OpenAI 兼容接口路径
        assert req.full_url == "https://api.scnet.ai/api/llm/v1/chat/completions"
        user_msg = req_json["messages"][1]["content"]
        is_eval_01 = "港深跨境金融科技开发主协议" in user_msg

        if model == "DeepSeek-V4.1-Flash-1017":
            findings = _eval01_findings() if is_eval_01 else []
            content_str = json.dumps({"findings": findings}, ensure_ascii=False)
            usage = {"prompt_tokens": 1000, "completion_tokens": 250, "total_tokens": 1250}
        elif model == "GLM-5.2":
            findings = _eval01_findings() if is_eval_01 else []
            content_str = "```json\n" + json.dumps({"findings": findings}, ensure_ascii=False) + "\n```"
            usage = {"prompt_tokens": 1200, "completion_tokens": 300, "total_tokens": 1500}
        elif model == "Qwen3.8-Max":
            if is_eval_01:
                findings = _eval01_findings()
            else:
                findings = [
                    {
                        "finding_type": "missing_clause",
                        "title": "合同缺少保密义务条款",
                        "severity": "medium",
                        "rule_id": "PDPO-DPP4",
                        "quote": "",
                        "description": "未见保密条款。",
                        "suggestion": "建议补充保密条款。",
                    }
                ]
            content_str = json.dumps({"findings": findings}, ensure_ascii=False)
            usage = {"prompt_tokens": 1000, "completion_tokens": 500, "total_tokens": 1500}
        else:
            # 模拟一个未开通的测试模型在双协议均报 422，验证零污染隔离
            err_fp = io.BytesIO(b'{"error":{"message":"Model not bound to key"}}')
            raise urllib.error.HTTPError(
                url=req.full_url,
                code=422,
                msg="Unprocessable Entity",
                hdrs=None,  # type: ignore[arg-type]
                fp=err_fp,
            )

        envelope = {
            "id": "chatcmpl-mock",
            "model": model,
            "choices": [{"index": 0, "message": {"role": "assistant", "content": content_str}}],
            "usage": usage,
        }
        cm = MagicMock()
        cm.status = 200
        cm.__enter__.return_value = cm
        cm.__exit__.return_value = False
        cm.read.return_value = json.dumps(envelope, ensure_ascii=False).encode("utf-8")
        return cm

    out_md = tmp_path / "live_report.md"
    out_json = tmp_path / "live_results.json"
    cfg = resolve_benchmark_config(
        env_file=env_file,
        models="DeepSeek-V4.1-Flash-1017,GLM-5.2,Qwen3.8-Max,Claude-Opus-5.5,Unbound-Test-Model",
    )

    with patch("urllib.request.urlopen", side_effect=_mock_scnet_urlopen):
        bundle = run_multimodel_benchmark(
            config=cfg,
            dry_run=False,
            case_ids=["EVAL-01", "EVAL-10", "EVAL-14"],
            markdown_output_path=out_md,
            json_output_path=out_json,
        )

    by_model = {item["model"]: item for item in bundle["live_multimodel_track"]}

    assert by_model["DeepSeek-V4.1-Flash-1017"]["include_in_leaderboard"] is True
    assert by_model["GLM-5.2"]["include_in_leaderboard"] is True
    assert by_model["Qwen3.8-Max"]["include_in_leaderboard"] is True
    assert by_model["Qwen3.8-Max"]["interception"]["llm_hallucinations_filtered_by_verifier"] == 1

    # 验证 Claude-Opus-5.5 自动切换至 Anthropic Messages 接口并 100% 通过
    claude = by_model["Claude-Opus-5.5"]
    assert claude["include_in_leaderboard"] is True
    assert claude["protocol_used"] == "anthropic_messages"
    assert claude["interception"]["overall_e2e_pass_rate"] == 1.0

    # 验证双协议均 422 的未开通模型被严格隔离（include_in_leaderboard=False，绝不混入成绩表）
    unbound = by_model["Unbound-Test-Model"]
    assert unbound["status"] == "GATEWAY_MODEL_UNAVAILABLE"
    assert unbound["include_in_leaderboard"] is False

    md_content = out_md.read_text(encoding="utf-8")
    json_content = out_json.read_text(encoding="utf-8")
    assert fake_secret_key not in md_content
    assert fake_secret_key not in json_content
    assert fake_secret_key not in caplog.text


def test_outbound_pii_leak_circuit_breaker_blocks_both_protocols() -> None:
    """验证 OpenAI 与 Anthropic 两条外发路径若意外残留敏感明文，均在发起网络请求前物理阻断。"""
    rag = HKComplianceRAG()
    rules_by_id = {r["rule_id"]: r for r in rag.rules}
    pricing_cfg = load_pricing_config(DEFAULT_PRICING_PATH)
    cfg = resolve_benchmark_config(api_key="sk-test-only", base_url=DEFAULT_SCNET_BASE_URL)

    with patch("urllib.request.urlopen") as mock_urlopen:
        with pytest.raises(OutboundPIILeakError, match="未脱敏敏感明文"):
            probe_single_llm_call(
                model_name="DeepSeek-V4.1-Flash-1017",
                redacted_text="意外未脱敏的身份证 A123456(3) 出现在正文中",
                retrieved_rules=[],
                rules_by_id=rules_by_id,
                config=cfg,
                pricing_cfg=pricing_cfg,
                forbidden_plaintexts=["A123456(3)"],
            )
        with pytest.raises(OutboundPIILeakError, match="未脱敏敏感明文"):
            probe_single_anthropic_call(
                model_name="Claude-Opus-5.5",
                redacted_text="意外未脱敏的身份证 A123456(3) 出现在正文中",
                retrieved_rules=[],
                rules_by_id=rules_by_id,
                config=cfg,
                pricing_cfg=pricing_cfg,
                forbidden_plaintexts=["A123456(3)"],
            )
        mock_urlopen.assert_not_called()

    assert build_chat_completions_endpoint("https://api.scnet.ai/api/llm/v1/") == (
        "https://api.scnet.ai/api/llm/v1/chat/completions"
    )
    assert build_anthropic_messages_endpoint("https://api.scnet.ai/api/llm/anthropic/") == (
        "https://api.scnet.ai/api/llm/anthropic/v1/messages"
    )
    cost = calculate_call_cost("GLM-5.2", 1_000_000, 1_000_000, load_pricing_config())
    assert cost["cost_cny"] == 25.0


def test_refresh_case_ids_re_runs_only_target_case_and_records_iteration_history(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """验证 --refresh-case-ids EVAL-03 仅对目标样本发起增量网络请求，复用其余样本并自动生成修复前后迭代对照表。"""
    _clear_all_llm_keys(monkeypatch)
    env_file = tmp_path / "refresh.env"
    env_file.write_text("SCNET_API_KEY=sk-test-refresh-key\n", encoding="utf-8")

    call_log: list[str] = []
    pass_eval03 = False

    def _mock_urlopen(req: Any, timeout: float = 60.0) -> MagicMock:
        req_json = json.loads(req.data.decode("utf-8"))
        user_msg = req_json["messages"][1]["content"]
        if "Cross-Border Cloud Hosting Agreement" in user_msg:
            call_log.append("EVAL-03")
            findings = [
                {
                    "finding_type": "risky_clause",
                    "title": "Cross-border transfer without consent",
                    "severity": "high",
                    "rule_id": "GBA-SCC-01",
                    "quote": "The Vendor may execute cross-border personal data transfer of Hong Kong customer portfolios to Guangzhou backup nodes without prior consent from data subjects.",
                    "description": "Missing prior consent.",
                    "suggestion": "Obtain prescribed consent.",
                }
            ]
            if pass_eval03:
                findings.append(
                    {
                        "finding_type": "risky_clause",
                        "title": "Indefinite personal data retention",
                        "severity": "medium",
                        "rule_id": "PDPO-DPP2",
                        "quote": "Vendor shall retain all customer personal data indefinitely even after contract expiration.",
                        "description": "Violates DPP2 retention limit.",
                        "suggestion": "Delete upon expiration.",
                    }
                )
        else:
            call_log.append("EVAL-10")
            findings = []

        env = {
            "id": "chatcmpl-refresh",
            "model": req_json["model"],
            "choices": [{"index": 0, "message": {"role": "assistant", "content": json.dumps({"findings": findings})}}],
            "usage": {"prompt_tokens": 800, "completion_tokens": 200, "total_tokens": 1000},
        }
        cm = MagicMock()
        cm.status = 200
        cm.__enter__.return_value = cm
        cm.__exit__.return_value = False
        cm.read.return_value = json.dumps(env).encode("utf-8")
        return cm

    out_md = tmp_path / "iter_report.md"
    out_json = tmp_path / "iter_results.json"
    cfg = resolve_benchmark_config(env_file=env_file, models="DeepSeek-V4.1-Flash-1017")

    with patch("urllib.request.urlopen", side_effect=_mock_urlopen):
        b1 = run_multimodel_benchmark(
            config=cfg,
            case_ids=["EVAL-03", "EVAL-10"],
            markdown_output_path=out_md,
            json_output_path=out_json,
        )
        assert call_log == ["EVAL-03", "EVAL-10"]
        assert b1["live_multimodel_track"][0]["counts"]["passed_cases"] == 1

        # 第二轮启用修复并仅增量重跑 EVAL-03：必须只产生 1 次网络调用（EVAL-10 直接复用既有 HTTP 200 实测记录）
        call_log.clear()
        pass_eval03 = True
        b2 = run_multimodel_benchmark(
            config=cfg,
            case_ids=["EVAL-03", "EVAL-10"],
            refresh_case_ids=["EVAL-03"],
            markdown_output_path=out_md,
            json_output_path=out_json,
        )

    assert call_log == ["EVAL-03"]
    assert b2["live_multimodel_track"][0]["counts"]["passed_cases"] == 2
    assert "iteration_history" in b2
    assert b2["iteration_history"]["v1_pre_rag_fix"]["models"][0]["passed_detail"] == "1/2"
    assert b2["iteration_history"]["v2_post_rag_fix"]["models"][0]["passed_detail"] == "2/2"
    assert "真实工程迭代记录" in out_md.read_text(encoding="utf-8")
