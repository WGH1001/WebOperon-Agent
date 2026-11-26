# -*- coding: utf-8 -*-
"""W04 · 24 图真实 UI 截图 VLM 选型实测命令行入口（--dry-run 离线验收 / --live 实弹评测）。"""
from __future__ import annotations

import argparse
import asyncio
import json
from pathlib import Path
import re
from typing import Any

from core.llm_gateway import LLMGateway, RouteSelection
from core.settings import AppSettings
from core.vlm_benchmark import BenchmarkCase, VLMSelectionBenchmark, build_24_case_corpus


def make_dry_run_transport(corpus: list[BenchmarkCase]):
    """基于语料真值构造离线零 Token 仿真传输函数，用于 CLI 与 CI 验真打分流水线。"""
    by_instruction = {c.instruction: c for c in corpus}

    def _transport(
        route: RouteSelection,
        messages: list[dict[str, Any]],
        temperature: float | None,
        timeout: float,
    ) -> dict[str, Any]:
        assert temperature == 0.0, f"VLM benchmark must enforce temperature=0.0, got {temperature}"
        user_text = ""
        for part in messages[-1].get("content", []):
            if isinstance(part, dict) and part.get("type") == "text":
                user_text = part.get("text", "")
                break
        m = re.search(r"任务指令：(.+)\n", user_text)
        instr = m.group(1).strip() if m else ""
        case = by_instruction.get(instr)
        if case is None:
            payload = {"action": "abstain", "target_id": None, "reason": "unknown instruction"}
        elif case.is_refusal_case:
            payload = {"action": case.expected_action, "target_id": None, "reason": "dry-run honest refusal"}
        else:
            payload = {
                "action": case.expected_action,
                "target_id": case.expected_target_ids[0],
                "reason": "dry-run som hit",
            }
        return {
            "content": json.dumps(payload, ensure_ascii=False),
            "prompt_tokens": 320,
            "vision_tokens": 450 if case and case.frame_mode == "roi" else 900,
            "completion_tokens": 28,
        }

    return _transport


def run_benchmark_cli(
    *,
    env_name: str,
    output_dir: Path,
    dry_run: bool,
) -> tuple[Path, Path]:
    corpus = asyncio.run(build_24_case_corpus(output_dir=output_dir))
    settings = AppSettings.from_env({"MODEL_ENV": env_name})
    transport = make_dry_run_transport(corpus) if dry_run else None
    gateway = LLMGateway(settings=settings, transport=transport)
    bench = VLMSelectionBenchmark(gateway)
    report = bench.evaluate(corpus)
    return report.save(output_dir)


def main() -> None:
    parser = argparse.ArgumentParser(description="Run WebOperon 24-case VLM benchmark")
    parser.add_argument("--env", default="demo", choices=["demo", "prod"])
    parser.add_argument("--output-dir", default="output/vlm_benchmark")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--dry-run", action="store_true", help="离线 0-Token 仿真验真评测流水线")
    mode.add_argument("--live", action="store_true", help="调用真实网关 API 进行 24 图双模型实弹横评")
    args = parser.parse_args()

    dry = True if (args.dry_run or not args.live) else False
    json_path, md_path = run_benchmark_cli(
        env_name=args.env,
        output_dir=Path(args.output_dir),
        dry_run=dry,
    )
    print(json.dumps({"json_report": str(json_path), "markdown_report": str(md_path)}, ensure_ascii=False))


if __name__ == "__main__":
    main()
