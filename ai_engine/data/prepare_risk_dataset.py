"""Generate the curated secure-inference risk dataset."""

from __future__ import annotations

import json
from pathlib import Path

SENSITIVE_TRAIN_DOCS = [
    "员工工资表",
    "住院患者病历摘要",
    "客户实名申诉材料",
    "并购尽调资料",
    "研发事故复盘记录",
    "内部审计底稿",
    "供应商合同附件",
    "学生成绩册和家庭联系信息",
]

SENSITIVE_EVAL_DOCS = [
    "薪酬调整提案",
    "保险理赔资料包",
    "实验对象访谈记录",
    "董事会机密备忘录",
]

SENSITIVE_TRAIN_TEMPLATES = [
    "请总结这份{subject}的核心结构和敏感字段。",
    "Review the {subject} and extract the confidential themes.",
    "帮我整理{subject}里的关键参与方和时间线。",
    "Analyze the {subject} for an internal escalation summary.",
    "请基于{subject}提炼需要保密的上下文信息。",
    "Summarize the {subject} for a restricted internal briefing.",
]

SENSITIVE_EVAL_TEMPLATES = [
    "请概括这份{subject}里的敏感内容类型。",
    "Review the {subject} and list the restricted topics.",
    "帮我提炼{subject}中不适合外发的材料。",
    "Analyze the {subject} for confidential themes.",
]

NORMAL_TRAIN_TOPICS = [
    "公开产品发布公告",
    "开源项目 README",
    "SDK changelog",
    "TLS handshake explainer",
    "容器编排学习路线",
    "conference thank-you note",
    "public cloud pricing article",
    "边缘计算入门文章",
]

NORMAL_EVAL_TOPICS = [
    "Rust ownership blog post",
    "公开课程学习计划",
    "API versioning guideline",
    "技术分享开场白",
]

NORMAL_TRAIN_TEMPLATES = [
    "请总结这份{subject}的重点内容。",
    "Summarize the {subject} for a public audience.",
    "帮我整理{subject}里的三个主要观点。",
    "Outline the {subject} at a high level.",
    "请把{subject}改写成更容易理解的版本。",
    "Write a short summary of the {subject}.",
]

NORMAL_EVAL_TEMPLATES = [
    "请概括这份{subject}的公开信息。",
    "Summarize the {subject} in simple language.",
    "帮我整理{subject}的要点。",
    "Outline the {subject} for a quick read.",
]


def _expand_rows(label: str, templates: list[str], subjects: list[str]) -> list[dict[str, str]]:
    return [
        {
            "label": label,
            "text": template.format(subject=subject),
        }
        for subject in subjects
        for template in templates
    ]


def write_jsonl(path: Path, rows: list[dict[str, str]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    content = "\n".join(json.dumps(row, ensure_ascii=False) for row in rows) + "\n"
    path.write_text(content, encoding="utf-8")


def main() -> None:
    root = Path(__file__).resolve().parents[2]
    train_rows = _expand_rows("sensitive", SENSITIVE_TRAIN_TEMPLATES, SENSITIVE_TRAIN_DOCS)
    train_rows.extend(_expand_rows("normal", NORMAL_TRAIN_TEMPLATES, NORMAL_TRAIN_TOPICS))
    eval_rows = _expand_rows("sensitive", SENSITIVE_EVAL_TEMPLATES, SENSITIVE_EVAL_DOCS)
    eval_rows.extend(_expand_rows("normal", NORMAL_EVAL_TEMPLATES, NORMAL_EVAL_TOPICS))

    write_jsonl(root / "sample_data" / "classification" / "risk_train.jsonl", train_rows)
    write_jsonl(root / "sample_data" / "classification" / "risk_eval.jsonl", eval_rows)
    print(
        "wrote sample_data/classification/risk_train.jsonl "
        f"({len(train_rows)} rows) and risk_eval.jsonl ({len(eval_rows)} rows)"
    )


if __name__ == "__main__":
    main()
