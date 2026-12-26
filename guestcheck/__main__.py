"""CLI: python -m guestcheck <sfdx-source-dir> [--json] [-o report.md]

Reads metadata files only. It never connects to an org and never reads record data.
Exit code: 3 if the check could not run (folder or guest profile missing), else 2 if any 高 finding,
1 if any 中 finding, 0 otherwise.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from dataclasses import asdict
from datetime import date

from . import checks, model

INCOMPLETE_MESSAGE = ("点検できませんでした：ゲストユーザーライセンスのプロファイルが見つかりません。"
                      "ゲストへの公開範囲は判定していないので、「問題なし」ではありません。"
                      "サイトのゲストプロファイルを含めて取得し直してください。")


def incomplete_reason(org: model.Org) -> str | None:
    """Why the guest checks could not run, or None when they could."""
    return None if org.guest_profiles else INCOMPLETE_MESSAGE


def render_markdown(org: model.Org, findings: list[checks.Finding]) -> str:
    counts = {s: sum(1 for f in findings if f.severity == s) for s in ("高", "中", "情報")}
    lines = [
        "# ゲストユーザー設定 点検レポート",
        "",
        f"- 点検日: {date.today().isoformat()}",
        f"- 対象: {os.path.basename(os.path.abspath(org.root))}",
        f"- ゲストプロファイル: {', '.join(p.name for p in org.guest_profiles) or 'なし'}",
        f"- 結果: 高 {counts['高']} 件 / 中 {counts['中']} 件 / 情報 {counts['情報']} 件",
        "",
        "> このレポートは、入力したメタデータに対して決まった項目を点検した結果です。安全であることの保証ではありません。",
        "> レコードのデータには触れていません。",
        "",
    ]
    reason = incomplete_reason(org)
    if reason:
        lines += [f"**{reason}**", ""]
    for sev in ("高", "中", "情報"):
        group = [f for f in findings if f.severity == sev]
        if not group:
            continue
        lines += [f"## 重要度：{sev}", ""]
        for f in group:
            lines += [
                f"### [{f.check_id}] {f.title}",
                f"- 対象: {f.target}",
                f"- 内容: {f.detail}",
                f"- 対処の目安: {f.fix}",
                f"- ファイル: {os.path.relpath(f.path, org.root)}",
                f"- 根拠: {f.source}",
                "",
            ]
    lines += ["## 手動で確認する項目", ""] + [f"- {c}" for c in checks.MANUAL_CHECKS] + [""]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="guestcheck", description="Salesforce ゲストユーザー設定の点検（読み取り専用）")
    ap.add_argument("source", help="sf project retrieve などで取得したメタデータのフォルダ")
    ap.add_argument("--json", action="store_true", help="JSON で出力する")
    ap.add_argument("-o", "--output", help="レポートの保存先")
    args = ap.parse_args(argv)

    if not os.path.isdir(args.source):
        print(f"フォルダが見つかりません: {args.source}", file=sys.stderr)
        return 3
    org = model.load(args.source)
    findings = checks.run(org)
    reason = incomplete_reason(org)
    if args.json:
        payload = {"status": "incomplete" if reason else "ok", "message": reason or "",
                   "findings": [asdict(f) for f in findings]}
        text = json.dumps(payload, ensure_ascii=False, indent=2)
    else:
        text = render_markdown(org, findings)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(text)
    else:
        print(text)
    if reason:
        return 3
    if any(f.severity == "高" for f in findings):
        return 2
    if any(f.severity == "中" for f in findings):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
