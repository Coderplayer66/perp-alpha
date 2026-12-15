#!/usr/bin/env python3
"""Export sanitized read-only dashboard bundle for GitHub Pages (`docs/` or `gh-pages`).

Zero-port public telemetry architecture:
- Keeps VPS firewall strictly SSH-22-only (no port 80/443, no Azure DNS exposed).
- Exports `index.html` + sanitized `data/overview.json` (read_only=True, zero PII/secrets).
- Optional `--publish-dir` or cron on VPS pushes updates to an orphan `gh-pages` branch
  so `https://<username>.github.io/<repo>/` stays live 24x7 without polluting `main` history.
"""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from perp_alpha.dashboard.server import INDEX_HTML_PATH, build_overview_payload


def export_static_bundle(
    *,
    out_dir: Path,
    runtime_dir: Path,
    config_path: Path,
    backtest_json_path: Path | None = None,
) -> dict:
    """Write static `index.html`, `.nojekyll`, and `data/overview.json`."""
    out_dir.mkdir(parents=True, exist_ok=True)
    data_dir = out_dir / "data"
    data_dir.mkdir(parents=True, exist_ok=True)

    payload = build_overview_payload(
        runtime_dir=runtime_dir,
        config_path=config_path,
        backtest_json_path=backtest_json_path,
        read_only=True,
    )
    shutil.copy2(INDEX_HTML_PATH, out_dir / "index.html")
    (out_dir / ".nojekyll").write_text("", encoding="utf-8")
    (data_dir / "overview.json").write_text(
        json.dumps(payload, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )
    return payload


def publish_to_gh_pages(
    *,
    remote_url: str,
    branch: str,
    runtime_dir: Path,
    config_path: Path,
    backtest_json_path: Path | None = None,
) -> None:
    """Force-push a single clean commit to an orphan `gh-pages` branch (zero repo bloat)."""
    with tempfile.TemporaryDirectory() as tmp:
        stage = Path(tmp) / "site"
        export_static_bundle(
            out_dir=stage,
            runtime_dir=runtime_dir,
            config_path=config_path,
            backtest_json_path=backtest_json_path,
        )
        cmds = [
            ["git", "init", "-b", branch],
            ["git", "config", "user.name", "PerpAlpha Telemetry Bot"],
            ["git", "config", "user.email", "telemetry@users.noreply.github.com"],
            ["git", "add", "."],
            ["git", "commit", "-m", "telemetry: refresh live 3-venue paper snapshot"],
            ["git", "remote", "add", "origin", remote_url],
            ["git", "push", "--force", "origin", branch],
        ]
        for cmd in cmds:
            subprocess.run(cmd, cwd=stage, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)


def main() -> int:
    root = Path(__file__).resolve().parents[1]
    parser = argparse.ArgumentParser(description="Export PerpAlpha static dashboard for GitHub Pages.")
    parser.add_argument("--out-dir", type=Path, default=root / "docs")
    parser.add_argument("--runtime-dir", type=Path, default=root / ".runtime")
    parser.add_argument("--config", type=Path, default=root / "config" / "portfolio_30k_template.yaml")
    parser.add_argument("--backtest-json", type=Path, default=root / "docs" / "evidence" / "backtest_365d_3venues.json")
    parser.add_argument("--push-gh-pages", type=str, default="", help="Git remote URL to force-push orphan gh-pages branch")
    parser.add_argument("--branch", type=str, default="gh-pages")
    args = parser.parse_args()

    if args.push_gh_pages:
        publish_to_gh_pages(
            remote_url=args.push_gh_pages,
            branch=args.branch,
            runtime_dir=args.runtime_dir,
            config_path=args.config,
            backtest_json_path=args.backtest_json,
        )
        print(f"Published live telemetry snapshot to {args.push_gh_pages} ({args.branch})")
        return 0

    payload = export_static_bundle(
        out_dir=args.out_dir,
        runtime_dir=args.runtime_dir,
        config_path=args.config,
        backtest_json_path=args.backtest_json,
    )
    print(f"Exported GitHub Pages bundle to {args.out_dir} (mode={payload['mode']}, read_only={payload['read_only']})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
