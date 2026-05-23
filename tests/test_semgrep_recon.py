"""Semgrep recon command construction and Pro fallback behavior."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any

import pytest

from openhack import semgrep_recon


def test_command_uses_pro_and_adds_extra_configs(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(semgrep_recon.shutil, "which", lambda name: "semgrep")

    cmd = semgrep_recon._command(["p/default"], use_pro=True)

    assert cmd[:5] == ["semgrep", "--json", "--quiet", "--metrics=off", "--pro"]
    config_values = [
        cmd[index + 1] for index, value in enumerate(cmd) if value == "--config"
    ]
    assert str(semgrep_recon.root() / semgrep_recon.DEFAULT_CONFIG) in config_values
    assert "p/default" in config_values


def test_run_semgrep_recon_falls_back_to_oss_when_pro_fails(
    run_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[list[str]] = []

    def fake_run(cmd: list[str], **_: Any) -> subprocess.CompletedProcess[str]:
        calls.append(cmd)
        if "--pro" in cmd:
            return subprocess.CompletedProcess(
                cmd, 123, stdout="", stderr="Semgrep Pro Engine is unavailable"
            )
        return subprocess.CompletedProcess(
            cmd,
            0,
            stdout=json.dumps(
                {
                    "engine_requested": "OSS",
                    "version": "1.0.0",
                    "results": [],
                    "errors": [],
                }
            ),
            stderr="",
        )

    monkeypatch.setattr(semgrep_recon.shutil, "which", lambda name: "semgrep")
    monkeypatch.setattr(semgrep_recon.subprocess, "run", fake_run)

    result = semgrep_recon.run_semgrep_recon(run_dir, ["p/default"])

    assert len(calls) == 2
    assert "--pro" in calls[0]
    assert "--pro" not in calls[1]
    assert "p/default" in calls[0]
    assert "p/default" in calls[1]
    assert result["engine_requested"] == "OSS"
    assert result["fallback_used"] is True
    assert result["pro_error"] == "Semgrep Pro Engine is unavailable"
    saved = json.loads((run_dir / "recon-output" / "semgrep-results.json").read_text())
    assert saved["engine_requested"] == "OSS"
