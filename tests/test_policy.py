import json
import subprocess
import sys
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[1]
POLICY_SCRIPT = PROJECT_ROOT / "security" / "evaluate_policy.py"
POLICY = PROJECT_ROOT / "security" / "policy.json"
EXCEPTIONS = PROJECT_ROOT / "security" / "exceptions.json"


def write_json(path: Path, content) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(content), encoding="utf-8")


def create_valid_reports(directory: Path) -> None:
    categories = ["tests", "secret_detection", "sca", "sast", "iac", "dast"]
    for category in categories:
        write_json(
            directory / "status" / f"{category}.json",
            {"category": category, "tool_exit_code": 0, "message": "ok"},
        )

    write_json(directory / "gitleaks.json", [])
    write_json(directory / "sca.json", {"dependencies": []})
    write_json(directory / "semgrep.json", {"results": [], "errors": []})
    write_json(directory / "trivy-iac.json", {"Results": []})
    write_json(directory / "zap.json", {"site": []})


def run_policy(reports: Path) -> subprocess.CompletedProcess:
    return subprocess.run(
        [
            sys.executable,
            str(POLICY_SCRIPT),
            "--reports-dir",
            str(reports),
            "--policy",
            str(POLICY),
            "--exceptions",
            str(EXCEPTIONS),
        ],
        check=False,
        capture_output=True,
        text=True,
    )


def test_policy_approves_valid_reports_without_blocking_findings(tmp_path):
    create_valid_reports(tmp_path)

    result = run_policy(tmp_path)

    assert result.returncode == 0
    assert "SECURITY_POLICY_DECISION: APPROVED" in result.stdout


def test_policy_blocks_high_iac_finding(tmp_path):
    create_valid_reports(tmp_path)
    write_json(
        tmp_path / "trivy-iac.json",
        {
            "Results": [
                {
                    "Target": "Dockerfile",
                    "Misconfigurations": [
                        {
                            "ID": "DS-TEST-001",
                            "Severity": "HIGH",
                            "Title": "Container executa como root",
                        }
                    ],
                }
            ]
        },
    )

    result = run_policy(tmp_path)

    assert result.returncode == 1
    assert "SECURITY_POLICY_DECISION: BLOCKED_BY_POLICY" in result.stdout


def test_policy_distinguishes_missing_report_as_operational_failure(tmp_path):
    create_valid_reports(tmp_path)
    (tmp_path / "zap.json").unlink()

    result = run_policy(tmp_path)

    assert result.returncode == 2
    assert "SECURITY_POLICY_DECISION: BLOCKED_OPERATIONAL_FAILURE" in result.stdout
