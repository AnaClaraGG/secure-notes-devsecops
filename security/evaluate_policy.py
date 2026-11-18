import argparse
import json
import sys
from datetime import date
from pathlib import Path
from typing import Any


EXPECTED_EXIT_CODES = {
    "tests": {0, 1},
    "secret_detection": {0, 1},
    "sca": {0, 1},
    "sast": {0},
    "iac": {0},
    "dast": {0, 1, 2},
}

REPORT_FILES = {
    "secret_detection": "gitleaks.json",
    "sca": "sca.json",
    "sast": "semgrep.json",
    "iac": "trivy-iac.json",
    "dast": "zap.json",
}


def read_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def load_statuses(reports_dir: Path, required: list[str]) -> tuple[dict, list]:
    statuses: dict[str, dict] = {}
    operational_failures: list[dict] = []

    for category in ["tests", *required]:
        status_path = reports_dir / "status" / f"{category}.json"
        if not status_path.is_file():
            operational_failures.append(
                {"category": category, "reason": "arquivo de status ausente"}
            )
            continue

        try:
            status = read_json(status_path)
            exit_code = int(status["tool_exit_code"])
        except (OSError, ValueError, KeyError, TypeError, json.JSONDecodeError) as error:
            operational_failures.append(
                {"category": category, "reason": f"status inválido: {error}"}
            )
            continue

        statuses[category] = status
        if exit_code not in EXPECTED_EXIT_CODES[category]:
            operational_failures.append(
                {
                    "category": category,
                    "reason": f"código operacional inesperado {exit_code}",
                }
            )

    return statuses, operational_failures


def load_reports(
    reports_dir: Path,
    required: list[str],
    operational_failures: list[dict],
) -> dict[str, Any]:
    reports: dict[str, Any] = {}

    for category in required:
        report_path = reports_dir / REPORT_FILES[category]
        if not report_path.is_file() or report_path.stat().st_size == 0:
            operational_failures.append(
                {
                    "category": category,
                    "reason": f"relatório ausente ou vazio: {report_path.name}",
                }
            )
            continue
        try:
            reports[category] = read_json(report_path)
        except (OSError, json.JSONDecodeError) as error:
            operational_failures.append(
                {
                    "category": category,
                    "reason": f"relatório JSON inválido: {error}",
                }
            )

    return reports


def load_exceptions(path: Path) -> tuple[dict[tuple[str, str], dict], list[dict]]:
    try:
        document = read_json(path)
    except (OSError, json.JSONDecodeError) as error:
        return {}, [{"category": "policy", "reason": f"exceções inválidas: {error}"}]

    configuration_errors: list[dict] = []
    exceptions_by_key: dict[tuple[str, str], dict] = {}
    required_fields = {
        "category",
        "finding_id",
        "justification",
        "residual_risk",
        "scope",
        "review_condition",
        "expires_on",
    }

    for exception in document.get("exceptions", []):
        missing = sorted(required_fields - set(exception))
        if missing:
            configuration_errors.append(
                {
                    "category": "policy",
                    "reason": f"exceção incompleta; faltam: {', '.join(missing)}",
                }
            )
            continue
        try:
            expiration = date.fromisoformat(exception["expires_on"])
        except (TypeError, ValueError):
            configuration_errors.append(
                {"category": "policy", "reason": "data de exceção inválida"}
            )
            continue
        if expiration < date.today():
            configuration_errors.append(
                {
                    "category": exception["category"],
                    "reason": f"exceção expirada para {exception['finding_id']}",
                }
            )
            continue
        key = (exception["category"], exception["finding_id"])
        exceptions_by_key[key] = exception

    return exceptions_by_key, configuration_errors


def finding(
    category: str,
    finding_id: str,
    severity: str,
    title: str,
    evidence: str,
) -> dict:
    return {
        "category": category,
        "finding_id": finding_id,
        "severity": severity,
        "title": title,
        "evidence": evidence,
    }


def evaluate_findings(reports: dict[str, Any], policy: dict) -> tuple[list, list]:
    blocking: list[dict] = []
    warnings: list[dict] = []

    for leak in reports.get("secret_detection", []):
        item = finding(
            "secret_detection",
            str(leak.get("RuleID", "unknown-secret")),
            "CRITICAL",
            str(leak.get("Description", "Possível segredo no repositório")),
            f"{leak.get('File', '?')}:{leak.get('StartLine', '?')}",
        )
        (blocking if policy["secret_detection"]["block_on_any_finding"] else warnings).append(item)

    for dependency in reports.get("sca", {}).get("dependencies", []):
        for vulnerability in dependency.get("vulns", []):
            fix_versions = vulnerability.get("fix_versions", [])
            item = finding(
                "sca",
                str(vulnerability.get("id", "unknown-vulnerability")),
                "KNOWN_VULNERABILITY",
                f"{dependency.get('name')} {dependency.get('version')}",
                f"versões corrigidas: {', '.join(fix_versions) or 'nenhuma publicada'}",
            )
            target = blocking if policy["sca"]["block_when_fix_available"] and fix_versions else warnings
            target.append(item)

    for result in reports.get("sast", {}).get("results", []):
        extra = result.get("extra", {})
        severity = str(extra.get("severity", "UNKNOWN")).upper()
        item = finding(
            "sast",
            str(result.get("check_id", "unknown-rule")),
            severity,
            str(extra.get("message", "Achado SAST")),
            f"{result.get('path', '?')}:{result.get('start', {}).get('line', '?')}",
        )
        (blocking if severity in policy["sast"]["blocking_severities"] else warnings).append(item)

    for result in reports.get("iac", {}).get("Results", []) or []:
        for issue in result.get("Misconfigurations", []) or []:
            severity = str(issue.get("Severity", "UNKNOWN")).upper()
            item = finding(
                "iac",
                str(issue.get("ID", "unknown-misconfiguration")),
                severity,
                str(issue.get("Title", "Configuração insegura")),
                str(result.get("Target", "Dockerfile")),
            )
            (blocking if severity in policy["iac"]["blocking_severities"] else warnings).append(item)

    for site in reports.get("dast", {}).get("site", []) or []:
        for alert in site.get("alerts", []) or []:
            risk_code = int(alert.get("riskcode", 0))
            item = finding(
                "dast",
                str(alert.get("pluginid", "unknown-zap-rule")),
                str(alert.get("riskdesc", "UNKNOWN")),
                str(alert.get("alert", "Achado DAST")),
                str(site.get("@name", "alvo da API")),
            )
            (blocking if risk_code in policy["dast"]["blocking_risk_codes"] else warnings).append(item)

    return blocking, warnings


def apply_exceptions(
    blocking: list[dict],
    exceptions_by_key: dict[tuple[str, str], dict],
) -> tuple[list, list]:
    remaining: list[dict] = []
    accepted: list[dict] = []
    for item in blocking:
        exception = exceptions_by_key.get((item["category"], item["finding_id"]))
        if exception is None:
            remaining.append(item)
        else:
            accepted.append({"finding": item, "exception": exception})
    return remaining, accepted


def main() -> int:
    parser = argparse.ArgumentParser(description="Aplica a política DevSecOps")
    parser.add_argument("--reports-dir", default="reports")
    parser.add_argument("--policy", default="security/policy.json")
    parser.add_argument("--exceptions", default="security/exceptions.json")
    args = parser.parse_args()

    reports_dir = Path(args.reports_dir)
    reports_dir.mkdir(parents=True, exist_ok=True)
    try:
        policy = read_json(Path(args.policy))
    except (OSError, json.JSONDecodeError) as error:
        print(f"POLICY_OPERATIONAL_FAILURE: política inválida: {error}")
        return 2

    required = policy["required_analyses"]
    statuses, operational_failures = load_statuses(reports_dir, required)
    test_failures: list[dict] = []
    test_status = statuses.get("tests")
    if test_status and test_status["tool_exit_code"] != 0:
        test_failures.append(
            finding(
                "tests",
                "FUNCTIONAL_TEST_FAILURE",
                "ERROR",
                "Os testes funcionais falharam",
                test_status.get("message", "pytest falhou"),
            )
        )

    reports = load_reports(reports_dir, required, operational_failures)
    if reports.get("sast", {}).get("errors"):
        operational_failures.append(
            {"category": "sast", "reason": "Semgrep registrou erros de análise"}
        )

    exceptions_by_key, exception_errors = load_exceptions(Path(args.exceptions))
    operational_failures.extend(exception_errors)
    blocking, warnings = evaluate_findings(reports, policy)

    dast_status = statuses.get("dast")
    if (
        dast_status
        and dast_status["tool_exit_code"] == 1
        and policy["dast"]["block_on_configured_fail"]
    ):
        blocking.append(
            finding(
                "dast",
                "ZAP_CONFIGURED_FAIL",
                "FAIL",
                "O ZAP acionou uma regra configurada como FAIL",
                dast_status.get("message", "zap-api-scan retornou 1"),
            )
        )

    blocking.extend(test_failures)
    blocking, accepted_exceptions = apply_exceptions(blocking, exceptions_by_key)

    decision = "APPROVED"
    exit_code = 0
    if blocking:
        decision = "BLOCKED_BY_POLICY"
        exit_code = 1
    if operational_failures:
        decision = "BLOCKED_OPERATIONAL_FAILURE"
        exit_code = 2

    summary = {
        "decision": decision,
        "operational_failures": operational_failures,
        "blocking_findings": blocking,
        "warnings": warnings,
        "accepted_exceptions": accepted_exceptions,
    }
    (reports_dir / "policy-summary.json").write_text(
        json.dumps(summary, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )

    print(f"SECURITY_POLICY_DECISION: {decision}")
    print(f"Operational failures: {len(operational_failures)}")
    print(f"Blocking findings: {len(blocking)}")
    print(f"Warnings for review: {len(warnings)}")
    print(f"Accepted exceptions: {len(accepted_exceptions)}")
    for failure in operational_failures:
        print(f"[OPERATIONAL] {failure['category']}: {failure['reason']}")
    for item in blocking:
        print(
            f"[BLOCK] {item['category']} {item['finding_id']} "
            f"({item['severity']}): {item['title']}"
        )
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
