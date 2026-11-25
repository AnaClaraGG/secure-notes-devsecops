"""Apresenta evidências sem imprimir valores de notas, segredos ou URLs de testes."""
import json
import re
import sys
from collections import Counter
from pathlib import Path


def summarize(directory: Path) -> None:
    def read(name):
        return json.loads((directory / name).read_text(encoding="utf-8"))

    policy = read("policy-summary.json")
    print("Decisão", policy["decision"])
    for field in ("blocking_findings", "warnings"):
        for issue in policy[field]:
            print(field, issue["category"], issue["finding_id"], issue["severity"], issue["title"])
    print("Dependências", [(d["name"], d["version"]) for d in read("sca.json")["dependencies"]])
    for target in read("trivy-iac.json").get("Results", []):
        print("IaC", target["Target"], target.get("MisconfSummary"))
    print("Arquivos SAST", read("semgrep.json").get("paths", {}).get("scanned", []))
    print("Registros de segredo", len(read("gitleaks.json")))
    log = directory / "dast-app.log"
    requests = Counter()
    if log.is_file():
        for method, path, code in re.findall(r'"(GET|POST) (/[^ ?"]*)[^"]* HTTP/[0-9.]+" (\d{3})', log.read_text(errors="replace")):
            if re.fullmatch(r"/notes/\d+", path):
                path = "/notes/{id}"
            if path in {"/notes", "/notes/{id}", "/health", "/openapi.json"}:
                requests[method, path, code] += 1
    for (method, path, code), count in sorted(requests.items()):
        print("HTTP", method, path, code, count)


if __name__ == "__main__":
    summarize(Path(sys.argv[1]))
