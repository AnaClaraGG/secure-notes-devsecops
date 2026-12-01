# Conferência do trabalho individual

O relatório é fornecido em PDF e em LaTeX. No ZIP, a pasta `configuracao-ci-5/` contém a aplicação, o workflow e todos os seus auxiliares exatamente como na execução bloqueada, inclusive a cópia estática de teste. A pasta `correcao-local/` contém o único arquivo a substituir nessa revisão. `evidencias/` reúne os registros selecionados. No diretório de trabalho local, o arquivo corrigido fica em `experimento/usuario/Dockerfile` e os registros em `docs/evidencias/`.

## Evidências existentes

| Execução | O que conferir |
|---|---|
| [2](https://github.com/AnaClaraGG/secure-notes-devsecops/actions/runs/44390978832) | Alvo DAST inacessível, retorno 3, relatório ausente, decisão operacional e saída 2. Os dois JSONs arquivados são cópias do artefato dessa execução. |
| [3](https://github.com/AnaClaraGG/secure-notes-devsecops/actions/runs/44400175698) | Após a alteração da prontidão e da comunicação, a política aprova. |
| [4](https://github.com/AnaClaraGG/secure-notes-devsecops/actions/runs/44403216521) | Referência da principal. A decisão final aprova com sete avisos. O resumo completo dos seus avisos, dependências e requisições também foi impresso ao final do job 5 a partir de seu artefato. |
| [5](https://github.com/AnaClaraGG/secure-notes-devsecops/actions/runs/45720279332) | Trivy aponta DS-0002 HIGH na cópia de teste e o avaliador retorna 1. O job falhou. A cópia com root serviu apenas à análise estática. |

A correção local troca `USER root` por `USER appuser`. O arquivo `comparacao-local.txt` confirma a equivalência das instruções com o Dockerfile principal previamente aprovado. A nova execução do CI sobre a correção segue pendente. O arquivo `ci-5.txt` inclui dois blocos com títulos “Decisão”. O primeiro corresponde à execução 5 e o segundo à recuperação do artefato histórico da execução 4.

## Repetir a análise IaC em diretórios temporários

Os comandos abaixo partem do diretório do ZIP **já extraído** e exigem Bash, Python 3 e Docker com acesso ao serviço. A primeira execução precisa de acesso à imagem do Trivy e às regras. O Dockerfile usado pela aplicação está na raiz de cada caso. A cópia de teste fica no subdiretório `experimento/usuario/`.

```bash
ensaios=$(mktemp -d)
for caso in antes depois; do
    mkdir -p "$ensaios/$caso/experimento/usuario"
    cp configuracao-ci-5/Dockerfile "$ensaios/$caso/"
done
cp configuracao-ci-5/experimento/usuario/Dockerfile "$ensaios/antes/experimento/usuario/"
cp correcao-local/experimento/usuario/Dockerfile "$ensaios/depois/experimento/usuario/"

for caso in antes depois; do
    docker run --rm -v "$ensaios/$caso:/workspace:ro" -w /workspace \
        aquasec/trivy:0.76.2 config --exit-code 0 --format json /workspace \
        > "$ensaios/$caso.json" || break
done

python3 - "$ensaios" <<'PY'
import json, sys
from pathlib import Path
root = Path(sys.argv[1])
for case in ("antes", "depois"):
    results = json.loads((root / f"{case}.json").read_text())["Results"]
    target = next(r for r in results if r["Target"].endswith("experimento/usuario/Dockerfile"))
    assert target["MisconfSummary"]["Successes"] > 0
    hits = [m for m in target.get("Misconfigurations", []) or []
            if m["ID"] in {"DS-0002", "AVD-DS-0002"} and m["Severity"] == "HIGH"]
    print(case, target["Target"], target["MisconfSummary"], "DS-0002 HIGH:", len(hits))
    assert bool(hits) == (case == "antes")
PY
```

O Trivy foi configurado para gravar JSON e retornar zero quando a análise termina. A política lê o conteúdo. Para repetir a **decisão** com dados reais sem refazer as outras categorias, baixe `security-reports-5` na página da execução 5, extraia-o e informe abaixo o diretório que contém `policy-summary.json`. O exemplo conserva o artefato original. A reaplicação combina a nova análise de IaC com os resultados históricos das demais verificações.

```bash
read -r -p 'Diretório absoluto dos relatórios extraídos da execução 5: ' origem
(
    set -eu
    test -s "$origem/policy-summary.json"
    for caso in antes depois; do
        destino="$ensaios/politica-$caso"
        mkdir "$destino"
        cp -R "$origem/." "$destino/"
        cp "$ensaios/$caso.json" "$destino/trivy-iac.json"
        codigo=0
        python3 configuracao-ci-5/security/evaluate_policy.py \
            --reports-dir "$destino" \
            --policy configuracao-ci-5/security/policy.json \
            --exceptions configuracao-ci-5/security/exceptions.json || codigo=$?
        if [ "$caso" = antes ]; then test "$codigo" -eq 1; else test "$codigo" -eq 0; fi
    done
)
```

Para confirmar a revalidação **integral** na branch do experimento, a próxima execução deve analisar a versão corrigida com o mesmo workflow e as cinco ferramentas. Conferir o alvo efetivamente analisado no JSON do Trivy, a ausência de DS-0002 e a decisão global em `policy-summary.json`. Outras vulnerabilidades conhecidas ou mudanças nas bases podem alterar a decisão de uma coleta futura.

## Reexecutar os testes e compilar o PDF

Na pasta `configuracao-ci-5/`, criar um ambiente Python, instalar `requirements-dev.txt` e rodar `python -m pytest -q`. A suíte usa SQLite temporário e inclui o fluxo POST seguido de GET. Para compilar o relatório, executar `latexmk -pdf -interaction=nonstopmode -halt-on-error relatorio.tex` a partir da pasta que contém o fonte. O documento é autossuficiente.
