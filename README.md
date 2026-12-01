# Secure Notes API

API HTTP pequena criada para demonstrar um pipeline automatizado de DevSecOps
na disciplina INE5429 — Segurança em Computação.

## Fluxo funcional

1. O cliente envia um título e um conteúdo para `POST /notes`.
2. A API valida os campos com Pydantic.
3. A aplicação grava a anotação no SQLite usando consulta parametrizada.
4. A API devolve o identificador e os dados persistidos.
5. O resultado pode ser consultado em `GET /notes/{id}`.

## Execução local

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements-dev.txt
pytest -q
uvicorn app.main:app --reload
```

A documentação interativa fica em `http://127.0.0.1:8000/docs`.

## Execução com Docker

```bash
docker build -t secure-notes .
docker run --rm -p 8000:8000 secure-notes
```

O container executa a aplicação com um usuário sem privilégios de root e
mantém o banco em `/data/notes.db`.

## Controles do pipeline

| Categoria | Ferramenta | Alvo | Regra de bloqueio |
| --- | --- | --- | --- |
| Secret Detection | Gitleaks 8.30.1 | Arquivos e histórico Git | Qualquer segredo detectado |
| SCA | pip-audit 2.10.1 | Versões de `requirements.txt` | Vulnerabilidade conhecida com correção publicada |
| SAST | Semgrep 1.185.0 | Código Python de `app/` | Resultado de severidade `ERROR` |
| IaC Scanning | Trivy 0.76.2 | Dockerfile e contexto Docker | Severidades `HIGH` ou `CRITICAL` |
| DAST | OWASP ZAP 2.17.0 | API em execução e OpenAPI | Risco alto ou regra configurada como `FAIL` |

As ferramentas gravam relatórios em `reports/` e cedem a decisão ao script
`security/evaluate_policy.py`. Ele reprova a execução quando existe violação
da política ou quando uma análise obrigatória não foi concluída de forma válida.

## Falha operacional controlada

O acionamento manual do workflow possui a opção `simulate_dast_failure`.
Quando ativada, o teste de prontidão aponta para a porta 9999. O pipeline deve
terminar como `BLOCKED_OPERATIONAL_FAILURE`, demonstrando que um alvo
inacessível não é interpretado como ausência de vulnerabilidades.

## Exceções

As exceções ficam em `security/exceptions.json`. Cada exceção precisa informar:

- categoria e identificador exato do achado;
- justificativa técnica;
- risco residual;
- alcance;
- condição de revisão;
- data de expiração no formato `AAAA-MM-DD`.

Exceções incompletas ou expiradas são tratadas como falha de configuração.

## Evidências

Ao final de cada execução, o GitHub Actions preserva por 30 dias:

- relatórios JSON das cinco categorias;
- relatório HTML e Markdown do ZAP;
- resultado dos testes;
- `policy-summary.json` com a decisão final e sua justificativa.

## Relatório individual e experimento de IaC

O [relatório em PDF](docs/relatorio.pdf) reúne as decisões do pipeline, o fluxo funcional e a análise dos sete avisos da coleta de referência. Também estão disponíveis o [fonte LaTeX](docs/relatorio.tex), os [registros selecionados](docs/evidencias/) e o [guia de conferência](docs/LEIA-ME.md).

A [execução 5](https://github.com/AnaClaraGG/secure-notes-devsecops/actions/runs/45720279332) mostra o bloqueio real do Dockerfile experimental. A cópia corrigida está em `experimento/usuario/Dockerfile`. Na [execução 6](https://github.com/AnaClaraGG/secure-notes-devsecops/actions/runs/46569686979), o Trivy analisou novamente a configuração e o avaliador aprovou o job com zero achados bloqueantes e sete avisos para revisão.
