# Checklist de entrega — INE5429 DevSecOps

Este checklist acompanha os requisitos do trabalho e separa implementação,
evidências experimentais, análise crítica e arquivos de entrega.

**Atualização de 01/12/2026.** O [PDF](relatorio.pdf) documenta o incidente operacional real da execução 2, a recuperação nas execuções 3 e 4 e o bloqueio por política na execução 5. Na principal, a execução 6 revalidou a cópia corrigida com a mesma regra de IaC e aprovou o job. Os [trechos selecionados](evidencias/ci-6.txt) registram a decisão e identificam o artefato publicado. A simulação manual, as capturas de tela e o arquivamento local de relatórios brutos são sugestões complementares de documentação.

## 1. Aplicação e ambiente

- [x] Disponibilizar uma API HTTP funcional.
- [x] Implementar fluxo com entrada, processamento e resultado observável.
- [x] Persistir anotações em banco SQLite.
- [x] Declarar as dependências e suas versões em `requirements.txt`.
- [x] Disponibilizar um `Dockerfile` analisável.
- [x] Executar o container com usuário sem privilégios.
- [x] Criar testes automatizados para o fluxo funcional.
- [ ] Registrar no relatório o sistema operacional, versões de Python e Docker e plataforma de CI/CD.
- [x] Identificar no relatório o commit exato usado como versão final analisada.
- [x] Demonstrar no relatório o fluxo `POST /notes` seguido de `GET /notes/{id}`.

## 2. Execução válida das cinco categorias

- [x] Configurar Secret Detection com Gitleaks e histórico Git completo.
- [x] Configurar SCA com pip-audit sobre `requirements.txt`.
- [x] Configurar SAST com Semgrep para Python e regras de segurança.
- [x] Configurar IaC Scanning com Trivy sobre o Dockerfile.
- [x] Configurar DAST com OWASP ZAP a partir do OpenAPI.
- [x] Corrigir a inicialização da aplicação e a comunicação Docker do DAST.
- [x] Confirmar no GitHub Actions uma execução normal do commit corrigido.
- [ ] Confirmar que `dast-health.json` contém uma resposta válida.
- [ ] Confirmar que `dast-openapi.json` contém os endpoints da API.
- [ ] Confirmar que o ZAP gerou `zap.json`, `zap.html` e `zap.md` não vazios.
- [ ] Baixar e preservar o artefato completo dessa execução.
- [x] Registrar URL, número da execução, data, commit e decisão final.
- [ ] Capturar uma imagem legível da execução válida das cinco categorias.

## 3. Política final de bloqueio

- [x] Versionar a política em `security/policy.json`.
- [x] Exigir a execução válida das cinco categorias.
- [x] Bloquear segredos detectados pelo Gitleaks.
- [x] Bloquear dependências vulneráveis com correção publicada.
- [x] Bloquear achados SAST de severidade `ERROR`.
- [x] Bloquear IaC de severidade `HIGH` ou `CRITICAL`.
- [x] Bloquear DAST de alto risco ou regra configurada como `FAIL`.
- [x] Diferenciar violação de segurança de falha operacional.
- [x] Documentar por que cada limiar foi escolhido para esta aplicação.
- [x] Confirmar que os scanners podem continuar coletando resultados, mas que a decisão final preserva os bloqueios.

## 4. Demonstração de falha operacional

- [x] Implementar a opção manual `simulate_dast_failure`.
- [ ] Executar manualmente o workflow com `simulate_dast_failure=true`.
- [x] Confirmar a decisão `BLOCKED_OPERATIONAL_FAILURE`.
- [x] Confirmar que o processo final retorna código `2`.
- [x] Guardar `policy-summary.json`, `status/dast.json` e logs da execução.
- [ ] Capturar uma imagem da decisão final.
- [x] Explicar que um alvo inacessível não representa uma análise sem vulnerabilidades.
- [x] Executar novamente sem a simulação e comprovar que o DAST continua ativo e válido.

## 5. Ciclo obrigatório: detectar, bloquear, corrigir e revalidar

- [x] Criar uma branch de experimento, sem tornar a `main` insegura.
- [x] Introduzir uma condição IaC intencional, segura e identificada, com a cópia estática declarando `USER root`.
- [x] Executar o pipeline com o Dockerfile inseguro.
- [x] Confirmar o achado do Trivy e sua severidade.
- [x] Confirmar que a decisão global é `BLOCKED_BY_POLICY`, e não aprovada.
- [ ] Guardar o relatório do Trivy e o `policy-summary.json` da execução bloqueada.
- [x] Registrar o commit vulnerável e a URL da execução.
- [x] Capturar o trecho do Dockerfile vulnerável e o log do bloqueio.
- [x] Restaurar `USER appuser` sem alterar ou desabilitar a regra do Trivy.
- [x] Executar novamente o pipeline com a correção.
- [x] Confirmar que o achado deixou de existir.
- [x] Confirmar que a mesma política e o mesmo controle continuam ativos.
- [ ] Guardar o relatório e a decisão final da execução corrigida.
- [x] Produzir um diff comparável do Dockerfile antes e depois.
- [x] Explicar o impacto de executar a aplicação como root no container.

## 6. Análise crítica dos resultados

- [x] Criar uma tabela com ferramenta, versão, alvo, resultado, decisão e limitação.
- [x] Registrar as versões de todas as dependências analisadas pelo pip-audit.
- [x] Analisar os resultados do Gitleaks e a cobertura do histórico Git.
- [x] Analisar os resultados do pip-audit e suas limitações.
- [x] Analisar os resultados e erros do Semgrep.
- [x] Analisar os resultados do Trivy, incluindo o experimento IaC.
- [x] Identificar os endpoints alcançados pelo ZAP.
- [x] Explicar as limitações do DAST baseado em OpenAPI.
- [x] Classificar achados selecionados como falso positivo, não aplicável ou risco aplicável, quando houver evidência.
- [x] Não classificar risco aceito como falso positivo.
- [x] Dar tratamento ou justificativa aos demais riscos relevantes.
- [x] Explicar que a ausência de alertas não comprova segurança total.

## 7. Exceções e fail-open

- [x] Manter as exceções versionadas em `security/exceptions.json`.
- [x] Validar campos obrigatórios e expiração de exceções.
- [x] Declarar no relatório que nenhuma exceção foi usada, caso o arquivo continue vazio.
- [ ] Se uma exceção for necessária, registrar identificador, justificativa, risco residual, alcance, controle compensatório, revisão e prazo.
- [x] Confirmar que nenhuma exceção impede a execução das cinco categorias.

## 8. Relatório em PDF

- [x] Criar capa e identificação da disciplina e da estudante.
- [x] Descrever aplicação, arquitetura, tecnologias e ambiente.
- [x] Identificar a versão final por commit.
- [x] Apresentar tabela de cobertura das cinco categorias.
- [x] Explicar configurações, alvos, evidências e limitações.
- [x] Apresentar a política e justificar os critérios de bloqueio.
- [x] Apresentar a falha operacional observada na execução 2 e o código de saída do avaliador.
- [x] Apresentar o bloqueio real por violação da política.
- [x] Apresentar o ciclo antes e depois da correção.
- [x] Fazer análise crítica e priorização dos achados.
- [x] Documentar exceções ou declarar que não foram utilizadas.
- [x] Informar código reutilizado, fontes consultadas e uso de inteligência artificial.
- [x] Revisar se as imagens e trechos de log estão legíveis e explicados.
- [x] Remover credenciais, dados pessoais e informações desnecessárias.
- [x] Exportar e revisar visualmente o PDF final.

## 9. ZIP de entrega

- [x] Incluir `.github/workflows/devsecops.yml`.
- [x] Incluir `security/policy.json` e `security/exceptions.json`.
- [x] Incluir `security/zap-rules.conf`.
- [x] Incluir todos os scripts de `security/scripts/`.
- [x] Incluir `security/evaluate_policy.py` e `security/write_status.py`.
- [x] Incluir o Dockerfile e os trechos ou diff usados na correção.
- [x] Incluir evidências selecionadas das três execuções principais.
- [x] Incluir um arquivo indicando commits e URLs das execuções.
- [x] Não incluir `.venv`, caches, dependências instaladas, banco local ou imagens Docker.
- [x] Não incluir credenciais, tokens ou dados pessoais.
- [x] Abrir o ZIP final e conferir se nenhum arquivo necessário está ausente.

## 10. Conferência final

- [x] Executar `pytest -q` e confirmar todos os testes aprovados.
- [x] Confirmar uma execução final válida e aprovada do pipeline.
- [x] Confirmar que as evidências correspondem aos commits informados.
- [x] Confirmar que o professor terá acesso ao repositório privado ou que o ZIP é autossuficiente.
- [ ] Conferir o prazo no Moodle.
- [ ] Enviar o PDF e o ZIP no Moodle.
- [ ] Baixar os arquivos enviados e verificar se abrem corretamente.

## Evidências mínimas a preservar

1. Execução normal com as cinco análises válidas.
2. Execução com `BLOCKED_OPERATIONAL_FAILURE`.
3. Execução insegura com `BLOCKED_BY_POLICY`.
4. Execução posterior à correção, mantendo os controles ativos.

