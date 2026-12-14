# LogInsight | Da ocorrência à investigação entre fontes

Proposta para a versão 0.19.1 · Referência de código `fce7a8b` · 14 de dezembro de 2026

**Primeira entrega recomendada** — abrir um indício no Resumo e responder, sem escrever SQL, a quatro perguntas. O que aconteceu? O que veio antes e depois? Quantos registros estão fora da análise por falta de informação? Que evidência mudaria a conclusão?

O [protótipo de navegação](prototipos/evidencias-relacionadas.html) usa exemplos sintéticos de identidade, processamento de pedidos e alteração de arquivos. Abra o HTML localmente. A proposta não modifica o executável, as regras, os modelos, os índices ou os casos salvos.

## 1. Onde investir primeiro

| Ordem | Entrega e resultado para quem investiga | Esforço relativo | Dependência |
|---|---|---|---|
| 1 | **Cobertura na própria conclusão.** Mostrar o universo, os elegíveis, os descartados por motivo e os registros que ficaram de fora. | Pequeno a médio | Contadores de leitura e elegibilidade por regra |
| 2 | **Etapas e papéis.** Distinguir tentativa, validação, sessão, autorização, execução e efeito. | Médio | Adaptadores semânticos versionados |
| 3 | **Seguir um identificador.** Reconstruir ciclos, mesmo quando a chave muda entre sistemas. | Médio | Escopo de identidade, tempo e referências originais |
| 4 | **Descobrir repetições entre fontes.** Detectar grupos que passam pelas mesmas etapas na mesma ordem. | Médio a alto | Etapas normalizadas e referência histórica comparável |
| 5 | **Inventário de evidências.** Importar registros de execução, alterações de objetos e vínculos de rede junto dos logs. | Médio para exportações, alto para binários | Contrato comum de evidência e leitura limitada |
| 6 | **Análise forense opcional.** Abrir contêineres e interpretar memória com validação independente. | Alto | Isolamento, limites, leitores por formato e testes de robustez |

A ordem favorece análises que já podem usar dados aceitos pelo produto. As estimativas são relativas, sem compromisso de prazo. O suporte binário pode avançar em paralelo após definir o contrato de evidência.

## 2. O que encontrei no código

A revisão foi estática, complementada por recontagem independente de tabelas de evidências. Uma seleção por IP, por exemplo, mede a disponibilidade de uma coluna. Não equivale a medir a taxa de detecção do aplicativo.

| Ponto de partida no repositório | Capacidade observada | Lacuna a fechar |
|---|---|---|
| `src-tauri/src/sources.rs`, `visit_evtx_file`, linhas 4143–4175 | Leitura EVTX, RecordID e contagem interna de erros | Se ao menos um registro for lido, o retorno dessa função não informa quantos falharam. Expor erros parciais, interrupção por limite e o denominador conhecido. |
| `sources.rs`, `parse_event_xml`, linhas 4204–4258 | Preserva XML e campos nomeados de EventData | Nesse caminho, folhas de UserData entram na mensagem. Extrair também campos por caminho, inclusive repetidos, e preservar identificadores de atividade, processo e thread do emissor separados dos do objeto observado. Verificar paridade com `sources/xml_log.rs`. |
| `entities.rs`, `action_outcome`, linhas 781–812 | Interpreta códigos por contexto | 4648 sai com sucesso e 4776 compartilha a ação de logon. Distinguir tentativa com credencial declarada, resultado da validação e criação de sessão. Auditar também solicitação de acesso versus acesso consumado. |
| `investigation.rs`, `Population::observe`, regras nas linhas 948–951 e 1072 | Análise populacional, tentativas distribuídas por IP e falhas seguidas de sucesso | As duas consultas exigem origem preenchida. Acrescentar análises independentes por destino, conta e estação. A regra atual por IP continua útil quando a origem é conhecida. |
| `investigation.rs`, linhas 1073–1079 | Políticas explícitas de lacunas temporais e sequência | Acrescentar diagnóstico automático na leitura, antes dos filtros. Ordenação cronológica e ordem física respondem a perguntas diferentes. |
| `security_normalize.rs`, linhas 412–421, 664–679 e 699–714 | Normaliza sessão e logon, ajusta a origem na criação de processo | Guardar todos os papéis tipados em paralelo. A escolha de um primeiro alias pode esconder a sessão de quem pediu uma ação sobre outra conta. |
| `operational.rs`, `bridges`, linha 624, e `journeys.rs` | Travessia entre identificadores, caminhos e comparação de operações | A consulta de pontes inspecionada termina em falha e limita os resultados. Permitir partir também de sucesso, mudança rara ou objeto escolhido, com candidatos paginados e ambiguidades visíveis. |
| `process_tree.rs`, `security_packs.rs`, `security_hunts.rs`, `security_results.rs` | Árvore sensível a PID ambíguo, pacotes de correlação, caças, fatos e grafo | Reaproveitar o modelo em outros objetos. Mostrar vínculo, alternativa, intervalo e motivo da decisão ao lado de cada etapa. |
| `frontend/operational.js`, `investigation.js`, `journeys.js`, `case-evidence-*.js` | Resumo investigável, hipóteses, jornadas e preservação | Usar uma mesma seleção entre telas e salvar também as lacunas e contraexemplos. Evitar outra página de indicadores desconectada. |

Antes de alterar o produto, congelar exemplos de comportamento atual. Há regras de segurança, perfis locais e políticas configuráveis que podem apontar o mesmo fato por outro caminho. A lacuna de uma consulta não significa ausência de detecção em todo o produto.

## 3. O fluxo na interface

**Ao importar.** Exibir uma faixa por fonte, subdividida por ativo e canal. Distinguir intervalo observado, intervalo declarado, trecho sem registros, leitura parcial e período sem coleta conhecida. Um arquivo vazio, uma hora sem atividade e uma falha do leitor precisam de mensagens distintas. Oferecer ajuste de fuso com prévia e preservar o horário bruto.

**Ao abrir o Resumo.** Dar prioridade a três tipos de indício. Uma mudança com consequência observável, uma sequência rara que se repete e uma conclusão prejudicada pela falta de dados. Cada cartão mostra evidência, impacto, grau de vínculo e cobertura em campos separados.

**Ao selecionar um ponto.** Abrir uma faixa temporal por fonte com zoom, tabela sincronizada e painel lateral. Um clique mostra o evento. Um segundo mostra conexões diretas pelo identificador. O analista pode expandir uma etapa por vez, ver as alternativas e voltar sem perder a posição. Vínculos temporais usam traço descontínuo e nunca recebem a mesma aparência dos vínculos exatos.

**Ao investigar.** Oferecer quatro ações no próprio detalhe.

- **Ver excluídos** inverte o motivo de exclusão sem alterar a análise original.
- **Seguir objeto** apresenta antes e depois, quem pediu, quem executou e quem foi afetado.
- **Comparar com rotina** abre a mesma combinação em horários, pares e volumes comparáveis.
- **O que falta?** mostra o campo, o ativo e o intervalo que ajudariam a decidir entre as duas hipóteses principais.

**Ao guardar.** Congelar o recorte, parâmetros, versão do leitor e da regra, referências, valores originais e transformados, intervalos ausentes e alternativas. Exportar imagem da visualização, CSV verificável e texto curto. Diferenciar captura original, visualização reconstruída e interpretação do analista. Reabrir o achado deve reproduzir a seleção ou indicar qual fonte mudou.

### Qual gráfico responde a qual pergunta

| Pergunta | Visualização e interação |
|---|---|
| Que parte do conjunto a regra conseguiu avaliar? | Barras por campo e motivo de exclusão. Mostrar números absolutos e denominador. Clicar na parte ausente. |
| Quando a atividade passou de um sistema a outro? | Faixas por ativo e fonte, áreas hachuradas fora da coleta e intervalos de incerteza. Agrupar picos sem ocultar eventos raros. |
| Quem repetiu a mesma sequência? | Matriz de entidade × etapa, ordenada pela primeira ocorrência. Células com hora, quantidade ou estado ausente. Abrir duas linhas alinhadas pelo início. |
| O que se espalhou? | Grafo de um ou dois saltos centrado na seleção, com direção, papel e número de candidatos. Supernós recolhidos, alternativa tabular disponível. |
| O que mudou e com que velocidade? | Gráfico de objetos distintos por intervalo, com séries separadas para operações e objetos. Tabela antes/depois para nomes, permissões, conteúdo e configuração. |
| Isso já acontecia? | Série observada contra mediana e intervalo histórico de pares comparáveis. Exibir tamanho da referência, cobertura e alterações de carga. |

## 4. Inteligência que pode ser conferida

### 4.1 Não perder o conjunto quando falta uma chave

Para cada hipótese, começar pelo universo relevante antes de exigir IP, usuário, trace ou horário. Calcular elegíveis por dimensão e publicar a interseção usada. Motivos podem se sobrepor. Exibir o total único de excluídos e uma decomposição exclusiva por ordem declarada.

Exemplo sintético com 1.000 recusas. Vinte têm IP válido. Das 980 restantes, 300 informam uma estação e 680 não identificam origem. O painel deve mostrar as 1.000 no destino, 20 no eixo IP e 300 adicionais analisáveis por estação. Nenhum nó de origem deve ser criado para os 680. Preservar a dimensão de destino mesmo quando a origem faltar.

| Visão | Agrupamento | Pergunta respondida |
|---|---|---|
| Origem conhecida | contexto + IP, cliente ou identificador de dispositivo, em séries distintas | Uma origem alcançou muitos alvos? |
| Alvo | contexto + serviço ou entidade atendida | O alvo recebeu uma concentração incomum mesmo sem origem? |
| Conta ou objeto | contexto + identidade estável + período | A mesma entidade apresentou mudança de resultado ou de privilégio? |
| População | contexto + classe da ação + intervalo | O padrão se repetiu de forma coordenada? |
| Qualidade da telemetria | fonte + versão + campo | O campo desapareceu depois de mudança de versão ou configuração? |

Um pico de falhas seguido de sucesso da mesma conta não determina que o mesmo agente acertou. Mostrar a primeira ocorrência **observada**, o início da cobertura, as tentativas com origem indeterminada, os eventos concorrentes e a repetição do padrão. Não calcular probabilidade de adivinhação sem dados do mecanismo, das origens e do número de tentativas atribuíveis.

### 4.2 Separar as etapas e os papéis

Representar um evento por ação, fase, resultado da fase, ator, identidade utilizada, origem declarada, origem observada, destino, recurso e consequência. Uma rejeição pode ser um bloqueio bem-sucedido pelo controle e uma falha para o solicitante. A mesma estrutura serve para login, pedido, pagamento e implantação.

| Registro | Fato publicável | Evidência adicional para avançar |
|---|---|---|
| Credenciais explícitas, Windows 4648 | Um processo tentou usar determinada identidade em um destino | Validação, sessão no destino e uso do recurso |
| Validação NTLM, 4776 | A autoridade aceitou ou recusou a credencial | Registro de sessão no sistema que recebeu o acesso |
| Login, 4624 | Sessão criada no host, com o tipo registrado | Associar privilégios por 4672 e fim por 4634 no mesmo escopo |
| Ticket de serviço, 4769 | Solicitação com o resultado informado | Telemetria de acesso ou aplicação no destino |
| Instalação de serviço | Configuração registrada | Início, módulo carregado ou processo efetivo |
| Solicitação de exclusão | Intenção registrada | Remoção no diário, auditoria ou comparação de inventários compatíveis |
| Mensagem entregue | Consumidor recebeu a tarefa | Confirmação de gravação e verificação de idempotência |
| Resposta HTTP aceita | Pedido reconhecido | Evento de negócio concluído, transação ou alteração persistida |

### 4.3 Correlacionar por chaves com validade

1. Identificar o espaço de nomes, a autoridade emissora e a validade da chave. Um PID pede máquina, inicialização e intervalo de vida. Uma sessão pede host ou emissor e domínio de validade. Um objeto pede volume, referência e geração. Uma tarefa pede aplicação e locatário.
2. Criar ligações diretas por chave forte dentro do escopo. Um evento com dois identificadores pode ligar fluxos diferentes. Cada aresta guarda os campos comparados e o evento que demonstra a passagem.
3. Quando restar só proximidade temporal, produzir candidatos com alternativas explícitas. Um relógio com incerteza maior que a distância entre dois eventos torna a ordem indeterminada. Conservar versões bruta, UTC e corrigida do horário e o motivo de qualquer ajuste.
4. Impedir inferências transitivas indevidas. Um lote contém várias tarefas. Uma gravação do lote não confirma o sucesso de cada tarefa. Um IP compartilhado não transforma todos os usuários no mesmo operador.
5. Guardar separadamente evidência direta, associação provável, hipótese e conflito. O nível do caminho não pode superar seu elo necessário mais fraco. Marcar eventual ausência de cobertura sem rebaixar fatos independentes já observados.

### 4.4 Modelos e controles

| Método | Aplicação | Validação antes de mostrar |
|---|---|---|
| Regras determinísticas e máquinas de estado | Etapas, escopo de IDs, pares de renomeação e ciclo de sessão | Não completar etapas ausentes. Tratar repetição, cancelamento, ordem invertida e coleta interrompida. |
| Janelas móveis e comparação de sequências | Ondas com as mesmas entidades em ordem semelhante e intervalos próximos | Comparar com embaralhamento dentro do mesmo período e volume. Penalizar rotinas periódicas. Preservar os exemplos discordantes. |
| Mediana, desvio absoluto mediano e mudança de patamar | Aumento de falhas, encerramentos ou objetos alterados | Normalizar pela carga. Quando a dispersão for zero, usar diferença absoluta e suporte mínimo. Sem referência adequada, mostrar contagem. |
| Raridade contextual e relações novas no grafo | Primeira combinação entre conta, ativo, função e ação | Informar início do histórico. Separar entidades de serviço, processos automáticos e contatos habituais. |
| Correlação com controles negativos | Distinguir coincidência de mudança relevante | Comparar ativos semelhantes, períodos anteriores e janelas deslocadas. Evitar usar o próprio incidente para treinar a referência. |
| Modelo de linguagem local opcional | Converter pergunta em plano tipado e redigir síntese com referências | O motor valida campos, limite de leitura e escopo. Todo número vem da consulta. Dados importados nunca viram instruções. |

Separar **prioridade de revisão**, **qualidade do vínculo** e **cobertura**. Uma ação sensível pode merecer prioridade alta com autoria incerta. Não apresentar um escore como probabilidade de comprometimento sem calibração em casos independentes.

## 5. Formatos e ordem de suporte

O produto já aceita logs textuais, tabelas, EVTX, XML, lotes JSON, OpenTelemetry e arquivos compactados. O ganho imediato está em reconhecer o significado de exportações já legíveis. A leitura nativa de formatos complexos deve ser uma etapa distinta.

| Prioridade | Entrada | Informação a extrair | Aplicações |
|---|---|---|---|
| P0 | EVTX e XML, inclusive canais de sessão, identidade, serviços, PowerShell, Sysmon e diagnóstico de falhas | Provedor, canal, versão, RecordID, computador, ActivityID, SID, IDs envolvidos, estados e campos repetidos | Acesso, execução, falhas de serviço e qualidade da coleta |
| P0 | CSV, JSONL e JSON de EDR, auditoria Linux, identidade em nuvem, firewall, DNS, DHCP, proxy e aplicações | Mapeamentos versionados, campos obrigatórios e opcionais, valores em falta, endereços antes/depois da tradução, concessões e respectivas validades | Resolver origem por período e cruzar identidades sem inferir pelo IP isolado |
| P1 | Exportações de Prefetch, Amcache, Shimcache, LNK, Jump Lists, WER e diários de arquivo | Cada horário com natureza própria, caminho, referência, geração, nome antigo/novo e motivo | Distinguir presença, uso, falha e mudança de nome. Presença no inventário não comprova execução. |
| P1 | Exportações de memória, processos, módulos, conexões e inventários | Fonte da inferência, PID, PPID, GUID, intervalo, endereço e versão do coletor | Comparar estado em memória com processos, serviços e binários em disco |
| P1 | Manifestos de hashes, inventários de versões e backups | Conteúdo, caminho, data de observação, conjunto de origem e disponibilidade anterior | Comparar dois estados sem enviar arquivos a terceiros |
| P2 | Prefetch, WER, USN, MFT, SQLite com WAL, registro e ETL nativos | Adaptadores independentes, versões de formato, referências e offsets | Reduzir dependência de conversores. Validar o leitor com exportação independente. |
| P2 | Fluxos, Zeek, Suricata e, após validação, PCAP/PCAPNG | Conversas, sentidos, duração, volumes, lacunas e sessões incompletas | Relacionar atividade local à rede. Volume transmitido sozinho não identifica o conteúdo. |
| P3 | AD1, E01, imagens brutas e dumps de memória | Primeiro inventário e seleção. Depois leitura parcial, estruturas conhecidas e fragmentos separados | Reconstrução avançada com custo controlado e limitações por sistema e versão |

**Operação segura.** Identificar conteúdo por assinatura e versão. Nunca executar, montar com escrita, seguir links externos ou abrir arquivos no aplicativo associado. Usar leitura limitada em processo isolado, sem rede, com orçamento por arquivo, tamanho expandido, profundidade, tempo e memória. Reportar criptografia, formato desconhecido, falha parcial e estouro de limite. Não gravar senhas ou saídas sensíveis em diagnósticos. Imagens e relatórios anexados têm origem documental e não contam como um segundo registro primário.

## 6. Implementação e custo

Preservar o evento bruto e criar projeções opcionais, compatíveis com casos existentes. Adicionar os campos somente onde houver informação. Os nomes abaixo descrevem um contrato proposto.

| Projeção | Dados mínimos |
|---|---|
| Fonte | Caso, arquivo, cadeia de contêineres, identidade ou hash disponível, leitor e versão, cobertura observada, erros, limites e completude |
| Observação | Referência original, registro ou offset, horário bruto, intervalo UTC, precisão, natureza do tempo, ação, fase, resultado e proveniência |
| Participante | Papel, valor original, valor normalizado, autoridade, escopo e período de validade |
| Relação | Referências de origem e destino, tipo, chave, escopo, evidência, alternativas, conflito e método |
| Conclusão | Pergunta, população e elegibilidade, evidências favoráveis e contrárias, limitações, versão e próxima verificação |

Armazenar referências e relações no backend. Projetar no DuckDB as colunas normalizadas de maior uso e manter a paginação existente. Evitar comparar todos os eventos com todos os demais. Particionar por escopo e chave, ordenar por tempo, limitar candidatos por janela e informar qualquer truncamento. Cancelamento, retomada e invalidação devem acompanhar a versão do leitor e da regra. Uma mudança de interpretação não deve alterar os achados preservados.

**Deduplicação.** Distinguir registro físico, representação repetida, ação lógica e objeto distinto. Retendo os originais, agrupar cópias somente com origem compatível e chave ou conteúdo verificável. Dois eventos com o mesmo RecordID em canais, máquinas ou épocas diferentes continuam separados. Um mesmo nome em volumes diferentes não identifica o mesmo arquivo.

## 7. Critérios para liberar cada incremento

Usar dados sintéticos fixos, cenários negativos e exemplos de mais de um domínio. As metas abaixo são propostas de aceitação, não medições do produto.

| Teste | Resultado esperado |
|---|---|
| 1.000 falhas, 20 IPs preenchidos, 300 estações adicionais | 1.000 eventos preservados, 20 elegíveis por IP, 680 sem origem identificada. Zero ligações por valor ausente. |
| Credencial aceita, sessão ausente e período de destino sem coleta | Exibir validação observada e sessão inconclusiva, com a fonte que falta. |
| Mesmo identificador em dois hosts ou locatários | Nenhum vínculo cruzando escopos sem evidência de passagem. |
| PID reutilizado, reinício ou dois pais elegíveis | Duas instâncias ou candidatos ambíguos, sem pai arbitrário. |
| Pedido, fila e banco com IDs diferentes | O evento de passagem sustenta o trajeto. Uma entrega duplicada não vira gravação duplicada. |
| Dois fluxos com ordem parecida e alto volume de fundo | Comparação com períodos de controle. Sem vantagem sobre o controle, mostrar a coincidência sem elevar prioridade. |
| Evento diário próximo a uma interrupção | Evidenciar recorrência anterior. Não atribuir causalidade pela proximidade. |
| Três pares de renomeação, um duplicado e uma referência igual em outro volume | Exibir contagens físicas e lógicas distintas. Não unir volumes nem deduzir mudança de conteúdo pelo nome. |
| Um erro de leitura, arquivo filtrado e canal rotacionado | Três motivos identificáveis. Não produzir alerta de exclusão deliberada apenas pela lacuna. |
| Evento fora de ordem e fuso desconhecido | Apresentar intervalo ou ordem incerta, sem corrigir o original silenciosamente. |
| Evidência repetida em relatório, exportação e log original | Uma observação primária com representações relacionadas, sem multiplicar confiança. |
| Pacote truncado ou expansão excessiva | Encerrar o leitor dentro do orçamento, manter originais e indicar leitura parcial. |

**Métricas da primeira versão.** Medir tempo e cliques até o primeiro achado verificável, percentual de casos resolvidos sem SQL, vínculos falsos por tipo, cobertura por campo, precisão dos primeiros dez indícios e custo de CPU, memória e disco. Comparar com a versão de referência usando a mesma máquina e as mesmas fontes. Avaliar separadamente grupos com alta ausência de campos e relógios divergentes. Testar casos inéditos antes de ajustar limiares.

**Sequência de entrega.** Começar com contabilidade de leitura e exclusões, semântica dos eventos e visão de sessão. Em seguida, implementar travessia por identificadores e comparação de sequências. Só depois generalizar os adaptadores binários. Manter como requisitos de publicação a abertura da referência original para toda conclusão e a ausência de ligações inválidas nos controles de escopo.

## Referências para os adaptadores

- [Microsoft · evento 4648](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4648)
- [Microsoft · evento 4776](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4776)
- [Microsoft · evento 4672](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4672)

