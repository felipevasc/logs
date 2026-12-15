# Imagens de disco e memória (Estrutura → Imagens e memória)

Página para abrir a imagem de uma máquina (disco ou memória), navegar no conteúdo,
achar o que foi apagado e levar logs e artefatos para a Análise, sem montar nada
e sem programas externos. Tudo é só leitura: a imagem nunca é alterada.

## Camadas

| Camada | Arquivo | O que faz |
| --- | --- | --- |
| Leitura posicional | `forensics/io.rs` | `Source::read_at` sobre arquivo, fatias e cache de blocos |
| Contêineres | `forensics/container/*` | raw/dd (inclusive `.001…`), E01/EWF (segmentos, zlib, metadados e hash), VHD fixo/dinâmico/diferencial, VHDX, VMDK (sparse, flat, stream-optimized, descritor), AD1 do FTK (segmentos `.ad1…adN` e o relatório `.ad1.txt`) |
| Evidência dentro de evidência | `forensics/io.rs` (`Files`, `with_files`, `open_file`) + `forensics/session.rs` (`Inside`, `forensic_open_inner`) | contêineres e memória abrem arquivos por um provedor: o do computador ou os arquivos de um volume de outra evidência (segmentos e discos-pai achados ao lado, sem extrair) |
| Tipos de arquivo | `forensics/kind.rs` | ~140 tipos em 17 grupos, pelo nome e pelo conteúdo (assinatura, PE de 32/64 bits, driver, .NET, texto/entropia), com ícone, se abre aqui (memória/disco) e se a Análise lê; alertas genéricos (executável com extensão de outra coisa, nota de resgate) |
| Volumes | `forensics/volume.rs` | MBR (estendidas), GPT, volume sem tabela; reconhece NTFS, FAT, exFAT, ext2/3/4, BitLocker, LUKS, LVM, swap, XFS, Btrfs, APFS, HFS+, ReFS, ISO; cópias de sombra (VSS) |
| Sistemas de arquivos | `forensics/fs/*` | AD1 (árvore lógica, metadados do FTK: datas UTC, atributos, MD5/SHA-1 de cada arquivo; blocos zlib lidos sob demanda), NTFS (MFT completa, atributos, listas de atributos, ADS, LZNT1, esparsos, `$I30` incl. folga), ext2/3/4 (extents, mapas de blocos, entradas apagadas, inodes apagados com hora da exclusão), FAT12/16/32 e exFAT (apagados com nome longo) |
| Apagados | `forensics/fs/*` + `forensics/carve.rs` | registros/entradas apagados com estimativa de recuperação pelo bitmap de alocação; recuperação no espaço livre: blocos EVTX (viram `.evtx` válidos), registros MFT órfãos, colmeias, SQLite, PE, PDF, ZIP/Office, imagens, LNK, Prefetch |
| Artefatos | `forensics/registry.rs`, `forensics/findings.rs`, `forensics/triage.rs` | registro do Windows (sistema, usuários do SAM, serviços, inicialização automática, USB, redes, ShimCache, BAM, UserAssist, RunMRU, RDP, Amcache, programas, tarefas, chaves apagadas), Lixeira `$I`, LNK, tarefas agendadas XML, histórico de navegadores, PowerShell, utmp/wtmp/btmp, bash_history |
| Memória | `forensics/memory/{mod,minidump,windows,scan}.rs` | raw/mem/vmem, crash dump (completo, kernel, bitmap), LiME, ELF core, minidump; Windows x64 sem símbolos: processos (lista e varredura, ocultos/encerrados), árvore, linha de comando, caminho, ambiente, DLLs, regiões executáveis suspeitas, KUSER_SHARED_DATA (versão, hora da captura), PE carregados; em qualquer sistema: blocos EVTX, endereços, URLs, domínios, comandos e PowerShell decodificado |

## Decisões

- Caminhos só vêm de seletores nativos abertos no Rust; a página guarda tokens (como em Separar logs).
- Nada de copiar a imagem: leitura sob demanda com cache; segmentos E01/raw descobertos pelo nome.
- Saída em pasta escolhida pelo usuário: arquivos extraídos com a estrutura original, `_loginsight/*.jsonl`
  com os achados (linha do tempo, registro, memória, apagados) e `_loginsight/cadeia-de-custodia.jsonl`
  (origem de cada arquivo: imagem, partição, caminho, registro MFT/inode, SHA-256).
- A Análise recebe tudo pelos leitores existentes (EVTX, texto, JSONL, Prefetch, WER, USN); nenhum leitor
  existente muda (regra de evolução incremental).
- Blocos EVTX recuperados (disco, pagefile, memória) viram arquivos `.evtx` com cabeçalho reconstruído.
- Memória sem símbolos: offsets do `_EPROCESS` calibrados no próprio dump a partir do processo System;
  só usa campos estáveis no x64 (DirectoryTableBase +0x28, PEB/parâmetros/LDR). Tudo marcado como heurística.
- Limites explícitos e mostrados: BitLocker/LUKS só detectados; VSS listado, não lido; hiberfil e
  Linux sem símbolos só por varredura; Ex01/L01 reconhecidos, não lidos; AD1 criptografado só detectado.
- AD1 (formato não documentado, lido pela estrutura): cabeçalho de segmento de 512 bytes com o tamanho
  dos dados de cada segmento; a imagem lógica (`ADLOGICALIMAGE`) é a concatenação dos dados; itens com
  próximo/filho/metadados/tabela de blocos; metadados (categoria, chave, valor) com hashes, atributos e
  datas. A integridade é conferida arquivo a arquivo pelo MD5/SHA-1 gravado na aquisição: o hash do
  relatório do FTK não é o do arquivo `.ad1` nem o dos dados, então fica só como metadado.

## O que a página faz

- **Triagem**: percorre os volumes legíveis e copia logs (EVTX, IIS, firewall, `/var/log`, wtmp/btmp…)
  e artefatos para `arquivos/`; os apagados ainda recuperáveis vão para `apagados/`. Cada artefato vira
  evento em `_loginsight/artefatos.jsonl` (com `host.name`, `event.dataset: forense` e o motivo de alerta),
  os apagados em `apagados.jsonl`, a linha do tempo da MFT/inodes em `linha-do-tempo*.jsonl` e o final
  do `$UsnJrnl:$J` em `$UsnJrnl-$J.usn`. `LEIA-ME.txt` resume o trabalho.
- **Conclusões** (`forensics/insight.rs`, depois da triagem; regras genéricas, nada por caso):
  - *Histórias*: achados unidos pelo que citam — arquivo (caminho normalizado: variáveis de ambiente,
    `\Device\HarddiskVolumeN`, `\SystemRoot`, GUIDs de pastas conhecidas, `~`), conta ou endereço
    remoto (URL, `/dev/tcp`, IPv4). Cada fonte ganha um papel (chegada, execução, persistência, acesso,
    remoção, rede, defesas, conta); Prefetch entra pelo nome quando não é ambíguo e exclusões de pasta do
    Defender pelo prefixo. A confiança cresce com o número de tipos de artefato que concordam; anomalias
    fortes (apagado depois de usado com outra fonte, persistência sem arquivo, datas alteradas, executável
    em Temp/Downloads/Public/raiz do AppData, dentro de exclusão) dão atenção alta ou média; AppData comum
    e instalador apagado visto só pelo ShimCache pesam menos.
  - *Caminhos citados*: cada caminho procurado no disco (vivo primeiro, depois apagado na pasta, depois
    apagado pelo nome em órfãos, depois `$R` da Lixeira): presente, apagado (com a recuperação), na
    Lixeira, ausente, outra unidade; com Recuperar/Abrir no disco.
  - *Sinais*: 1102/104 nos EVTX em uso, buracos na numeração dos registros (com ressalva de registros
    ilegíveis), `.evtx` apagados (Recuperar), Security.evtx ou todos os logs ausentes (Procurar logs no
    espaço livre), `$UsnJrnl` ausente, Prefetch vazio, datas $SI×$FN, exclusões em massa (blocos de
    10 min ≥ 30 e ≥ 5× a mediana dos blocos comuns, fora da instalação), Defender/EventLog desligados,
    exclusões, chaves apagadas, históricos do shell zerados ou trocados por link, logs zerados com a
    versão rotacionada cheia.
  - *Janela provável*: só datas UTC; achados suspeitos, evidências das histórias altas e sinais com data,
    longe da instalação do sistema; janela de 6 h com mais peso e mais tipos diferentes, estendida por
    intervalos de até 2 h (máximo 72 h). "Levar para a Análise neste período" abre e filtra (±1 h).
  - Saída: `_loginsight/conclusoes.jsonl` (eventos para a Análise) e `conclusoes.json`.
- **Coletar tudo** (`forensic_collect`): triagem completa + carving só de logs no espaço livre de cada
  volume e fora das partições; abre tudo na Análise ao terminar.
- **Conteúdo** (`forensic_inventory`, primeira aba das imagens lógicas): todos os arquivos identificados
  e agrupados (memória, imagens de disco, logs, artefatos, registro, executáveis, scripts, chaves,
  compactados, e-mail, bancos, rede, documentos, configuração, imagens, mídia); evidências dentro desta
  (abrem aqui mesmo, com caminho de volta), o que merece atenção, e por grupo ou tipo: ver, extrair
  todos (`forensic_extract_group`) e enviar à Análise o que ela lê. "Extrair tudo" copia a árvore inteira.
- **Arquivos**: navegação por pastas com o tipo e o ícone de cada arquivo, busca por nome/caminho/curinga
  e categoria, painel com tipo e alertas, datas ($SI e $FN), fluxos alternativos, assinatura e início do
  conteúdo, hashes (comparados com os da aquisição no AD1), extração do arquivo, da pasta, de tudo ou dos
  encontrados, envio à Análise e "Abrir aqui" para memória e imagens de disco.
- **Imagem lógica (AD1)**: sem Apagados e Recuperação (não há setores livres); triagem e Coletar tudo
  reconhecem artefatos pelo nome em qualquer pasta (Prefetch, colmeias, `$I`, LNK) porque a coleta não
  guarda o lugar original; "Verificar integridade" confere cada arquivo com a aquisição.
- **Apagados**: lista carregada ao abrir a aba, com estimativa de recuperação por item.
- **Registro**: colmeias encontradas ao abrir a aba; navegação por chaves com última gravação,
  valores decodificados, cabeçalho da colmeia e chaves apagadas ainda presentes.
- **Recuperação**: carving no espaço livre, no volume inteiro ou fora das partições; blocos EVTX
  adjacentes viram um `.evtx`; cópias repetidas são descartadas pelo SHA-256.
- **Memória**: processos sem símbolos (inclusive encerrados/ocultos pela varredura de pool), árvore,
  linha de comando, PowerShell `-enc` decodificado, usuário, ambiente, DLLs, regiões executáveis sem
  arquivo e offset físico do `_EPROCESS`; indicadores (URLs, domínios, IPs, e-mails, comandos) em toda a
  memória; minidumps com módulos, versão, PDB e handles; eventos JSONL para a Análise.
- **Cadeia de custódia**: cada arquivo gravado tem origem (imagem, volume, caminho, registro/offset) e
  SHA-256 em `_loginsight/cadeia-de-custodia.jsonl`; "Verificar integridade" compara com o hash do E01.

## Testes

- `cargo test --lib forensics:: -- --test-threads=1`: unidades (contêineres, volumes, LZNT1, registro,
  Lixeira, tarefas, hashes, memória sintética com processo encerrado e PE injetado, indicadores).
- Ignorados, com imagens locais:
  - `dump_image_listing` + `scripts/forensics/compare.py`: listagem completa contra o `fls -rd` do
    sleuthkit (NTFS, ext4, FAT, exFAT; apagados e conteúdo conferidos).
  - `container_streams_match_raw`: o mesmo SHA-256 de mídia em raw, E01 (inclusive 10 segmentos),
    VHD fixo/dinâmico, VHDX, VMDK sparse/stream/flat e qcow2.
  - `triage_image`: triagem + carving da imagem de artefatos
    (`scripts/forensics/make-hives.py` gera SYSTEM/SOFTWARE/SAM/NTUSER/Amcache com conteúdo conhecido;
    `scripts/forensics/make-test-artifacts.sh <saída> <seed> <seed>/sample.evtx` monta o NTFS com
    Lixeira, LNK, tarefa, Chrome, hosts, PSReadLine, um EVTX apagado, Application.evtx sem um chunk
    (buraco de 37 registros), mimi.exe e x.dll apagados, svc.exe com só o $SI alterado no MFT e 64
    temporários apagados de uma vez).
  - `insights_on_artifacts_image`: confere nessa imagem as histórias (mimi.exe com ≥ 4 fontes, apagado e
    recuperável; svc.exe com datas alteradas e dentro da exclusão), os sinais, a janela e a Lixeira.
  - `ui_fixtures`: gera `scripts/preview/fixtures/forensics.json` com as respostas reais usadas por
    `scripts/preview/test-forensics.mjs`.
  - `memory_files_open`: abre cópias de memória reais (LOGINSIGHT_FORENSIC_MEMORY) e imprime só contagens.
  - `real_ad1` (LOGINSIGHT_AD1=<arquivo.ad1>, LOGINSIGHT_AD1_VERIFY=1 para conferir os hashes): árvore,
    inventário por tipo, abre cada evidência de dentro (crash dumps viram memória com processos) e confere
    os arquivos. Rode com `--release`: a amostra real (2.774 arquivos, 1,6 GB de crash dump) faz o
    inventário em < 1 s, os processos do dump em ~14 s e a conferência de todos os hashes em ~46 s.
- `ad1_inventory_nested_evidence_and_verification` (não ignorado): AD1 sintético com outro AD1 de vários
  segmentos, memória sintética, logs, Prefetch, nota de resgate e um executável com extensão `.jpg` dentro;
  confere tipos, grupos, alertas, abertura aninhada, hashes por arquivo, extração por grupo e triagem.

## Limites conhecidos

- Conclusões: sem amostra real de 1102/104 (testado com registros sintéticos); só os logs principais
  são conferidos (até 3 milhões de registros cada); a janela ignora horários locais sem fuso; o disco
  de outras letras além de C: não é mapeado para volumes.

- Memória completa do Windows validada com dumps sintéticos (layout do Windows 10 x64); minidumps
  reais do WER validados. Sem hiberfil/pagefile comprimidos (Xpress) e sem Linux por símbolos.
- BitLocker e LUKS só detectados; cópias de sombra listadas, não montadas.
- APFS, XFS, Btrfs, HFS+ e ReFS reconhecidos, não navegáveis; Ex01/L01 não lidos; AD1 criptografado
  (`ADCRYPT`) só detectado. AD1 validado com uma amostra real (versão 4) e com imagens sintéticas.
