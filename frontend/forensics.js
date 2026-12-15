/* Estrutura → Imagens e memória: disk images (E01, VHD/VHDX, VMDK, qcow2, raw) and memory
   copies, read-only. Images are chosen in native pickers opened by the backend; this page
   only holds a token. Everything extracted goes to a working folder with chain of custody. */
window.Forensics = (() => {
  "use strict";
  const RECOVERY = {
    intact: ["Recuperável", "good", "Os dados ainda estão nos clusters de origem, que seguem livres."],
    resident: ["Recuperável (no MFT)", "good", "O conteúdo cabe no próprio registro da MFT."],
    partial: ["Parcial", "warn", "Parte dos clusters já foi reutilizada por outros arquivos."],
    assumed: ["Provável", "warn", "Conteúdo lido supondo clusters contíguos (FAT apaga a cadeia)."],
    overwritten: ["Sobrescrito", "bad", "Os clusters foram reutilizados; o conteúdo atual é de outro arquivo."],
    empty: ["Vazio", "muted", "Arquivo sem conteúdo."],
    "name-only": ["Só o nome", "muted", "Restou apenas o nome no diretório; os metadados foram reutilizados."],
  };
  const CATEGORIES = [["", "Tudo"], ["logs", "Logs"], ["artifacts", "Artefatos conhecidos"], ["executables", "Executáveis e scripts"], ["documents", "Documentos"], ["archives", "Compactados"], ["flagged", "Com alertas"]];
  const IND_KINDS = { url: "Endereço web", domain: "Domínio", ip: "Endereço IP", email: "E-mail", command: "Linha de comando", script: "Script decodificado" };
  const ui = {
    host: null, s: null, tab: "overview", fs: {}, vol: null, listing: null, detail: null, selection: new Map(),
    find: { text: "", category: "", deletedOnly: false, result: null }, deleted: { result: null, filter: "" },
    registry: null, carve: { volume: "", scope: "free", kinds: "logs", result: null },
    triage: { options: { logs: true, artifacts: true, deleted: true, timeline: "focused", usn: true }, result: null },
    insights: { show: "relevant", kind: "" }, collect: { carve: true, last: null },
    memory: { view: null, indicators: null, pid: null, filter: "", kind: "", common: false, flaggedOnly: false, export: null },
    inventory: { view: null, open: null, kind: "", filter: "" },
    verify: null, running: null, progress: null, error: "", analysis: [],
    // Evidence opened from inside other evidence: the page state of each one above.
    stack: [],
  };
  // What belongs to one piece of evidence (saved while one found inside it is open).
  const SESSION_KEYS = ["s", "tab", "fs", "vol", "listing", "detail", "selection", "registry", "hives", "verify", "find", "deleted", "carve", "triage", "collect", "insights", "memory", "inventory"];
  const OPEN_LABEL = { memory: "Abrir a memória aqui", disk: "Abrir a imagem aqui" };
  const fmtBytes = n => n == null ? "—" : n >= 1024 ** 4 ? `${(n / 1024 ** 4).toLocaleString("pt-BR", { maximumFractionDigits: 2 })} TB` : n >= 1024 ** 3 ? `${(n / 1024 ** 3).toLocaleString("pt-BR", { maximumFractionDigits: 1 })} GB` : n >= 1024 ** 2 ? `${(n / 1024 ** 2).toLocaleString("pt-BR", { maximumFractionDigits: 1 })} MB` : n >= 1024 ? `${fmtNum(Math.ceil(n / 1024))} KB` : `${fmtNum(n)} B`;
  const time = iso => {
    if (!iso) return "";
    if (/Z$/.test(iso)) { const ms = Date.parse(iso); return Number.isFinite(ms) ? fmtTsFull(ms) : iso; }
    return `${iso.replace("T", " ")} <small title="Horário local da máquina de origem, sem fuso">local</small>`;
  };
  const volName = v => `Volume ${v.index + 1}${v.label ? ` · ${v.label}` : ""}`;
  const readable = () => (ui.s?.volumes || []).filter(v => v.readable);
  const badge = r => { const x = RECOVERY[r]; return x ? `<span class="fx-badge ${x[1]}" title="${esc(x[2])}">${esc(x[0])}</span>` : ""; };
  const busy = () => !!ui.running;
  const dis = (cond = true) => (busy() || !cond) ? " disabled" : "";
  const icon = e => e.dir ? `fas ${e.deleted ? "fa-folder-minus" : "fa-folder"}` : e.kind?.icon || (/\.(evtx|log|txt|jsonl)$/i.test(e.name) ? "fas fa-file-lines" : /\.(exe|dll|sys|ps1|bat|vbs|js|hta)$/i.test(e.name) ? "fas fa-file-code" : "fas fa-file");
  const logical = () => !!ui.s?.logical;
  const kindLabel = k => k ? [k.label, k.detail].filter(Boolean).join(" · ") : "";
  const alertBadges = k => (k?.alerts || []).map(a => `<span class="fx-badge bad" title="${esc(a)}"><i class="fas fa-triangle-exclamation"></i> atenção</span>`).join("");

  // ------------------------------------------------------------------ rendering
  function opener() {
    return `<section class="ws-card"><div class="fx-empty"><i class="fas fa-hard-drive" aria-hidden="true"></i><div>
      <strong>Examine uma imagem de disco ou uma cópia da memória, sem alterar nada.</strong>
      <p>Imagens E01 (inclusive em vários segmentos), VHD/VHDX, VMDK (esparso, stream e flat), qcow2 e brutas (.dd, .raw, .img, .001). Imagens lógicas AD1 do FTK (com os hashes de cada arquivo). Partições MBR, GPT e LVM; NTFS, FAT, exFAT e ext2/3/4, com arquivos apagados e estimativa de recuperação. O que estiver dentro (outra imagem, uma cópia da memória) abre aqui mesmo. Memória: crash dumps do Windows, LiME, núcleos ELF, minidumps e cópias brutas.</p>
      <div class="fx-actions"><button type="button" class="btn primary" data-act="open" data-kind="disk"${dis()}><i class="fas fa-compact-disc"></i> Abrir imagem de disco…</button><button type="button" class="btn ghost" data-act="open" data-kind="memory"${dis()}><i class="fas fa-memory"></i> Abrir cópia da memória…</button></div>
    </div></div></section>`;
  }

  function verifyBox(v) {
    if (!v) return "";
    const f = v.files;
    if (f) {
      const good = f.checked > 0 && !f.failed;
      const list = [...f.mismatched.map(p => `${p}: conteúdo diferente do hash gravado`), ...f.unreadable];
      return `<div class="fx-verify ${good ? "good" : f.failed ? "bad" : ""}"><i class="fas ${good ? "fa-circle-check" : f.failed ? "fa-triangle-exclamation" : "fa-fingerprint"}"></i><div><strong>${f.checked ? (f.failed ? `${fmtNum(f.failed)} de ${fmtNum(f.checked)} arquivos NÃO conferem com o hash gravado na aquisição` : `Os ${fmtNum(f.checked)} arquivos conferem com o MD5/SHA-1 gravado na aquisição`) : "Nenhum arquivo traz hash da aquisição"}</strong>
        <small>${fmtBytes(f.bytes)} lidos e conferidos${f.withoutHash ? ` · ${fmtNum(f.withoutHash)} sem hash gravado` : ""}. Hashes do arquivo da imagem (para a cadeia de custódia):</small>${v.computed.map(([k, h]) => `<code>${esc(k)} ${esc(h)}</code>`).join("")}
        ${list.length ? `<details class="fx-meta"><summary>Arquivos com problema (${fmtNum(list.length)})</summary><ul class="fx-list">${list.map(x => `<li>${esc(x)}</li>`).join("")}</ul></details>` : ""}</div></div>`;
    }
    return `<div class="fx-verify ${v.matches === true ? "good" : v.matches === false ? "bad" : ""}"><i class="fas ${v.matches === true ? "fa-circle-check" : v.matches === false ? "fa-triangle-exclamation" : "fa-fingerprint"}"></i><div><strong>${v.matches === true ? "A imagem confere com o hash gravado na aquisição" : v.matches === false ? "A imagem NÃO confere com o hash gravado na aquisição" : "Hashes calculados (a imagem não traz hash de aquisição)"}</strong>${v.computed.map(([k, h]) => `<code>${esc(k)} ${esc(h)}</code>`).join("")}</div></div>`;
  }

  // Where this evidence was found: the evidence above it, each one a way back.
  function chain() {
    if (!ui.stack.length) return "";
    const steps = ui.stack.map((saved, i) => `<button type="button" class="btn ghost small" data-act="back" data-depth="${i}"${dis()} title="${esc(saved.s.display || saved.s.path)}"><i class="fas ${saved.s.kind === "memory" ? "fa-memory" : saved.s.logical ? "fa-box-archive" : "fa-compact-disc"}"></i> ${esc(saved.s.name)}</button>`);
    return `<nav class="fx-chain" aria-label="Evidência aberta de dentro de outra">${steps.join('<i class="fas fa-chevron-right"></i>')}<i class="fas fa-chevron-right"></i><span><i class="fas ${ui.s.kind === "memory" ? "fa-memory" : "fa-compact-disc"}"></i> ${esc(ui.s.name)}</span></nav>`;
  }

  function header() {
    const s = ui.s, c = s.container, m = s.memory;
    const where = s.display || s.path;
    const facts = [["Arquivo", `<span title="${esc(where)}">${esc(s.name)}</span>`], ["Formato", esc(c?.format || m?.format || "")], [s.kind === "memory" ? "Memória capturada" : s.logical ? "Tamanho da imagem" : "Tamanho da mídia", fmtBytes(s.kind === "memory" ? m.size : s.size)]];
    if (s.parent) facts.unshift(["Encontrado em", `<span title="${esc(where)}">${esc(ui.stack.at(-1)?.s.name || "outra evidência")}</span>`]);
    if (c?.segments?.length > 1) facts.push(["Segmentos", fmtNum(c.segments.length)]);
    if (c && s.kind === "disk" && !s.logical) facts.push(["Volumes", `${fmtNum(s.volumes.length)}${readable().length ? ` · ${fmtNum(readable().length)} navegáveis` : ""}`]);
    if (s.logical) { const f = ui.fs[readable()[0]?.index]; if (f) facts.push(["Itens", `${fmtNum(f.entries)}`]); }
    if (m?.ranges > 1) facts.push(["Faixas de memória", fmtNum(m.ranges)]);
    const meta = [...(c?.metadata || []), ...(m?.details || [])];
    const warnings = [...(c?.warnings || []), ...(m?.warnings || [])];
    const verifyTitle = s.logical ? "Lê cada arquivo e confere com o MD5/SHA-1 gravado pelo FTK na aquisição; calcula os hashes do arquivo da imagem" : "Lê a mídia inteira e calcula MD5, SHA-1 e SHA-256; compara com o hash gravado no E01";
    return `<section class="ws-card">${chain()}<div class="card-heading"><h2><i class="fas ${s.kind === "memory" ? "fa-memory" : s.logical ? "fa-box-archive" : "fa-compact-disc"}"></i> ${esc(s.name)}</h2>
      <div class="fx-actions"><button type="button" class="btn ghost small" data-act="verify"${dis()} title="${esc(verifyTitle)}"><i class="fas fa-fingerprint"></i> Verificar integridade</button>${s.parent ? `<button type="button" class="btn ghost small" data-act="back"${dis()} title="Fecha esta evidência e volta para ${esc(ui.stack.at(-1)?.s.name || "a anterior")}"><i class="fas fa-arrow-left"></i> Voltar</button>` : `<button type="button" class="btn ghost small" data-act="close"${dis()}><i class="fas fa-xmark"></i> Fechar</button>`}</div></div>
      <div class="fx-body"><dl class="fx-facts">${facts.map(([k, val]) => `<div><dt>${esc(k)}</dt><dd>${val}</dd></div>`).join("")}</dl>
      ${meta.length ? `<details class="fx-meta"><summary>Dados da aquisição e do sistema (${meta.length})</summary><dl class="fx-kv">${meta.map(([k, val]) => `<dt>${esc(k)}</dt><dd>${esc(val)}</dd>`).join("")}${(c?.storedHashes || []).map(([k, h]) => `<dt>${esc(k)} gravado</dt><dd><code>${esc(h)}</code></dd>`).join("")}</dl></details>` : ""}
      ${warnings.map(w => `<p class="notice">${esc(w)}</p>`).join("")}
      ${verifyBox(ui.verify)}
      <div class="fx-output"><span><i class="fas fa-folder-tree"></i> Pasta de trabalho</span><code title="${esc(s.output || "")}">${esc(s.output || "não escolhida: escolha antes de extrair, recuperar ou gerar eventos")}</code><button type="button" class="btn ${s.output ? "ghost" : "primary"} small" data-act="output"${dis()}>${s.output ? "Alterar…" : "Escolher pasta…"}</button></div>
      ${ui.analysis.length ? `<div class="fx-send"><i class="fas fa-arrow-right-to-bracket"></i><span><strong>${fmtNum(ui.analysis.length)} arquivo(s) prontos para a Análise</strong><small>Logs extraídos, recuperados e eventos gerados (artefatos, apagados, linha do tempo, memória).</small></span><button type="button" class="btn primary small" data-act="send"${dis()}>Levar para a Análise</button></div>` : ""}
      </div></section>`;
  }

  function tabs() {
    const list = ui.s.kind === "memory"
      ? [["overview", "Visão geral", "fa-gauge"], ["processes", "Processos", "fa-sitemap"], ["indicators", "Indicadores", "fa-crosshairs"], ["carve", "Logs na memória", "fa-wand-magic-sparkles"]]
      : logical()
        ? [["content", "Conteúdo", "fa-shapes"], ["files", "Arquivos", "fa-folder-open"], ["overview", "Triagem", "fa-bolt"], ["insights", "Conclusões", "fa-lightbulb"], ["registry", "Registro", "fa-sitemap"]]
        : [["overview", "Triagem", "fa-gauge"], ["insights", "Conclusões", "fa-lightbulb"], ["content", "Conteúdo", "fa-shapes"], ["files", "Arquivos", "fa-folder-open"], ["deleted", "Apagados", "fa-trash-arrow-up"], ["registry", "Registro", "fa-sitemap"], ["carve", "Recuperação", "fa-wand-magic-sparkles"]];
    return `<div class="seg fx-tabs" role="tablist">${list.map(([id, label, ic]) => `<button type="button" class="seg-btn${ui.tab === id ? " active" : ""}" data-tab="${id}" role="tab" aria-selected="${ui.tab === id}"><i class="fas ${ic}"></i> ${esc(label)}</button>`).join("")}</div>`;
  }

  // ---------------------------------------------------------- disk: overview
  function volumesCard() {
    const rows = ui.s.volumes.map(v => {
      const f = ui.fs[v.index];
      const state = !v.readable ? `<span class="fx-muted">${esc(v.note || `${v.filesystem || "Desconhecido"}: não navegável`)}</span>`
        : f ? `${fmtNum(f.entries)} itens · <b class="fx-del">${fmtNum(f.deleted)} apagados</b>${f.freeBytes != null ? ` · ${fmtBytes(f.freeBytes)} livres` : ""}`
        : `<button type="button" class="btn ghost small" data-act="readfs" data-volume="${v.index}"${dis()}>Ler estrutura</button>`;
      const shadows = v.shadowCopies?.length ? `<div class="fx-hint"><i class="fas fa-clock-rotate-left"></i> ${fmtNum(v.shadowCopies.length)} cópia(s) de sombra (VSS): ${v.shadowCopies.slice(0, 4).map(c => time(c.created)).join(", ")}</div>` : "";
      return `<tr><td><strong>${esc(volName(v))}</strong><div class="fx-hint">${esc(v.scheme)} · ${esc(v.partition || "")}</div>${shadows}</td><td>${esc(v.filesystem || "—")}</td><td class="num">${fmtBytes(v.size)}</td><td class="num">${fmtNum(Math.floor(v.start / 512))}</td><td>${state}</td><td>${v.readable && f ? `<button type="button" class="btn ghost small" data-act="browse" data-volume="${v.index}"${dis()}>Navegar</button>` : ""}</td></tr>`;
    }).join("");
    const gaps = ui.s.gaps?.length ? `<p class="fx-hint fx-pad"><i class="fas fa-puzzle-piece"></i> ${fmtNum(ui.s.gaps.length)} área(s) fora das partições somando ${fmtBytes(ui.s.gaps.reduce((a, g) => a + g[1], 0))} (partições antigas ou apagadas podem estar ali; veja Recuperação).</p>` : "";
    return `<section class="ws-card"><div class="card-heading"><h2>Partições e sistemas de arquivos</h2><span>${ui.s.volumes.length ? "" : "Nenhuma partição reconhecida"}</span></div>
      <div class="fx-scroll"><table class="ws-table"><thead><tr><th>Volume</th><th>Sistema</th><th class="num">Tamanho</th><th class="num">Setor inicial</th><th>Conteúdo</th><th></th></tr></thead><tbody>${rows || `<tr><td colspan="6">A imagem não tem partições nem sistema de arquivos reconhecível. A recuperação por assinatura ainda funciona.</td></tr>`}</tbody></table></div>${gaps}</section>`;
  }

  function triageCard() {
    const o = ui.triage.options, r = ui.triage.result;
    const check = (key, title, text) => `<label class="fx-option"><input type="checkbox" data-triage="${key}"${o[key] ? " checked" : ""}><span><strong>${esc(title)}</strong><small>${esc(text)}</small></span></label>`;
    const result = r ? `<div class="fx-result">${insightTeaser(r.insights)}<div class="fx-stats">
        <div><b>${fmtNum(r.files)}</b><span>arquivos extraídos · ${fmtBytes(r.bytes)}</span></div>
        <div><b>${fmtNum(r.events)}</b><span>eventos de artefatos</span></div>
        <div class="${r.suspicious ? "bad" : ""}"><b>${fmtNum(r.suspicious)}</b><span>itens que merecem atenção</span></div>
        <div><b>${fmtNum(r.deletedRecovered)}</b><span>apagados recuperados</span></div></div>
      ${r.host.length ? `<dl class="fx-kv">${r.host.map(([action, msg, stamp]) => `<dt><i class="fas fa-desktop"></i></dt><dd>${esc(msg)}${stamp && action !== "time-zone" ? ` <span class="fx-muted">· ${time(stamp)}</span>` : ""}</dd>`).join("")}</dl>` : ""}
      <div class="fx-cats">${r.categories.map(([c, n]) => `<span class="fx-chip">${esc(c)} <b>${fmtNum(n)}</b></span>`).join("")}</div>
      ${r.highlights.length ? `<h3>Itens que merecem atenção</h3><div class="fx-scroll fx-tall"><table class="ws-table fx-dense"><thead><tr><th>Quando</th><th>O quê</th><th>Por quê</th></tr></thead><tbody>${r.highlights.map(h => `<tr><td class="fx-when">${time(h["@timestamp"])}</td><td>${esc(h.message)}<div class="fx-hint">${esc(h["artifact.source"] || "")}</div></td><td><span class="fx-badge bad">${esc(h["artifact.suspicious"])}</span></td></tr>`).join("")}</tbody></table></div>` : ""}
      ${r.notes.length ? `<details class="fx-meta"><summary>Observações (${r.notes.length})</summary><ul>${r.notes.slice(0, 200).map(n => `<li>${esc(n)}</li>`).join("")}</ul></details>` : ""}
      <p class="fx-hint">Gravado em <code>${esc(r.root)}</code>, com a cadeia de custódia em <code>_loginsight/cadeia-de-custodia.jsonl</code>.</p></div>` : "";
    return `<section class="ws-card"><div class="card-heading"><h2><i class="fas fa-bolt"></i> Triagem: extrair logs e artefatos de todos os volumes</h2></div><div class="fx-body">
      <p class="fx-hint">Encontra e extrai logs (EVTX, IIS, firewall, /var/log, wtmp/btmp…) e lê os artefatos do sistema: registro (programas na inicialização, serviços, USB, redes, contas, UserAssist, ShimCache, BAM, Amcache, Defender), Lixeira, atalhos, tarefas agendadas, histórico do navegador e do shell, cron, systemd e chaves SSH. Cada item vira um evento com data, pronto para a Análise.</p>
      <div class="fx-options">${check("logs", "Logs", "Copia os logs como estão, para a Análise ler.")}${check("artifacts", "Artefatos", "Lê registro, Lixeira, atalhos, tarefas, navegadores, históricos.")}${check("deleted", "Apagados", "Inclui logs e artefatos apagados ainda recuperáveis e lista todos os apagados.")}${check("usn", "Diário USN (NTFS)", "Extrai o $UsnJrnl:$J: criação, renomeação e exclusão de arquivos.")}
        <label class="fx-option"><span><strong>Linha do tempo dos arquivos</strong><small>Datas de criação e modificação vindas da MFT/inodes.</small><select data-triage="timeline"><option value="none"${o.timeline === "none" ? " selected" : ""}>Não gerar</option><option value="focused"${o.timeline === "focused" ? " selected" : ""}>Pastas de usuário, temporárias, apagados e alertas</option><option value="full"${o.timeline === "full" ? " selected" : ""}>Todos os arquivos (pode ser grande)</option></select></span></label></div>
      <div class="fx-actions"><button type="button" class="btn primary" data-act="triage"${dis(readable().length && ui.s.output)}><i class="fas fa-bolt"></i> Executar triagem</button>${ui.s.output ? "" : `<span class="fx-hint">Escolha a pasta de trabalho primeiro.</span>`}</div>
      ${result}</div></section>`;
  }

  // ---------------------------------------------------------- disk: conclusions
  const ATTENTION = { alta: ["Atenção alta", "bad"], "média": ["Atenção média", "warn"], baixa: ["Atenção baixa", "muted"] };
  const ROLES = { persistence: "Persistência", execution: "Execução", arrival: "Chegada", access: "Acesso", removal: "Remoção", network: "Rede", defense: "Defesas", account: "Conta", config: "Configuração", device: "Dispositivo", software: "Instalação", disk: "Disco" };
  const KIND_ICON = { file: "fa-file-code", account: "fa-user", host: "fa-globe", item: "fa-gear" };
  const DISK = {
    present: ["No disco", "good"], deleted: ["Apagado", "bad"], recycled: ["Na Lixeira", "warn"],
    missing: ["Não está no disco", "muted"], elsewhere: ["Outra unidade", "muted"],
  };
  const span = (a, b) => {
    const ms = Date.parse(b) - Date.parse(a);
    if (!Number.isFinite(ms) || ms <= 0) return "";
    const h = Math.floor(ms / 3600000), m = Math.round((ms % 3600000) / 60000);
    return h ? `${h} h${m ? ` ${m} min` : ""}` : `${m} min`;
  };
  const diskButtons = d => !d || d.volume == null || d.id == null ? "" :
    `${d.state !== "present" && d.readable && d.recovery !== "overwritten" && d.recovery !== "name-only" ? `<button type="button" class="btn primary small" data-act="ins-recover" data-volume="${d.volume}" data-id="${esc(d.id)}"${dis(ui.s.output)} title="Extrai o conteúdo para a pasta de trabalho, com cadeia de custódia"><i class="fas fa-trash-arrow-up"></i> Recuperar</button>` : ""}<button type="button" class="btn ghost small" data-act="ins-open" data-volume="${d.volume}" data-id="${esc(d.id)}" data-parent="${esc(d.parent ?? "")}"${dis()}><i class="fas fa-folder-open"></i> Abrir no disco</button>`;
  const diskState = d => {
    if (!d) return "";
    const [label, tone] = DISK[d.state] || [d.state, "muted"];
    return `<div class="fx-disk"><span class="fx-badge ${tone}">${esc(label)}</span>${d.state === "deleted" ? badge(d.recovery) : ""}<code title="${esc(d.path || d.cited)}">${esc(d.path || d.cited)}</code>${d.size != null ? `<span class="fx-muted">${fmtBytes(d.size)}</span>` : ""}${d.note ? `<span class="fx-hint">${esc(d.note)}</span>` : ""}<span class="fx-actions">${diskButtons(d)}</span></div>`;
  };

  function insightTeaser(i) {
    if (!hasInsights(i)) return "";
    const high = i.stories.filter(s => s.attention === "alta").length, strong = i.signals.filter(s => s.severity === "alta").length;
    return `<div class="fx-send fx-teaser"><i class="fas fa-lightbulb"></i><span><strong>${fmtNum(high)} história(s) de atenção alta · ${fmtNum(i.signals.length)} sinal(is) de limpeza ou ocultação${strong ? ` (${fmtNum(strong)} graves)` : ""}</strong><small>${i.window ? `Janela provável do incidente: ${time(i.window.start)} → ${time(i.window.end)}.` : "Achados cruzados por arquivo, conta e endereço, com o estado de cada caminho no disco."}</small></span><button type="button" class="btn primary small" data-act="ins-tab">Ver conclusões</button></div>`;
  }

  function collectCard() {
    if (!readable().length) return "";
    const free = Object.values(ui.fs).reduce((a, f) => a + (f.freeBytes || 0), 0) + (ui.s.gaps || []).reduce((a, g) => a + g[1], 0);
    const last = ui.collect.last;
    return `<section class="ws-card"><div class="fx-body fx-collect"><div><h2><i class="fas fa-layer-group"></i> Coletar tudo e levar para a Análise</h2>
      <p class="fx-hint">${logical() ? "Um clique: extrai os logs e o que a Análise lê (EVTX, logs de texto, Prefetch…), lê os artefatos coletados (registro, Lixeira, atalhos, históricos), tira as conclusões e abre tudo na Análise." : "Um clique: triagem completa (logs em uso e apagados ainda recuperáveis, artefatos, diário USN), logs reconstituídos do espaço livre e de fora das partições, conclusões, e abre tudo na Análise."}</p>
      ${logical() ? "" : `<label class="fx-check"><input type="checkbox" data-collect-carve${ui.collect.carve ? " checked" : ""}> Procurar também logs no espaço livre${free ? ` (${fmtBytes(free)} para ler)` : ""}</label>`}
      ${last ? `<p class="fx-hint">Última coleta: ${fmtNum(last.analysis.length)} arquivo(s)${last.carved ? `, ${fmtNum(last.carved)} reconstituídos de ${fmtBytes(last.scanned)} lidos` : ""}.</p>` : ""}</div>
      <div class="fx-actions"><button type="button" class="btn primary" data-act="collect"${dis(ui.s.output)}><i class="fas fa-layer-group"></i> Coletar tudo</button>${ui.s.output ? "" : `<span class="fx-hint">Escolha a pasta de trabalho primeiro.</span>`}</div></div></section>`;
  }

  function windowCard(w) {
    if (!w) return "";
    const duration = span(w.start, w.end);
    return `<section class="ws-card fx-window"><div class="card-heading"><h2><i class="fas fa-crosshairs"></i> Janela provável do incidente</h2><div class="fx-actions"><button type="button" class="btn primary small" data-act="ins-window"${dis(ui.analysis.length)} title="Abre os arquivos prontos na Análise com o filtro de horário desta janela (1 h de margem)"><i class="fas fa-filter"></i> Levar para a Análise neste período</button></div></div><div class="fx-body">
      <p class="fx-window-range"><strong>${time(w.start)}</strong> <i class="fas fa-arrow-right"></i> <strong>${time(w.end)}</strong>${duration ? ` <span class="fx-muted">· ${duration}</span>` : ""}</p>
      <p class="fx-hint">Onde se concentram ${fmtNum(w.count)} acontecimentos suspeitos de tipos diferentes (só datas em UTC; horários locais sem fuso ficam fora do cálculo).</p>
      <div class="fx-cats">${w.reasons.map(([l, n]) => `<span class="fx-chip">${esc(l)} <b>${fmtNum(n)}</b></span>`).join("")}</div>
      <div class="fx-scroll"><table class="ws-table fx-dense"><tbody>${w.moments.map(m => `<tr><td class="fx-when">${time(m.time)}</td><td><span class="fx-chip">${esc(m.label)}</span></td><td>${esc(m.message)}</td></tr>`).join("")}</tbody></table></div></div></section>`;
  }

  function signalsCard(list) {
    if (!list.length) return "";
    const actions = g => g.actions.map(a => a.kind === "recover" ? `<button type="button" class="btn ghost small" data-act="ins-recover" data-volume="${a.volume}" data-id="${esc(a.id)}"${dis(ui.s.output)}><i class="fas fa-trash-arrow-up"></i> ${esc(a.label)}</button>`
      : a.kind === "open" ? `<button type="button" class="btn ghost small" data-act="ins-open" data-volume="${a.volume}" data-id="${esc(a.id)}" data-parent="${esc(a.parent ?? "")}"${dis()}><i class="fas fa-folder-open"></i> ${esc(a.label)}</button>`
      : `<button type="button" class="btn ghost small" data-act="ins-carve" data-volume="${a.volume ?? ""}"${dis(ui.s.output)}><i class="fas fa-wand-magic-sparkles"></i> ${esc(a.label)}</button>`).join("");
    const items = g => !g.items.length ? "" : g.items.length <= 3 ? `<ul class="fx-list">${g.items.map(x => `<li>${esc(x)}</li>`).join("")}</ul>` : `<details class="fx-meta"><summary>${fmtNum(g.items.length)} item(ns)</summary><ul class="fx-list">${g.items.map(x => `<li>${esc(x)}</li>`).join("")}</ul></details>`;
    return `<section class="ws-card"><div class="card-heading"><h2><i class="fas fa-eraser"></i> Sinais de limpeza e ocultação</h2><span>${fmtNum(list.length)}</span></div><div class="fx-body fx-signals">${list.map(g => `<article class="fx-signal sev-${g.severity === "alta" ? "high" : g.severity === "média" ? "mid" : "low"}">
      <header><span class="fx-badge ${ATTENTION[g.severity]?.[1] || "muted"}">${esc(g.severity)}</span><strong>${esc(g.title)}</strong>${g.time ? `<span class="fx-when">${time(g.time)}${g.end && g.end !== g.time ? ` → ${time(g.end)}` : ""}</span>` : ""}</header>
      <p>${esc(g.detail)}</p>${items(g)}${g.actions.length ? `<div class="fx-actions">${actions(g)}</div>` : ""}</article>`).join("")}</div></section>`;
  }

  function storyCard(s) {
    const [att, tone] = ATTENTION[s.attention] || ["", "muted"];
    const dots = Array.from({ length: 5 }, (_, i) => `<i class="${i < Math.min(5, s.sources) ? "on" : ""}"></i>`).join("");
    const ev = s.evidence.map(e => `<tr class="${e.deleted ? "fx-deleted" : ""}"><td class="fx-when">${time(e.time)}</td><td><span class="fx-chip">${esc(e.label)}</span></td><td>${esc(e.message)}${e.suspicious ? ` <span class="fx-badge bad">${esc(e.suspicious)}</span>` : ""}<div class="fx-hint">${esc(e.source)}</div></td></tr>`).join("");
    return `<article class="fx-story att-${s.attention === "alta" ? "high" : s.attention === "média" ? "mid" : "low"}">
      <header><i class="fas ${KIND_ICON[s.kind] || "fa-circle"}"></i><strong>${esc(s.title)}</strong><span class="fx-badge ${tone}">${esc(att)}</span><span class="fx-conf" title="Fontes independentes: tipos diferentes de artefato que contam a mesma história">${dots}<small>${fmtNum(s.sources)} fonte(s)</small></span></header>
      ${s.subject !== s.title ? `<p class="fx-path" title="${esc(s.subject)}">${esc(s.subject)}</p>` : ""}
      <p class="fx-story-summary">${esc(s.summary)}</p>
      <div class="fx-cats">${s.roles.map(r => `<span class="fx-chip">${esc(ROLES[r] || r)}</span>`).join("")}${s.aliases.map(a => `<span class="fx-chip">${esc(a)}</span>`).join("")}</div>
      ${s.reasons.length ? `<div class="fx-cats">${s.reasons.map(r => `<span class="fx-chip warn">${esc(r)}</span>`).join("")}</div>` : ""}
      ${diskState(s.disk)}
      <details class="fx-meta"><summary>Evidências (${fmtNum(s.evidence.length)})${s.first ? ` · ${time(s.first)}${s.last && s.last !== s.first ? ` → ${time(s.last)}` : ""}` : ""}</summary><div class="fx-scroll"><table class="ws-table fx-dense"><tbody>${ev}</tbody></table></div></details></article>`;
  }

  function storiesCard(i) {
    const f = ui.insights;
    const list = i.stories.filter(s => (f.show === "all" || s.attention !== "baixa") && (!f.kind || s.kind === f.kind));
    const kinds = [["", "Tudo"], ["file", "Arquivos"], ["account", "Contas"], ["host", "Endereços"], ["item", "Configurações"]];
    const low = i.stories.filter(s => s.attention === "baixa").length;
    return `<section class="ws-card"><div class="card-heading"><h2><i class="fas fa-diagram-project"></i> Histórias por arquivo, conta e endereço</h2><span>${fmtNum(i.storiesTotal)}${i.storiesTotal > i.stories.length ? ` · mostrando ${fmtNum(i.stories.length)}` : ""}</span></div>
      <div class="fx-toolbar"><select data-insights="kind">${kinds.map(([v, l]) => `<option value="${v}"${f.kind === v ? " selected" : ""}>${esc(l)}</option>`).join("")}</select><select data-insights="show"><option value="relevant"${f.show === "relevant" ? " selected" : ""}>Atenção alta e média</option><option value="all"${f.show === "all" ? " selected" : ""}>Todas (inclui ${fmtNum(low)} de atenção baixa)</option></select></div>
      <div class="fx-body"><p class="fx-hint">Cada história junta tudo o que os artefatos dizem sobre a mesma coisa (um executável, uma conta, um endereço remoto): como chegou, se executou, se inicia sozinho, se foi apagado. Quanto mais tipos diferentes de artefato concordam, maior a confiança.</p>
      <div class="fx-stories">${list.map(storyCard).join("") || `<p class="fx-hint">Nada com este filtro.</p>`}</div></div></section>`;
  }

  function pathsCard(p) {
    if (!p.total) return "";
    const rows = p.rows.map(r => `<tr><td><span class="fx-badge ${DISK[r.disk.state]?.[1] || "muted"}">${esc(DISK[r.disk.state]?.[0] || r.disk.state)}</span> ${r.disk.state === "deleted" ? badge(r.disk.recovery) : ""}</td><td class="fx-data">${esc(r.disk.cited)}${r.disk.note ? `<div class="fx-hint">${esc(r.disk.note)}</div>` : ""}</td><td>${r.by.map(b => `<span class="fx-chip${r.suspicious ? " warn" : ""}">${esc(b)}</span>`).join(" ")}</td><td><span class="fx-actions">${diskButtons(r.disk)}</span></td></tr>`).join("");
    return `<section class="ws-card"><div class="card-heading"><h2><i class="fas fa-route"></i> Caminhos citados pelos artefatos</h2><span>${fmtNum(p.total)}</span></div><div class="fx-body">
      <p class="fx-hint">Todo caminho que um artefato menciona (programas executados, inicializações, tarefas, downloads, atalhos) conferido no disco. Abaixo, os que não estão mais lá: apagados ainda recuperáveis primeiro.</p>
      <div class="fx-cats">${p.counts.map(([k, n]) => `<span class="fx-chip">${esc(DISK[k]?.[0] || k)} <b>${fmtNum(n)}</b></span>`).join("")}</div>
      ${rows ? `<div class="fx-scroll fx-tall"><table class="ws-table fx-dense"><thead><tr><th>Estado</th><th>Caminho citado</th><th>Citado por</th><th></th></tr></thead><tbody>${rows}</tbody></table></div>` : `<p class="fx-hint">Todos os caminhos citados estão no disco.</p>`}
      ${p.truncated ? `<p class="fx-hint">Lista limitada aos ${fmtNum(p.rows.length)} mais relevantes.</p>` : ""}</div></section>`;
  }

  function insightsTab() {
    const i = ui.triage.result?.insights;
    if (!i) return `<section class="ws-card"><div class="fx-body"><p class="fx-hint">As conclusões saem da triagem: histórias por arquivo, conta e endereço, o estado no disco de cada caminho citado, sinais de limpeza de logs e de ocultação e a janela provável do incidente.</p><div class="fx-actions"><button type="button" class="btn primary" data-act="collect"${dis(ui.s.output && readable().length)}><i class="fas fa-layer-group"></i> Coletar tudo</button><button type="button" class="btn ghost" data-act="triage"${dis(ui.s.output && readable().length)}><i class="fas fa-bolt"></i> Só a triagem</button>${ui.s.output ? "" : `<span class="fx-hint">Escolha a pasta de trabalho primeiro.</span>`}</div></div></section>`;
    const logs = i.logs.length ? `<details class="fx-meta fx-pad"><summary>Logs de eventos conferidos (${fmtNum(i.logs.length)})</summary><table class="ws-table fx-dense"><tbody>${i.logs.map(l => `<tr><td class="fx-data">${esc(l.file)}</td><td class="num">${fmtNum(l.records)} registros</td><td class="fx-when">${l.first ? `${time(l.first)} → ${time(l.last)}` : ""}</td><td>${l.error ? `<span class="fx-badge warn">${esc(l.error)}</span>` : l.clears.length || l.gaps.length ? `<span class="fx-badge bad">${fmtNum(l.clears.length)} limpeza(s) · ${fmtNum(l.gaps.length)} buraco(s)</span>` : `<span class="fx-badge good">numeração contínua</span>`}</td></tr>`).join("")}</tbody></table></details>` : "";
    return windowCard(i.window) + signalsCard(i.signals) + storiesCard(i) + pathsCard(i.paths) + logs;
  }

  // ---------------------------------------------------------- content inventory
  const kindOf = id => ui.inventory.view?.kinds?.[id] || { id, label: id, icon: "fas fa-file" };
  const itemButtons = it => {
    const k = kindOf(it.kind);
    return `${k.open ? `<button type="button" class="btn primary small" data-act="open-inner" data-volume="${it.volume}" data-id="${esc(it.id)}" data-kind="${esc(k.open)}"${dis()}><i class="fas ${k.open === "memory" ? "fa-memory" : "fa-compact-disc"}"></i> Abrir aqui</button>` : ""}<button type="button" class="btn ghost small" data-act="ins-open" data-volume="${it.volume}" data-id="${esc(it.id)}" data-parent="${esc(it.parent ?? "")}"${dis()} title="Mostra no Arquivos"><i class="fas fa-folder-open"></i></button><button type="button" class="btn ghost small" data-act="extract-item" data-volume="${it.volume}" data-id="${esc(it.id)}"${dis()} title="Extrair"><i class="fas fa-file-export"></i></button>${k.analysis ? `<button type="button" class="btn ghost small" data-act="send-item" data-volume="${it.volume}" data-id="${esc(it.id)}"${dis()} title="Extrair e abrir na Análise"><i class="fas fa-arrow-right-to-bracket"></i></button>` : ""}`;
  };
  const itemRow = (it, why = "") => `<tr${it.alerts?.length ? ' class="fx-flag"' : ""}><td><div class="fx-name"><i class="${esc(kindOf(it.kind).icon)}"></i> <span title="${esc(it.path)}">${esc(it.path)}</span></div>${why}</td><td class="fx-type">${esc(kindOf(it.kind).label)}${it.detail ? `<div class="fx-hint">${esc(it.detail)}</div>` : ""}</td><td class="num">${fmtBytes(it.size)}</td><td class="fx-when">${time(it.modified)}</td><td><span class="fx-actions fx-row-actions">${itemButtons(it)}</span></td></tr>`;

  function groupList(g) {
    const f = ui.inventory, q = f.filter.toLowerCase();
    const items = g.items.filter(it => (!f.kind || it.kind === f.kind) && (!q || it.path.toLowerCase().includes(q)));
    const kinds = g.kinds.length > 1 ? `<select data-inv-kind><option value="">Todos os tipos (${fmtNum(g.count)})</option>${g.kinds.map(k => `<option value="${esc(k.id)}"${f.kind === k.id ? " selected" : ""}>${esc(kindOf(k.id).label)} (${fmtNum(k.count)})</option>`).join("")}</select>` : "";
    const sel = f.kind ? g.kinds.find(k => k.id === f.kind) : null;
    const selKind = sel ? kindOf(sel.id) : null;
    return `<section class="ws-card fx-group-list"><div class="card-heading"><h2><i class="${esc(g.icon)}"></i> ${esc(g.label)}</h2><div class="fx-actions"><button type="button" class="btn ghost small" data-act="inv-close"><i class="fas fa-xmark"></i></button></div></div>
      <div class="fx-toolbar">${kinds}<input type="search" data-inv-filter placeholder="Filtrar por caminho" value="${esc(f.filter)}">
        ${sel ? `<button type="button" class="btn ghost small" data-act="kind-extract" data-kind="${esc(sel.id)}"${dis()}><i class="fas fa-file-export"></i> Extrair os ${fmtNum(sel.count)} (${esc(selKind.label)})</button>${selKind.analysis ? `<button type="button" class="btn ghost small" data-act="kind-send" data-kind="${esc(sel.id)}"${dis()}><i class="fas fa-arrow-right-to-bracket"></i> Enviar à Análise</button>` : ""}` : ""}</div>
      <div class="fx-scroll fx-tall"><table class="ws-table fx-dense"><thead><tr><th>Caminho</th><th>Tipo</th><th class="num">Tamanho</th><th>Modificado</th><th></th></tr></thead><tbody>${items.slice(0, 3000).map(it => itemRow(it)).join("") || `<tr><td colspan="5">Nada com este filtro.</td></tr>`}</tbody></table></div>
      <p class="fx-hint fx-pad">${fmtNum(items.length)} de ${fmtNum(g.count)}${g.truncated ? ` · a lista mostra os primeiros ${fmtNum(g.items.length)}; “Extrair todos” inclui todos` : ""}</p></section>`;
  }

  function contentTab() {
    const inv = ui.inventory.view;
    if (!readable().length) return `<p class="notice">Nenhum volume navegável nesta imagem.</p>`;
    if (!inv) return `<section class="ws-card"><div class="fx-body"><p class="fx-hint">Identifica cada arquivo pelo nome e pelo conteúdo (assinatura e cabeçalho, não só a extensão) e agrupa: cópias da memória e imagens de disco (que abrem aqui mesmo), logs que a Análise lê, artefatos do sistema, registro, executáveis e scripts, chaves, documentos… Aponta o que merece atenção, como um programa com extensão de foto ou uma nota de resgate.</p><div class="fx-actions"><button type="button" class="btn primary" data-act="inventory"${dis()}><i class="fas fa-shapes"></i> Identificar o conteúdo</button></div></div></section>`;
    const analysisKinds = Object.values(inv.kinds).filter(k => k.analysis).map(k => k.id);
    const readableCount = inv.groups.reduce((a, g) => a + g.analysis, 0);
    const open = inv.groups.find(g => g.id === ui.inventory.open);
    const summary = `<section class="ws-card"><div class="card-heading"><h2><i class="fas fa-shapes"></i> O que há ${logical() ? "nesta coleta" : "nesta imagem"}</h2><div class="fx-actions"><button type="button" class="btn ghost small" data-act="inventory" data-refresh="1"${dis()} title="Lê de novo"><i class="fas fa-rotate"></i></button></div></div><div class="fx-body">
      <div class="fx-stats"><div><b>${fmtNum(inv.files)}</b><span>arquivos · ${fmtBytes(inv.bytes)}</span></div><div><b>${fmtNum(inv.groups.length)}</b><span>grupos de tipos</span></div><div class="${inv.openable.length ? "good" : ""}"><b>${fmtNum(inv.openableTotal ?? inv.openable.length)}</b><span>evidências dentro (memória, discos)</span></div><div class="${inv.alerts.length ? "bad" : ""}"><b>${fmtNum(inv.alertsTotal ?? inv.alerts.length)}</b><span>merecem atenção</span></div></div>
      ${inv.partial ? `<p class="fx-hint">Muitos arquivos: só os de nome duvidoso tiveram o início lido (${fmtNum(inv.sniffed)}); os demais foram identificados pela extensão.</p>` : ""}
      ${inv.notes.map(n => `<p class="notice">${esc(n)}</p>`).join("")}
      <div class="fx-actions"><button type="button" class="btn primary" data-act="extract-all"${dis()} title="Copia todos os arquivos para a pasta de trabalho, na mesma estrutura de pastas, com cadeia de custódia"><i class="fas fa-file-export"></i> Extrair tudo</button>${readableCount ? `<button type="button" class="btn primary" data-act="send-readable" data-kinds="${esc(analysisKinds.join(","))}"${dis()} title="Extrai os ${fmtNum(readableCount)} arquivos que a Análise lê como estão e abre na Análise"><i class="fas fa-arrow-right-to-bracket"></i> Enviar à Análise o que ela lê (${fmtNum(readableCount)})</button>` : ""}</div></div></section>`;
    const openable = inv.openable.length ? `<section class="ws-card"><div class="card-heading"><h2><i class="fas fa-box-open"></i> Evidências dentro desta</h2><span>abrem aqui mesmo, sem extrair</span></div><div class="fx-scroll"><table class="ws-table fx-dense"><thead><tr><th>Arquivo</th><th>Tipo</th><th class="num">Tamanho</th><th>Modificado</th><th></th></tr></thead><tbody>${inv.openable.map(it => itemRow(it)).join("")}</tbody></table></div></section>` : "";
    const alerts = inv.alerts.length ? `<section class="ws-card"><div class="card-heading"><h2><i class="fas fa-triangle-exclamation"></i> Merecem atenção</h2><span>${fmtNum(inv.alertsTotal ?? inv.alerts.length)}${(inv.alertsTotal ?? 0) > inv.alerts.length ? ` · mostrando ${fmtNum(inv.alerts.length)}` : ""}</span></div><div class="fx-scroll${inv.alerts.length > 8 ? " fx-tall" : ""}"><table class="ws-table fx-dense"><thead><tr><th>Arquivo</th><th>Tipo</th><th class="num">Tamanho</th><th>Modificado</th><th></th></tr></thead><tbody>${inv.alerts.map(it => itemRow(it, it.alerts.map(a => `<div class="fx-alert-line"><i class="fas fa-triangle-exclamation"></i> ${esc(a)}</div>`).join(""))).join("")}</tbody></table></div></section>` : "";
    const groups = `<section class="ws-card"><div class="card-heading"><h2><i class="fas fa-layer-group"></i> Por tipo</h2></div><div class="fx-body"><div class="fx-groups">${inv.groups.map(g => `<article class="fx-group${ui.inventory.open === g.id ? " open" : ""}">
      <header><i class="${esc(g.icon)}"></i><strong>${esc(g.label)}</strong><span class="fx-muted">${fmtNum(g.count)} · ${fmtBytes(g.bytes)}</span></header>
      <p class="fx-hint">${esc(g.hint)}</p>
      <div class="fx-cats">${g.kinds.slice(0, 8).map(k => `<button type="button" class="fx-chip fx-kind" data-act="inv-show" data-group="${esc(g.id)}" data-kind="${esc(k.id)}" title="${esc(kindOf(k.id).label)}: ${fmtBytes(k.bytes)}"><i class="${esc(kindOf(k.id).icon)}"></i> ${esc(kindOf(k.id).label)} <b>${fmtNum(k.count)}</b></button>`).join("")}${g.kinds.length > 8 ? `<span class="fx-chip">+${fmtNum(g.kinds.length - 8)}</span>` : ""}</div>
      <div class="fx-actions"><button type="button" class="btn ghost small" data-act="inv-show" data-group="${esc(g.id)}"><i class="fas fa-list"></i> Ver</button><button type="button" class="btn ghost small" data-act="group-extract" data-group="${esc(g.id)}"${dis()}><i class="fas fa-file-export"></i> Extrair todos</button>${g.analysis ? `<button type="button" class="btn ghost small" data-act="group-send" data-group="${esc(g.id)}"${dis()} title="Extrai os que a Análise lê e abre na Análise"><i class="fas fa-arrow-right-to-bracket"></i> Enviar à Análise${g.analysis < g.count ? ` (${fmtNum(g.analysis)})` : ""}</button>` : ""}</div></article>`).join("")}</div></div></section>`;
    return summary + openable + alerts + (open ? groupList(open) : "") + groups;
  }

  // ---------------------------------------------------------- disk: files
  function volumePicker(act) {
    const vols = readable();
    return `<label class="fx-inline">Volume<select data-volume-pick="${act}">${vols.map(v => `<option value="${v.index}"${v.index === ui.vol ? " selected" : ""}>${esc(volName(v))} · ${esc(v.filesystem)}</option>`).join("")}</select></label>`;
  }

  // File tables: the same columns everywhere (no "Origem" in logical images, where it is always AD1).
  const fileHead = () => `<thead><tr><th></th><th>Nome</th><th>Tipo</th><th class="num">Tamanho</th><th>Modificado</th><th>Criado</th>${logical() ? "" : "<th>Origem</th>"}</tr></thead>`;
  const fileCols = () => logical() ? 6 : 7;

  function entryRow(e, withPath = false) {
    const key = `${ui.vol}:${e.id}`;
    const checked = ui.selection.has(key) ? " checked" : "";
    const flags = (e.flags || []).map(f => `<span class="fx-chip warn">${esc(f)}</span>`).join("");
    const canSelect = !e.dir || !e.deleted;
    return `<tr class="${e.deleted ? "fx-deleted" : ""}${ui.detail?.entry?.id === e.id ? " selected" : ""}${e.kind?.alerts?.length ? " fx-flag" : ""}" data-entry="${esc(e.id)}" data-dir="${e.dir}">
      <td class="fx-pick">${canSelect ? `<input type="checkbox" data-select="${esc(e.id)}" data-name="${esc(e.name)}"${checked} aria-label="Selecionar">` : ""}</td>
      <td><div class="fx-name"><i class="${icon(e)}"></i> <span>${esc(withPath && e.path ? e.path : e.name)}</span> ${e.deleted ? badge(e.recovery) : ""}${flags}${alertBadges(e.kind)}</div></td>
      <td class="fx-type" title="${esc(kindLabel(e.kind))}">${e.dir ? "Pasta" : esc(e.kind?.label || "")}</td>
      <td class="num">${e.dir ? "" : fmtBytes(e.size)}</td><td class="fx-when">${time(e.modified)}</td><td class="fx-when">${time(e.created)}</td>${logical() ? "" : `<td class="fx-muted">${esc(e.origin || "")}</td>`}</tr>`;
  }

  function selectionBar() {
    const n = ui.selection.size;
    if (!n) return "";
    return `<div class="fx-selection"><span><b>${fmtNum(n)}</b> selecionado(s)</span><button type="button" class="btn primary small" data-act="extract"${dis(ui.s.output)}><i class="fas fa-file-export"></i> Extrair para a pasta de trabalho</button><button type="button" class="btn ghost small" data-act="clearsel">Limpar seleção</button>${ui.s.output ? "" : `<span class="fx-hint">Escolha a pasta de trabalho primeiro.</span>`}</div>`;
  }

  // Hashes computed here next to the ones taken at acquisition (AD1 keeps MD5/SHA-1 per file).
  function hashCheck(d) {
    if (!d.hashes) return "";
    const stored = Object.fromEntries((d.entry.extra || []).filter(([k]) => / gravado$/.test(k)).map(([k, v]) => [k.replace(/ gravado$/, ""), v.toLowerCase()]));
    const rows = d.hashes.map(([k, h]) => {
      const was = stored[k];
      const state = was == null ? "" : was === h.toLowerCase() ? ' <span class="fx-badge good">confere com a aquisição</span>' : ' <span class="fx-badge bad">NÃO confere com a aquisição</span>';
      return `<dt>${esc(k)}</dt><dd><code>${esc(h)}</code>${state}</dd>`;
    }).join("");
    return `<dl class="fx-kv">${rows}</dl>`;
  }

  function detailPanel() {
    const d = ui.detail;
    if (!d) return `<div class="fx-detail fx-placeholder"><i class="fas fa-arrow-pointer"></i><p>Escolha um arquivo para ver o tipo, datas, fluxos, conteúdo e estimativa de recuperação.</p></div>`;
    const e = d.entry, k = d.kind || e.kind;
    const times = [["Criado", e.created], ["Modificado", e.modified], ["Acessado", e.accessed], ["Alterado (metadados)", e.changed]].filter(([, t]) => t);
    const extra = (e.extra || []).map(([key, v]) => `<dt>${esc(key)}</dt><dd>${/^\d{4}-\d{2}-\d{2}T/.test(v) ? time(v) : /^[0-9a-f]{32,64}$/i.test(v) ? `<code>${esc(v)}</code>` : esc(v)}</dd>`).join("");
    const streams = (e.streams || []).length ? `<h4>Fluxos de dados alternativos</h4><ul class="fx-list">${e.streams.map(st => `<li><code>${esc(st.name)}</code> · ${fmtBytes(st.size)} <button type="button" class="btn ghost small" data-act="extract-stream" data-stream="${esc(st.name)}"${dis(ui.s.output)}>Extrair</button></li>`).join("")}</ul>` : "";
    const rec = e.deleted ? `<div class="fx-recovery">${badge(e.recovery) || ""}<span>${esc(RECOVERY[e.recovery]?.[2] || "Apagado")}</span></div>` : "";
    const type = k && !e.dir ? `<dt>Tipo</dt><dd><i class="${esc(k.icon)}"></i> ${esc(k.label)}${k.detail ? ` · ${esc(k.detail)}` : ""}${k.byContent ? "" : ' <span class="fx-muted" title="O conteúdo não foi lido ou não tem assinatura reconhecível">(pelo nome)</span>'}</dd>` : "";
    const alerts = (k?.alerts || []).map(a => `<p class="notice fx-alert"><i class="fas fa-triangle-exclamation"></i> ${esc(a)}</p>`).join("");
    const actions = !e.dir && e.readable ? [
      k?.open ? `<button type="button" class="btn primary small" data-act="open-inner" data-volume="${ui.vol}" data-id="${esc(e.id)}" data-kind="${esc(k.open)}"${dis()} title="Abre sem extrair: segmentos e discos-pai são procurados ao lado"><i class="fas ${k.open === "memory" ? "fa-memory" : "fa-compact-disc"}"></i> ${OPEN_LABEL[k.open]}</button>` : "",
      `<button type="button" class="btn ${k?.open ? "ghost" : "primary"} small" data-act="extract-one"${dis()}><i class="fas fa-file-export"></i> Extrair</button>`,
      k?.analysis ? `<button type="button" class="btn ghost small" data-act="send-one"${dis()} title="Extrai e abre na Análise"><i class="fas fa-arrow-right-to-bracket"></i> Enviar à Análise</button>` : "",
      `<button type="button" class="btn ghost small" data-act="hash"${dis()}><i class="fas fa-hashtag"></i> Hashes</button>`,
    ].join("") : e.dir ? `<button type="button" class="btn ghost small" data-act="extract-one"${dis()}><i class="fas fa-file-export"></i> Extrair a pasta</button>` : "";
    return `<div class="fx-detail"><h3><i class="${icon(k ? { ...e, kind: k } : e)}"></i> ${esc(e.name)}</h3><p class="fx-path" title="${esc(d.path)}">${esc(d.path)}</p>${rec}${alerts}
      <dl class="fx-kv">${type}<dt>Tamanho</dt><dd>${fmtBytes(e.size)}${e.size >= 1024 ? ` (${fmtNum(e.size)} bytes)` : ""}</dd>${d.signature ? `<dt>Conteúdo</dt><dd>${esc(d.signature)}</dd>` : ""}${d.artifact ? `<dt>Artefato</dt><dd>${esc(d.artifact)}</dd>` : ""}${e.record != null ? `<dt>Registro/inode</dt><dd>${fmtNum(e.record)}</dd>` : ""}<dt>Origem</dt><dd>${esc(e.origin)}</dd>${times.map(([key, t]) => `<dt>${key}</dt><dd>${time(t)}</dd>`).join("")}${extra}</dl>
      ${(e.flags || []).length ? `<div class="fx-cats">${e.flags.map(f => `<span class="fx-chip warn">${esc(f)}</span>`).join("")}</div>` : ""}
      ${streams}
      <div class="fx-actions">${actions}${d.artifact === "hive" ? `<button type="button" class="btn ghost small" data-act="open-hive"${dis()}><i class="fas fa-sitemap"></i> Abrir no Registro</button>` : ""}</div>
      ${hashCheck(d)}
      ${d.preview ? `<h4>Início do conteúdo</h4><pre class="fx-preview ${d.previewKind}">${esc(d.preview)}</pre>` : e.deleted && !e.readable ? `<p class="fx-hint">O conteúdo não pode ser lido.</p>` : ""}</div>`;
  }

  function filesTab() {
    if (!readable().length) return `<p class="notice">Nenhum volume navegável nesta imagem.</p>`;
    if (ui.vol == null || !ui.fs[ui.vol]) return `<section class="ws-card"><div class="fx-body">${volumePicker("files")}<p class="fx-hint">Lendo o volume…</p></div></section>`;
    const l = ui.listing, f = ui.find, r = f.result;
    const crumbs = l ? `<nav class="fx-crumbs"><button type="button" class="btn ghost small" data-act="root"><i class="fas fa-house"></i></button>${(l.path || "").split(/[\\/]/).filter(Boolean).map(p => `<span>${esc(p)}</span>`).join('<i class="fas fa-chevron-right"></i>')}${l.parent != null ? `<button type="button" class="btn ghost small" data-act="up" title="Pasta acima"><i class="fas fa-arrow-up"></i></button>` : ""}
      <span class="fx-crumb-actions"><button type="button" class="btn ghost small" data-act="extract-dir"${dis()} title="Copia ${l.parent == null ? "o volume inteiro" : "esta pasta e tudo o que há dentro"} para a pasta de trabalho, com cadeia de custódia"><i class="fas fa-file-export"></i> ${l.parent == null ? "Extrair tudo" : "Extrair esta pasta"}</button></span></nav>` : "";
    const rows = r ? r.entries.map(e => entryRow(e, true)).join("") : l ? l.entries.slice(0, 3000).map(e => entryRow(e)).join("") : "";
    const foundFiles = r ? r.entries.filter(e => !e.dir && (e.readable ?? true)).length : 0;
    const count = r ? `${fmtNum(r.total)} encontrados${r.truncated ? ` · mostrando ${fmtNum(r.entries.length)}` : ""}` : l ? `${fmtNum(l.entries.length)} itens${l.entries.length > 3000 ? " · mostrando 3.000 (use a busca)" : ""}` : "";
    return `<section class="ws-card"><div class="fx-toolbar">${volumePicker("files")}
        <form class="fx-search" data-form="find"><input type="search" name="text" placeholder="Nome, parte do caminho ou curinga (*.evtx, ntuser*)" value="${esc(f.text)}" spellcheck="false"><select name="category">${CATEGORIES.map(([v, l2]) => `<option value="${v}"${v === f.category ? " selected" : ""}>${esc(l2)}</option>`).join("")}</select><label class="fx-check"><input type="checkbox" name="deletedOnly"${f.deletedOnly ? " checked" : ""}> só apagados</label><button type="submit" class="btn ghost small"${dis()}><i class="fas fa-magnifying-glass"></i> Buscar</button>${r ? `<button type="button" class="btn ghost small" data-act="clearfind">Voltar às pastas</button>` : ""}</form>${foundFiles ? `<button type="button" class="btn ghost small" data-act="extract-found"${dis()} title="Extrai os ${fmtNum(foundFiles)} arquivos encontrados"><i class="fas fa-file-export"></i> Extrair os encontrados</button>` : ""}</div>
      ${r ? "" : crumbs}${selectionBar()}
      <div class="fx-split"><div class="fx-scroll fx-tall"><table class="ws-table fx-dense fx-files">${fileHead()}<tbody>${rows || `<tr><td colspan="${fileCols()}">Pasta vazia.</td></tr>`}</tbody></table><p class="fx-hint fx-pad">${count}</p></div>${detailPanel()}</div></section>`;
  }

  // ---------------------------------------------------------- disk: deleted
  function deletedTab() {
    if (!readable().length) return `<p class="notice">Nenhum volume navegável nesta imagem.</p>`;
    const r = ui.deleted.result;
    const summary = r ? `<div class="fx-cats">${r.byRecovery.map(([k, n]) => `<span class="fx-chip">${RECOVERY[k] ? esc(RECOVERY[k][0]) : esc(k)} <b>${fmtNum(n)}</b></span>`).join("")}</div>` : "";
    const filter = ui.deleted.filter.toLowerCase();
    const entries = r ? r.entries.filter(e => !filter || (e.path || e.name).toLowerCase().includes(filter)) : [];
    return `<section class="ws-card"><div class="fx-toolbar">${volumePicker("deleted")}<button type="button" class="btn primary small" data-act="list-deleted"${dis(ui.fs[ui.vol])}><i class="fas fa-trash-arrow-up"></i> Listar apagados</button>${r ? `<input type="search" data-deleted-filter placeholder="Filtrar a lista" value="${esc(ui.deleted.filter)}">` : ""}</div>
      <div class="fx-body"><p class="fx-hint">Arquivos e pastas apagados encontrados pelos metadados: registros da MFT não reaproveitados, nomes na folga dos índices NTFS, entradas de diretório FAT/exFAT e inodes ext. A coluna “Recuperação” estima se o conteúdo ainda está no disco, comparando os clusters com o mapa de alocação. Nada precisa ser “recuperado” antes: selecione e extraia.</p>${summary}</div>
      ${selectionBar()}
      ${r ? `<div class="fx-split"><div class="fx-scroll fx-tall"><table class="ws-table fx-dense fx-files">${fileHead()}<tbody>${entries.slice(0, 5000).map(e => entryRow(e, true)).join("") || `<tr><td colspan="${fileCols()}">Nenhum item apagado encontrado.</td></tr>`}</tbody></table><p class="fx-hint fx-pad">${fmtNum(r.total)} apagados${r.truncated || entries.length > 5000 ? " · lista limitada; use a busca em Arquivos para refinar" : ""}</p></div>${detailPanel()}</div>` : ""}</section>`;
  }

  // ---------------------------------------------------------- disk: registry
  function registryTab() {
    const g = ui.registry;
    if (!g) return `<section class="ws-card"><div class="fx-body"><p class="fx-hint">Abra uma colmeia (SYSTEM, SOFTWARE, SAM, NTUSER.DAT, UsrClass.dat, Amcache.hve) pelo painel do arquivo em Arquivos, ou encontre as colmeias desta imagem:</p><div class="fx-actions"><button type="button" class="btn primary small" data-act="find-hives"${dis(readable().length)}><i class="fas fa-magnifying-glass"></i> Procurar colmeias</button></div>
      ${ui.hives ? `<div class="fx-scroll"><table class="ws-table fx-dense"><tbody>${ui.hives.map(h => `<tr><td><i class="fas fa-sitemap"></i> ${esc(h.path)} ${h.deleted ? badge(h.recovery) : ""}</td><td class="num">${fmtBytes(h.size)}</td><td><button type="button" class="btn ghost small" data-act="hive" data-volume="${h.volume}" data-id="${esc(h.id)}" data-name="${esc(h.path)}"${dis()}>Abrir</button></td></tr>`).join("") || `<tr><td>Nenhuma colmeia encontrada.</td></tr>`}</tbody></table></div>` : ""}</div></section>`;
    const v = g.view;
    const parts = g.key ? g.key.split("\\") : [];
    const crumbs = `<nav class="fx-crumbs"><button type="button" class="btn ghost small" data-act="regkey" data-key=""><i class="fas fa-house"></i></button>${parts.map((p, i) => `<button type="button" class="btn ghost small" data-act="regkey" data-key="${esc(parts.slice(0, i + 1).join("\\"))}">${esc(p)}</button>`).join('<i class="fas fa-chevron-right"></i>')}</nav>`;
    return `<section class="ws-card"><div class="card-heading"><h2><i class="fas fa-sitemap"></i> ${esc(g.name)}</h2><div class="fx-actions"><button type="button" class="btn ghost small" data-act="close-hive">Outra colmeia</button></div></div>
      <div class="fx-body">${v ? `<p class="fx-hint">Colmeia${v.hiveName ? ` “${esc(v.hiveName)}”` : ""} gravada pela última vez em ${time(v.hiveWritten) || "—"}.</p>` : ""}${v?.dirty ? `<p class="notice">Colmeia com alterações ainda nos arquivos .LOG1/.LOG2: o que está ali não foi aplicado aqui.</p>` : ""}${crumbs}
      ${v ? `<div class="fx-split fx-reg"><div class="fx-scroll fx-tall"><table class="ws-table fx-dense"><thead><tr><th>Subchave</th><th>Última gravação</th></tr></thead><tbody>${v.subkeys.map(([n, t]) => `<tr class="fx-click" data-act="regkey" data-key="${esc(g.key ? `${g.key}\\${n}` : n)}"><td><i class="fas fa-folder"></i> ${esc(n)}</td><td class="fx-when">${time(t)}</td></tr>`).join("") || `<tr><td colspan="2">Sem subchaves.</td></tr>`}</tbody></table></div>
        <div class="fx-scroll fx-tall"><p class="fx-hint">Última gravação desta chave: ${time(v.lastWritten) || "—"}</p><table class="ws-table fx-dense"><thead><tr><th>Valor</th><th>Tipo</th><th>Dados</th></tr></thead><tbody>${v.values.map(([n, t, d]) => `<tr><td>${esc(n)}</td><td class="fx-muted">${esc(t)}</td><td class="fx-data">${esc(d)}</td></tr>`).join("") || `<tr><td colspan="3">Sem valores.</td></tr>`}</tbody></table></div></div>
      ${v.deleted?.length ? `<h3>Chaves apagadas ainda presentes na colmeia (${fmtNum(v.deleted.length)})</h3><div class="fx-scroll"><table class="ws-table fx-dense"><tbody>${v.deleted.map(([p, t, vals]) => `<tr><td>${esc(p)}</td><td class="fx-when">${time(t)}</td><td class="fx-muted">${esc(vals)}</td></tr>`).join("")}</tbody></table></div>` : ""}` : ""}</div></section>`;
  }

  // ---------------------------------------------------------- recovery
  function carveTab() {
    const c = ui.carve, r = c.result, memory = ui.s.kind === "memory";
    const targets = memory ? "" : `<label class="fx-inline">Onde procurar<select data-carve="volume"><option value=""${c.volume === "" ? " selected" : ""}${ui.s.gaps?.length ? "" : " disabled"}>Fora das partições (${fmtBytes((ui.s.gaps || []).reduce((a, g) => a + g[1], 0))})</option>${ui.s.volumes.map(v => `<option value="${v.index}"${String(v.index) === String(c.volume) ? " selected" : ""}>${esc(volName(v))} · ${esc(v.filesystem || "?")}</option>`).join("")}</select></label>
      <label class="fx-inline">Área<select data-carve="scope"><option value="free"${c.scope === "free" ? " selected" : ""}>Só o espaço livre</option><option value="whole"${c.scope === "whole" ? " selected" : ""}>O volume inteiro</option></select></label>`;
    const rows = r ? r.found.slice(0, 3000).map(f => `<tr><td><span class="fx-chip">${esc(f.label)}</span></td><td class="num"><code>0x${Number(f.offset).toString(16)}</code></td><td class="num">${fmtBytes(f.size)}</td><td>${esc(f.detail || "")}${f.count ? ` · ${fmtNum(f.count)} registros` : ""}</td><td class="fx-when">${f.first ? `${time(f.first)}${f.last && f.last !== f.first ? ` → ${time(f.last)}` : ""}` : ""}</td><td class="fx-muted">${esc(f.saved || "")}</td></tr>`).join("") : "";
    return `<section class="ws-card"><div class="card-heading"><h2><i class="fas fa-wand-magic-sparkles"></i> ${memory ? "Logs e arquivos na memória" : "Recuperação por assinatura"}</h2></div><div class="fx-body">
      <p class="fx-hint">${memory ? "Procura blocos de log de eventos (EVTX) e trechos de log em texto na memória capturada. Blocos EVTX vizinhos são remontados em arquivos .evtx válidos." : "Lê áreas sem arquivo (espaço livre, partições apagadas) atrás de conteúdo reconhecível pela estrutura, sem depender do sistema de arquivos: blocos de log de eventos (remontados em .evtx válidos), trechos de log em texto, registros da MFT, colmeias do registro, bancos SQLite, Prefetch, atalhos, executáveis, PDF, ZIP/Office e imagens."}</p>
      <div class="fx-toolbar">${targets}<label class="fx-inline">Procurar<select data-carve="kinds"><option value="logs"${c.kinds === "logs" ? " selected" : ""}>Logs (EVTX, texto, MFT, Prefetch)</option><option value="all"${c.kinds === "all" ? " selected" : ""}>Tudo o que for reconhecível</option></select></label>
        <button type="button" class="btn primary small" data-act="carve"${dis(ui.s.output)}><i class="fas fa-play"></i> Procurar</button>${ui.s.output ? "" : `<span class="fx-hint">Escolha a pasta de trabalho primeiro.</span>`}</div>
      ${r ? `<div class="fx-stats"><div><b>${fmtNum(r.found.length)}</b><span>achados em ${fmtBytes(r.scanned)}</span></div><div><b>${fmtNum(r.saved)}</b><span>arquivos gravados</span></div><div><b>${fmtNum(r.duplicates)}</b><span>cópias repetidas ignoradas</span></div></div>
      <div class="fx-scroll fx-tall"><table class="ws-table fx-dense"><thead><tr><th>Tipo</th><th class="num">Posição</th><th class="num">Tamanho</th><th>Detalhe</th><th>Período</th><th>Gravado em</th></tr></thead><tbody>${rows || `<tr><td colspan="6">Nada reconhecível encontrado.</td></tr>`}</tbody></table></div>` : ""}</div></section>`;
  }

  // ---------------------------------------------------------- memory
  function memoryOverview() {
    const m = ui.memory.view, r = m?.report;
    const sys = r?.system?.length ? `<dl class="fx-kv">${r.system.map(([k, v]) => `<dt>${esc(k)}</dt><dd>${/^\d{4}-\d{2}-\d{2}T/.test(v) ? time(v) : esc(v)}</dd>`).join("")}</dl>` : "";
    const flagged = r ? r.processes.filter(p => p.flags.length) : [];
    const md = m?.minidump;
    return `<section class="ws-card"><div class="card-heading"><h2><i class="fas fa-microchip"></i> Análise da memória</h2><div class="fx-actions"><button type="button" class="btn primary small" data-act="memory"${dis(!m)}><i class="fas fa-play"></i> Analisar processos</button><button type="button" class="btn ghost small" data-act="memscan"${dis(!ui.memory.indicators)}><i class="fas fa-crosshairs"></i> Procurar indicadores</button></div></div><div class="fx-body">
      <p class="fx-hint">Sem depender de símbolos: o próprio processo System é localizado e usado para calibrar a estrutura dos processos deste Windows. Lista os processos ativos e os que ficaram na memória depois de encerrados ou escondidos da lista, com linha de comando, usuário, variáveis, DLLs carregadas e regiões executáveis sem arquivo (sinal de injeção). Comandos do PowerShell codificados são decodificados.</p>
      ${sys}
      ${r?.notes?.length ? r.notes.map(n => `<p class="notice">${esc(n)}</p>`).join("") : ""}
      ${r ? `<div class="fx-stats"><div><b>${fmtNum(r.processes.filter(p => p.inList).length)}</b><span>processos ativos</span></div><div><b>${fmtNum(r.processes.filter(p => !p.inList).length)}</b><span>encerrados ou ocultos</span></div><div class="${flagged.length ? "bad" : ""}"><b>${fmtNum(flagged.length)}</b><span>com sinais de atenção</span></div><div><b>${fmtNum(r.kernelModules.length)}</b><span>drivers carregados</span></div></div>
        ${flagged.length ? `<h3>Processos que merecem atenção</h3><div class="fx-scroll"><table class="ws-table fx-dense"><tbody>${flagged.map(p => `<tr class="fx-click" data-pid="${p.pid}" data-pname="${esc(p.name)}"><td><strong>${esc(p.name)}</strong> <span class="fx-muted">PID ${p.pid}</span></td><td>${p.flags.map(f => `<span class="fx-badge bad">${esc(f)}</span>`).join(" ")}</td></tr>`).join("")}</tbody></table></div>` : ""}` : ""}
      ${md ? `<h3>Minidump de processo</h3><dl class="fx-kv">${(ui.s.memory.details || []).map(([k, v]) => `<dt>${esc(k)}</dt><dd>${esc(v)}</dd>`).join("")}</dl><div class="fx-scroll fx-tall"><table class="ws-table fx-dense"><thead><tr><th>Módulo</th><th>Versão</th><th>Compilado</th><th>PDB</th></tr></thead><tbody>${md.modules.map(x => `<tr><td>${esc(x.name)}</td><td>${esc(x.version)}</td><td class="fx-when">${time(x.timestamp)}</td><td class="fx-muted">${esc(x.pdb)}</td></tr>`).join("")}</tbody></table></div>${md.handles.length ? `<details class="fx-meta"><summary>Handles com nome (${fmtNum(md.handles.length)})</summary><table class="ws-table fx-dense"><tbody>${md.handles.slice(0, 3000).map(h => `<tr><td class="fx-muted">${esc(h.kind)}</td><td>${esc(h.name)}</td></tr>`).join("")}</tbody></table></details>` : ""}` : ""}
      ${exportBar()}</div></section>`;
  }

  function exportBar() {
    const e = ui.memory.export;
    return `<div class="fx-send"><i class="fas fa-arrow-right-to-bracket"></i><span><strong>Gerar eventos da memória</strong><small>Processos, injeções, DLLs e drivers fora do comum e indicadores viram eventos (JSON lines) na pasta de trabalho.${e ? ` Último: ${fmtNum(e.events)} eventos.` : ""}</small></span><button type="button" class="btn primary small" data-act="memexport"${dis(ui.s.output && (ui.memory.view || ui.memory.indicators))}>Gerar eventos</button></div>`;
  }

  function processRows(list) {
    const byPid = new Map(list.filter(p => p.inList).map(p => [p.pid, p]));
    const children = new Map();
    for (const p of list) { const parent = p.ppid != null && byPid.has(p.ppid) && p.ppid !== p.pid ? p.ppid : null; if (!children.has(parent)) children.set(parent, []); children.get(parent).push(p); }
    const out = [], seen = new Set();
    const walk = (parent, depth) => { for (const p of (children.get(parent) || []).sort((a, b) => (a.created || "").localeCompare(b.created || ""))) { if (seen.has(p)) continue; seen.add(p); out.push([p, depth]); if (p.inList) walk(p.pid, depth + 1); } };
    walk(null, 0);
    for (const p of list) if (!seen.has(p)) out.push([p, 0]);
    return out;
  }

  function processesTab() {
    const r = ui.memory.view?.report;
    if (!r) return `<section class="ws-card"><div class="fx-body"><p class="fx-hint">${ui.memory.view?.minidump ? "Minidumps trazem um único processo: veja a Visão geral." : "Execute “Analisar processos” na Visão geral."}</p></div></section>`;
    const q = ui.memory.filter.toLowerCase();
    const match = p => (!ui.memory.flaggedOnly || p.flags.length) && (!q || `${p.name} ${p.pid} ${p.commandLine} ${p.image} ${p.user}`.toLowerCase().includes(q));
    const rows = processRows(r.processes).filter(([p]) => match(p)).map(([p, depth]) => `<tr class="fx-click${p.flags.length ? " fx-flag" : ""}${p.inList ? "" : " fx-deleted"}${ui.memory.pid === p.pid ? " selected" : ""}" data-pid="${p.pid}" data-pname="${esc(p.name)}">
      <td style="padding-left:${12 + depth * 16}px"><strong>${esc(p.name)}</strong>${p.inList ? "" : ` <span class="fx-badge muted">${p.exited ? "encerrado" : "fora da lista"}</span>`}</td><td class="num">${p.pid}</td><td class="num">${p.ppid ?? ""}</td><td class="fx-when">${time(p.created)}</td><td>${esc(p.user)}</td><td class="fx-data">${esc(p.commandLine || p.image)}</td><td>${p.flags.length ? `<span class="fx-badge bad" title="${esc(p.flags.join("\n"))}">${fmtNum(p.flags.length)}</span>` : ""}</td></tr>`).join("");
    const sel = r.processes.find(p => p.pid === ui.memory.pid && (!ui.memory.pname || p.name === ui.memory.pname));
    const detail = sel ? `<div class="fx-detail"><h3>${esc(sel.name)} <span class="fx-muted">PID ${sel.pid}</span></h3>
      ${sel.flags.map(f => `<p class="fx-badge bad">${esc(f)}</p>`).join("")}
      <dl class="fx-kv"><dt>Executável</dt><dd>${esc(sel.image || "—")}</dd><dt>Linha de comando</dt><dd class="fx-data">${esc(sel.commandLine || "—")}</dd><dt>Pasta</dt><dd>${esc(sel.directory || "—")}</dd><dt>Usuário</dt><dd>${esc(sel.user || "—")}</dd><dt>Início</dt><dd>${time(sel.created) || "—"}</dd>${sel.exited ? `<dt>Fim</dt><dd>${time(sel.exited)}</dd>` : ""}${sel.phys ? `<dt>EPROCESS (físico)</dt><dd><code>0x${sel.phys.toString(16)}</code></dd>` : ""}</dl>
      ${sel.decoded ? `<h4>Script decodificado (-EncodedCommand)</h4><pre class="fx-preview text">${esc(sel.decoded)}</pre>` : ""}
      ${sel.regions.length ? `<h4>Regiões executáveis fora dos módulos</h4><table class="ws-table fx-dense"><tbody>${sel.regions.map(g => `<tr><td><code>${esc(g.start)}</code></td><td class="num">${fmtBytes(g.size)}</td><td>${g.peHeader ? '<span class="fx-badge bad">cabeçalho PE</span>' : ""}${g.writable ? ' <span class="fx-badge warn">gravável</span>' : ""}</td><td class="fx-muted"><code>${esc(g.preview.slice(0, 47))}</code></td></tr>`).join("")}</tbody></table>` : ""}
      ${sel.modules.length ? `<details class="fx-meta"><summary>DLLs carregadas (${fmtNum(sel.modules.length)})</summary><table class="ws-table fx-dense"><tbody>${sel.modules.map(m => `<tr><td class="fx-data">${esc(m.path)}</td><td class="num"><code>${esc(m.base)}</code></td></tr>`).join("")}</tbody></table></details>` : ""}
      ${sel.environment.length ? `<details class="fx-meta"><summary>Variáveis de ambiente (${fmtNum(sel.environment.length)})</summary><dl class="fx-kv">${sel.environment.map(([k, v]) => `<dt>${esc(k)}</dt><dd class="fx-data">${esc(v)}</dd>`).join("")}</dl></details>` : ""}</div>` : `<div class="fx-detail fx-placeholder"><i class="fas fa-arrow-pointer"></i><p>Escolha um processo.</p></div>`;
    return `<section class="ws-card"><div class="fx-toolbar"><input type="search" data-mem-filter placeholder="Nome, PID, comando ou usuário" value="${esc(ui.memory.filter)}"><label class="fx-check"><input type="checkbox" data-mem-flagged${ui.memory.flaggedOnly ? " checked" : ""}> só com sinais de atenção</label></div>
      <div class="fx-split"><div class="fx-scroll fx-tall"><table class="ws-table fx-dense"><thead><tr><th>Processo</th><th class="num">PID</th><th class="num">Pai</th><th>Início</th><th>Usuário</th><th>Linha de comando</th><th></th></tr></thead><tbody>${rows}</tbody></table></div>${detail}</div>
      ${r.kernelModules.length ? `<details class="fx-meta fx-pad"><summary>Drivers carregados (${fmtNum(r.kernelModules.length)})</summary><table class="ws-table fx-dense"><tbody>${r.kernelModules.map(m => `<tr><td class="fx-data">${esc(m.path)}</td><td class="num"><code>${esc(m.base)}</code></td><td class="num">${fmtBytes(m.size)}</td></tr>`).join("")}</tbody></table></details>` : ""}</section>`;
  }

  function indicatorsTab() {
    const v = ui.memory.indicators;
    if (!v) return `<section class="ws-card"><div class="fx-body"><p class="fx-hint">Procura, em toda a memória capturada (textos ASCII e UTF-16), endereços web, domínios, IPs, e-mails e linhas de comando — inclusive de processos já encerrados e de dados que não pertencem mais a nenhum processo.</p><div class="fx-actions"><button type="button" class="btn primary small" data-act="memscan"${dis()}><i class="fas fa-crosshairs"></i> Procurar indicadores</button></div></div></section>`;
    const q = ui.memory.filter.toLowerCase();
    const list = v.indicators.filter(i => (ui.memory.common || !i.common) && (!ui.memory.kind || i.kind === ui.memory.kind) && (!q || i.value.toLowerCase().includes(q)));
    const counts = {};
    for (const i of v.indicators) if (ui.memory.common || !i.common) counts[i.kind] = (counts[i.kind] || 0) + 1;
    return `<section class="ws-card"><div class="fx-toolbar"><select data-mem-kind><option value="">Todos (${fmtNum(Object.values(counts).reduce((a, b) => a + b, 0))})</option>${Object.entries(IND_KINDS).map(([k, l]) => `<option value="${k}"${ui.memory.kind === k ? " selected" : ""}>${esc(l)} (${fmtNum(counts[k] || 0)})</option>`).join("")}</select><input type="search" data-mem-filter placeholder="Filtrar" value="${esc(ui.memory.filter)}"><label class="fx-check"><input type="checkbox" data-mem-common${ui.memory.common ? " checked" : ""}> mostrar comuns (Microsoft, redes internas…)</label></div>
      <div class="fx-scroll fx-tall"><table class="ws-table fx-dense"><thead><tr><th>Tipo</th><th>Valor</th><th class="num">Ocorrências</th><th>Observação</th></tr></thead><tbody>${list.slice(0, 5000).map(i => `<tr${i.common ? ' class="fx-muted"' : ""}><td><span class="fx-chip">${esc(IND_KINDS[i.kind] || i.kind)}</span></td><td class="fx-data">${esc(i.value)}</td><td class="num">${fmtNum(i.count)}</td><td class="fx-muted">${esc(i.note || "")}</td></tr>`).join("") || `<tr><td colspan="4">Nada com este filtro.</td></tr>`}</tbody></table></div>
      <p class="fx-hint fx-pad">${fmtNum(list.length)} indicadores${list.length > 5000 ? " · mostrando 5.000" : ""}${v.truncated ? " · a busca parou no limite de indicadores distintos" : ""}</p><div class="fx-pad">${exportBar()}</div></section>`;
  }

  // ---------------------------------------------------------- progress
  function progressCard() {
    const r = ui.running, p = ui.progress;
    if (!r) return "";
    const pct = p && p.total > 0 ? Math.min(100, (p.completed / p.total) * 100) : null;
    const detail = p && p.total > 1 ? `${fmtNum(p.completed)} de ${fmtNum(p.total)} ${esc(p.unit || "")}${p.selected ? ` · ${fmtNum(p.selected)} achados` : ""}` : "";
    return `<div class="ls-progress"><div class="ls-progress-head"><strong>${esc(r.label)}</strong><span>${esc(p?.phase || "Preparando")}${detail ? ` · ${detail}` : ""}</span></div>
      <div class="ls-bar${pct == null ? " indeterminate" : ""}"><i style="width:${pct ?? 30}%"></i></div>
      <div class="ls-progress-foot"><span class="ls-hint">A imagem é só lida. Você pode trocar de página; o trabalho continua.</span><button type="button" class="btn ghost small" data-act="cancel"${r.cancelling ? " disabled" : ""}>${r.cancelling ? "Cancelando…" : "Cancelar"}</button></div></div>`;
  }

  function paintProgress() {
    const card = ui.host?.querySelector("#fx-progress");
    if (card) { card.hidden = !ui.running; card.innerHTML = progressCard(); }
  }

  function render() {
    const host = ui.host;
    if (!host?.isConnected) return;
    const scroll = host.querySelector(".fx-files")?.closest(".fx-scroll")?.scrollTop;
    let body = "";
    if (ui.s) {
      const t = ui.tab;
      body = ui.s.kind === "memory"
        ? (t === "processes" ? processesTab() : t === "indicators" ? indicatorsTab() : t === "carve" ? carveTab() : memoryOverview())
        : (t === "files" ? filesTab() : t === "content" ? contentTab() : t === "deleted" ? deletedTab() : t === "registry" ? registryTab() : t === "carve" ? carveTab() : t === "insights" ? insightsTab() : (logical() ? "" : volumesCard()) + collectCard() + triageCard());
    }
    host.innerHTML = `<div class="fx-page">${ui.s ? header() + tabs() : opener()}
      <section class="ws-card" id="fx-progress"${ui.running ? "" : " hidden"}>${progressCard()}</section>
      ${ui.error ? `<p class="notice fx-error">${esc(ui.error)}</p>` : ""}${body}</div>`;
    if (scroll) { const s = host.querySelector(".fx-files")?.closest(".fx-scroll"); if (s) s.scrollTop = scroll; }
  }

  // ------------------------------------------------------------------ actions
  async function track(label, cmd, args) {
    ui.running = { label, cancelling: false }; ui.progress = null; ui.error = "";
    render();
    const promise = api(cmd, args, { latest: "forensics", silent: true });
    ui.running.operationId = window.Tasks?.operationFor("forensics") || null;
    try { return await promise; }
    catch (error) { const text = String(error).replace(/^Error:\s*/, ""); ui.error = /cancelad/i.test(text) ? "" : text; if (/cancelad/i.test(text)) toast("Operação cancelada.", "info"); return null; }
    finally { ui.running = null; ui.progress = null; }
  }

  const quick = async (cmd, args) => { try { return await api(cmd, args, { silent: true }); } catch (error) { toast(String(error).replace(/^Error:\s*/, ""), "err"); return null; } };
  const addAnalysis = paths => { for (const p of paths || []) if (!ui.analysis.includes(p)) ui.analysis.push(p); };

  // Fresh page state for one piece of evidence (new objects: the state of the
  // evidence it was found in stays saved as it was).
  function fresh(s) {
    return {
      s, tab: s.kind === "disk" && s.logical ? "content" : "overview", fs: {}, vol: null, listing: null, detail: null, selection: new Map(), registry: null, hives: null, verify: null,
      find: { text: "", category: "", deletedOnly: false, result: null }, deleted: { result: null, filter: "" },
      carve: { volume: s.gaps?.length ? "" : String(s.volumes?.find(v => v.readable)?.index ?? s.volumes?.[0]?.index ?? ""), scope: "free", kinds: "logs", result: null },
      triage: { options: { ...ui.triage.options }, result: null }, collect: { carve: !s.logical, last: null }, insights: { show: "relevant", kind: "" },
      memory: { view: null, indicators: null, pid: null, filter: "", kind: "", common: false, flaggedOnly: false, export: null },
      inventory: { view: null, open: null, kind: "", filter: "" },
    };
  }

  // Reads what the evidence shows first: the file systems (and, in a logical image,
  // what kinds of files it holds) or the memory's processes.
  async function load(s) {
    if (s.kind === "disk") {
      for (const v of s.volumes.filter(v => v.readable)) { await readFs(v.index); if (ui.s !== s) return; }
      if (s.logical && readable().length) { await inventory(); if (ui.s === s && ui.vol != null && !ui.listing) await browse(ui.vol); }
    } else await analyzeMemory();
  }

  async function open(kind) {
    try {
      const s = await api("forensic_open", { kind }, { silent: true });
      if (!s) return;
      const root = ui.stack[0]?.s || ui.s;
      if (root) void api("forensic_close", { token: root.token }, { silent: true }).catch(() => {});
      ui.stack = [];
      Object.assign(ui, fresh(s), { error: "", analysis: [] });
      render();
      await load(s);
    } catch (error) { toast(String(error).replace(/^Error:\s*/, ""), "err"); }
  }

  // A memory copy or disk image found inside this evidence, opened in place.
  async function openInner(volume, id, kind) {
    const s = await track("Abrindo a evidência encontrada", "forensic_open_inner", { token: ui.s.token, volume, id, kind: kind || null });
    if (!s) { render(); return; }
    ui.stack.push(Object.fromEntries(SESSION_KEYS.map(k => [k, ui[k]])));
    Object.assign(ui, fresh(s), { error: "" });
    render();
    toast(`${s.name} aberto a partir de ${ui.stack.at(-1).s.name}.`, "ok");
    await load(s);
  }

  // Back to the evidence at `depth` in the chain, closing everything opened after it.
  function back(depth = ui.stack.length - 1) {
    while (ui.stack.length > depth && ui.stack.length) {
      void api("forensic_close", { token: ui.s.token }, { silent: true }).catch(() => {});
      Object.assign(ui, ui.stack.pop());
    }
    ui.error = "";
    render();
  }

  async function inventory(refresh = false) {
    const v = await track("Identificando o conteúdo", "forensic_inventory", { token: ui.s.token, refresh });
    if (v) ui.inventory.view = v;
    render();
  }

  async function needOutput() {
    if (!ui.s.output) await chooseOutput();
    return !!ui.s.output;
  }

  // Extracts and, when asked, opens in the Análise what it reads as it is.
  async function extractThen(items, toAnalysis) {
    if (!(await needOutput())) return;
    const r = await extract(items);
    if (toAnalysis && r) { if (r.analysis.length) await send(); else toast("Nada disso a Análise lê como está; os arquivos ficaram na pasta de trabalho.", "info"); }
  }

  async function extractGroup(groups, kinds, toAnalysis, label) {
    if (!(await needOutput())) return;
    const r = await track(label, "forensic_extract_group", { token: ui.s.token, groups, kinds });
    if (r) {
      addAnalysis(r.analysis);
      toast(`${fmtNum(r.files)} arquivo(s) extraídos (${fmtBytes(r.bytes)}) com cadeia de custódia.`, "ok");
      if (toAnalysis) { if (r.analysis.length) await send(); else toast("Nada disso a Análise lê como está.", "info"); }
    }
    render();
  }

  async function extractAll() {
    const roots = [];
    for (const v of readable()) {
      const top = await quick("forensic_list", { token: ui.s.token, volume: v.index, dir: null });
      if (top) roots.push({ volume: v.index, id: top.dir });
    }
    await extractThen(roots, false);
  }

  async function readFs(index) {
    const info = await track(`Lendo ${volName(ui.s.volumes.find(v => v.index === index))}`, "forensic_filesystem", { token: ui.s.token, volume: index });
    if (info) { ui.fs[index] = info; if (ui.vol == null) ui.vol = index; }
    render();
  }

  async function browse(index, dir = null) {
    ui.vol = index;
    if (!ui.fs[index]) { await readFs(index); if (!ui.fs[index]) return; }
    const l = await quick("forensic_list", { token: ui.s.token, volume: index, dir });
    if (l) { ui.listing = l; ui.find.result = null; }
    render();
  }

  async function showDetail(id) {
    const d = await quick("forensic_stat", { token: ui.s.token, volume: ui.vol, id });
    if (d) { ui.detail = d; render(); }
  }

  async function find() {
    const r = await track("Procurando na imagem", "forensic_find", { token: ui.s.token, volume: ui.vol, query: { text: ui.find.text, category: ui.find.category, deletedOnly: ui.find.deletedOnly, limit: 10000 } });
    if (r) ui.find.result = r;
    render();
  }

  async function listDeleted() {
    const r = await track("Listando apagados", "forensic_find", { token: ui.s.token, volume: ui.vol, query: { deletedOnly: true, limit: 50000 } });
    if (r) ui.deleted.result = r;
    render();
  }

  async function chooseOutput() {
    const root = await quick("forensic_choose_output", { token: ui.s.token });
    if (root) { ui.s.output = root; render(); }
  }

  async function extract(items) {
    if (!items.length) return;
    const r = await track(`Extraindo ${fmtNum(items.length)} item(ns)`, "forensic_extract", { token: ui.s.token, items });
    if (r) { addAnalysis(r.analysis); toast(`${fmtNum(r.files)} arquivo(s) extraídos (${fmtBytes(r.bytes)}) com cadeia de custódia.`, "ok"); ui.selection.clear(); }
    render();
    return r;
  }

  const hasInsights = i => !!(i && (i.stories?.length || i.signals?.length || i.window));

  async function triage() {
    const r = await track("Triagem da imagem", "forensic_triage", { token: ui.s.token, options: { ...ui.triage.options } });
    if (r) { ui.triage.result = r; addAnalysis(r.analysis); toast(`Triagem concluída: ${fmtNum(r.files)} arquivos e ${fmtNum(r.events)} eventos.`, "ok"); if (hasInsights(r.insights)) ui.tab = "insights"; }
    render();
  }

  // Everything there is to read, in one go: full triage (live and deleted logs,
  // artifacts, USN), log blocks left in free space, then straight to the Análise.
  async function collect() {
    const r = await track("Coletando todos os logs", "forensic_collect", { token: ui.s.token, options: { carve: ui.collect.carve && !logical() } });
    if (!r) { render(); return; }
    ui.triage.result = r.triage; ui.collect.last = r;
    addAnalysis(r.analysis);
    if (hasInsights(r.triage.insights)) ui.tab = "insights";
    render();
    toast(`${fmtNum(r.analysis.length)} arquivo(s) coletados${r.carved ? `, ${fmtNum(r.carved)} recuperados do espaço livre` : ""}. Abrindo na Análise…`, "ok");
    await send();
  }

  // Opens what is ready in the Análise already narrowed to the incident window
  // (with an hour of margin on each side).
  async function sendWindow() {
    const w = ui.triage.result?.insights?.window;
    if (!w || !ui.analysis.length) return;
    if (await send()) window.Workspace.applyRange(w.startMs - 3600000, w.endMs + 3600000);
  }

  async function openOnDisk(volume, id, parent) {
    ui.tab = "files"; ui.detail = null; ui.find.result = null;
    await browse(volume, parent ?? null);
    await showDetail(id);
  }

  function carveLogs(volume) {
    Object.assign(ui.carve, { volume: volume == null ? "" : String(volume), scope: "free", kinds: "logs" });
    ui.tab = "carve";
    void carve();
  }

  async function carve() {
    const memory = ui.s.kind === "memory";
    const options = memory ? { volume: null, scope: "whole", kinds: ui.carve.kinds } : { volume: ui.carve.volume === "" ? null : Number(ui.carve.volume), scope: ui.carve.scope, kinds: ui.carve.kinds };
    const r = await track(memory ? "Procurando logs na memória" : "Recuperando por assinatura", "forensic_carve", { token: ui.s.token, options });
    if (r) { ui.carve.result = r; addAnalysis(r.analysis); }
    render();
  }

  async function analyzeMemory() {
    const v = await track("Analisando a memória", "forensic_memory", { token: ui.s.token });
    if (v) ui.memory.view = v;
    render();
  }

  async function memScan() {
    const v = await track("Procurando indicadores na memória", "forensic_memory_scan", { token: ui.s.token });
    if (v) { ui.memory.indicators = v; ui.tab = "indicators"; }
    render();
  }

  async function memExport() {
    const r = await track("Gerando eventos da memória", "forensic_memory_export", { token: ui.s.token });
    if (r) { ui.memory.export = r; addAnalysis(r.analysis); toast(`${fmtNum(r.events)} eventos gerados.`, "ok"); }
    render();
  }

  async function verify() {
    const v = await track("Verificando a integridade", "forensic_verify", { token: ui.s.token });
    if (v) ui.verify = v;
    render();
  }

  async function hash() {
    const h = await track("Calculando hashes", "forensic_hash", { token: ui.s.token, volume: ui.vol, id: ui.detail.entry.id });
    if (h && ui.detail) ui.detail.hashes = h;
    render();
  }

  async function findHives() {
    const all = [];
    for (const v of readable()) {
      if (!ui.fs[v.index]) await readFs(v.index);
      if (!ui.fs[v.index]) continue;
      const r = await track("Procurando colmeias", "forensic_find", { token: ui.s.token, volume: v.index, query: { category: "artifacts", limit: 50000 } });
      for (const e of r?.entries || []) if (/(^|[\\/])(system|software|sam|security|default|ntuser\.dat|usrclass\.dat|amcache\.hve)$/i.test(e.path) && !e.dir && /config[\\/]|users[\\/]|appcompat/i.test(e.path)) all.push({ ...e, volume: v.index });
    }
    ui.hives = all;
    render();
  }

  async function openHive(volume, id, name) {
    ui.registry = { volume, id, name, key: "", view: null };
    ui.tab = "registry";
    await regKey("");
  }

  async function regKey(key) {
    const g = ui.registry;
    const v = await quick("forensic_registry", { token: ui.s.token, volume: g.volume, id: g.id, key });
    if (v) { g.key = key; g.view = v; }
    render();
  }

  // What this page already put in the Análise (for the sources loaded now): sending
  // again only adds what is new, so the same files are never merged twice.
  let sent = { key: null, paths: new Set() };
  // The loaded data itself (filters left out: the incident window changes them).
  const loadedKey = () => { try { const a = state.currentArtifact; return state.loaded && a ? `${a.id}|${a.loadedAt}` : null; } catch { return null; } };
  async function send() {
    const all = [...ui.analysis];
    const W = window.Workspace;
    if (!all.length) return false;
    if (!W?.openPaths) { toast("Abra os arquivos pela página Abrir logs.", "err"); return false; }
    const same = sent.key != null && loadedKey() === sent.key;
    const fresh = same ? all.filter(p => !sent.paths.has(p)) : all;
    if (!fresh.length) { await W.showPage("summary"); return true; }
    await (same ? W.openPaths(fresh, true) : W.openPaths(fresh));
    if (W.page?.() !== "summary") return false;
    sent = { key: loadedKey(), paths: new Set([...(same ? sent.paths : []), ...fresh]) };
    return true;
  }

  function cancel() {
    const id = ui.running?.operationId || window.Tasks?.operationFor("forensics");
    if (!id) return;
    ui.running.cancelling = true; paintProgress();
    window.Tasks?.cancelOperation(id);
  }

  // ------------------------------------------------------------------ events
  function onClick(event) {
    const row = event.target.closest("tr[data-entry]");
    const button = event.target.closest("button, [data-act]");
    if (event.target.matches("input[data-select]")) return;
    if (row && !button) {
      const id = row.dataset.entry;
      if (row.dataset.dir === "true" && !ui.find.result && ui.tab === "files") { void browse(ui.vol, id); ui.detail = null; return; }
      void showDetail(id); return;
    }
    const proc = event.target.closest("tr[data-pid]");
    if (proc && !button) { ui.memory.pid = Number(proc.dataset.pid); ui.memory.pname = proc.dataset.pname || null; if (ui.tab !== "processes") ui.tab = "processes"; render(); return; }
    if (!button || button.disabled) return;
    if (button.dataset.tab) {
      ui.tab = button.dataset.tab; ui.error = "";
      // Each tab loads what it shows on first visit; nothing here writes to disk.
      if (ui.tab === "files" && ui.vol != null && !ui.listing) void browse(ui.vol);
      else if (ui.tab === "content" && !ui.inventory.view && readable().length && !busy()) { render(); void inventory(); }
      else if (ui.tab === "deleted" && ui.vol != null && ui.fs[ui.vol] && !ui.deleted.result && !busy()) { render(); void listDeleted(); }
      else if (ui.tab === "registry" && !ui.hives && !ui.registry && !busy()) { render(); void findHives(); }
      else render();
      return;
    }
    const act = button.dataset.act;
    const T = ui.s?.token;
    ({
      open: () => open(button.dataset.kind),
      close: () => { void api("forensic_close", { token: ui.stack[0]?.s.token || T }, { silent: true }).catch(() => {}); ui.stack = []; ui.s = null; ui.error = ""; render(); },
      output: chooseOutput, verify, triage, carve, send, cancel, memscan: memScan, memexport: memExport, memory: analyzeMemory, hash,
      readfs: () => readFs(Number(button.dataset.volume)),
      browse: () => { ui.tab = "files"; ui.detail = null; void browse(Number(button.dataset.volume)); },
      root: () => browse(ui.vol), up: () => browse(ui.vol, ui.listing?.parent ?? null),
      clearfind: () => { ui.find.result = null; render(); },
      clearsel: () => { ui.selection.clear(); render(); },
      extract: () => extract([...ui.selection.values()].map(s => ({ volume: s.volume, id: s.id }))),
      "extract-one": () => extractThen([{ volume: ui.vol, id: ui.detail.entry.id }], false),
      "extract-stream": () => extract([{ volume: ui.vol, id: ui.detail.entry.id, stream: button.dataset.stream }]),
      "list-deleted": listDeleted, "find-hives": findHives,
      "open-hive": () => openHive(ui.vol, ui.detail.entry.id, ui.detail.path),
      hive: () => openHive(Number(button.dataset.volume), button.dataset.id, button.dataset.name),
      "close-hive": () => { ui.registry = null; render(); },
      regkey: () => regKey(button.dataset.key || ""),
      collect, "ins-window": sendWindow,
      "ins-recover": () => extract([{ volume: Number(button.dataset.volume), id: button.dataset.id }]),
      "ins-open": () => openOnDisk(Number(button.dataset.volume), button.dataset.id, button.dataset.parent || null),
      "ins-carve": () => carveLogs(button.dataset.volume === "" || button.dataset.volume == null ? null : Number(button.dataset.volume)),
      "ins-tab": () => { ui.tab = "insights"; render(); },
      back: () => back(button.dataset.depth == null ? undefined : Number(button.dataset.depth)),
      inventory: () => inventory(!!button.dataset.refresh),
      "open-inner": () => openInner(Number(button.dataset.volume), button.dataset.id, button.dataset.kind),
      "send-one": () => extractThen([{ volume: ui.vol, id: ui.detail.entry.id }], true),
      "extract-item": () => extractThen([{ volume: Number(button.dataset.volume), id: button.dataset.id }], false),
      "send-item": () => extractThen([{ volume: Number(button.dataset.volume), id: button.dataset.id }], true),
      "extract-dir": () => extractThen([{ volume: ui.vol, id: ui.listing.dir }], false),
      "extract-found": () => extractThen(ui.find.result.entries.filter(e => !e.dir).map(e => ({ volume: ui.vol, id: e.id })), false),
      "extract-all": extractAll,
      "send-readable": () => extractGroup([], button.dataset.kinds.split(",").filter(Boolean), true, "Extraindo o que a Análise lê"),
      "group-extract": () => { const g = ui.inventory.view.groups.find(x => x.id === button.dataset.group); void extractGroup([g.id], [], false, `Extraindo ${g.label.toLowerCase()}`); },
      "group-send": () => { const g = ui.inventory.view.groups.find(x => x.id === button.dataset.group); void extractGroup([], g.kinds.filter(k => kindOf(k.id).analysis).map(k => k.id), true, `Extraindo ${g.label.toLowerCase()} para a Análise`); },
      "kind-extract": () => extractGroup([], [button.dataset.kind], false, `Extraindo ${kindOf(button.dataset.kind).label}`),
      "kind-send": () => extractGroup([], [button.dataset.kind], true, `Extraindo ${kindOf(button.dataset.kind).label} para a Análise`),
      "inv-show": () => { Object.assign(ui.inventory, { open: button.dataset.group, kind: button.dataset.kind || "", filter: "" }); render(); ui.host?.querySelector(".fx-group-list")?.scrollIntoView({ block: "start", behavior: "smooth" }); },
      "inv-close": () => { ui.inventory.open = null; render(); },
    })[act]?.();
  }

  function onChange(event) {
    const t = event.target;
    if (t.matches("input[data-select]")) {
      const key = `${ui.vol}:${t.dataset.select}`;
      if (t.checked) ui.selection.set(key, { volume: ui.vol, id: t.dataset.select, name: t.dataset.name }); else ui.selection.delete(key);
      const bar = ui.host.querySelector(".fx-selection");
      const html = selectionBar();
      if (bar) { if (html) bar.outerHTML = html; else bar.remove(); } else if (html) { const anchor = ui.host.querySelector(".fx-split"); anchor?.insertAdjacentHTML("beforebegin", html); }
      return;
    }
    if (t.dataset.volumePick) { ui.vol = Number(t.value); ui.listing = null; ui.detail = null; ui.find.result = null; ui.deleted.result = null; if (t.dataset.volumePick === "files") void browse(ui.vol); else if (t.dataset.volumePick === "deleted" && ui.fs[ui.vol]) void listDeleted(); else render(); return; }
    if (t.dataset.triage) { ui.triage.options[t.dataset.triage] = t.type === "checkbox" ? t.checked : t.value; return; }
    if (t.dataset.carve) { ui.carve[t.dataset.carve] = t.value; return; }
    if (t.matches("[data-collect-carve]")) { ui.collect.carve = t.checked; return; }
    if (t.dataset.insights) { ui.insights[t.dataset.insights] = t.value; render(); return; }
    if (t.matches("[data-mem-kind]")) { ui.memory.kind = t.value; render(); return; }
    if (t.matches("[data-inv-kind]")) { ui.inventory.kind = t.value; render(); return; }
    if (t.matches("[data-mem-common]")) { ui.memory.common = t.checked; render(); return; }
    if (t.matches("[data-mem-flagged]")) { ui.memory.flaggedOnly = t.checked; render(); return; }
  }

  let typing = null;
  function onInput(event) {
    const t = event.target;
    const later = fn => { clearTimeout(typing); typing = setTimeout(() => { const pos = t.selectionStart; fn(); const again = ui.host?.querySelector(t.matches("[data-mem-filter]") ? "[data-mem-filter]" : t.matches("[data-inv-filter]") ? "[data-inv-filter]" : "[data-deleted-filter]"); if (again) { again.focus(); try { again.setSelectionRange(pos, pos); } catch { /* search */ } } }, 220); };
    if (t.matches("[data-mem-filter]")) { ui.memory.filter = t.value; later(render); }
    if (t.matches("[data-inv-filter]")) { ui.inventory.filter = t.value; later(render); }
    if (t.matches("[data-deleted-filter]")) { ui.deleted.filter = t.value; later(render); }
  }

  function onSubmit(event) {
    const form = event.target.closest("form[data-form='find']");
    if (!form) return;
    event.preventDefault();
    const data = new FormData(form);
    ui.find.text = String(data.get("text") || ""); ui.find.category = String(data.get("category") || ""); ui.find.deletedOnly = data.get("deletedOnly") === "on";
    ui.detail = null;
    if (!ui.find.text && !ui.find.category && !ui.find.deletedOnly) { ui.find.result = null; render(); return; }
    void find();
  }

  function onProgress(event) {
    const id = ui.running && (ui.running.operationId || window.Tasks?.operationFor("forensics"));
    if (!id || event.detail?.operationId !== id) return;
    ui.running.operationId = id;
    const entry = window.Tasks?.entryFor("forensics");
    if (entry?.progress) { ui.progress = entry.progress; paintProgress(); }
  }
  document.addEventListener("task-progress", onProgress);

  function mount(host) {
    ui.host = host;
    host.addEventListener("click", onClick);
    host.addEventListener("change", onChange);
    host.addEventListener("input", onInput);
    host.addEventListener("submit", onSubmit);
    render();
  }

  function unmount() {
    const host = ui.host;
    if (!host) return;
    host.removeEventListener("click", onClick);
    host.removeEventListener("change", onChange);
    host.removeEventListener("input", onInput);
    host.removeEventListener("submit", onSubmit);
    ui.host = null;
  }

  return { mount, unmount, state: ui };
})();
