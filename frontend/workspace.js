/* Workspace navigation and task-oriented analysis. */
(() => {
  "use strict";
  const home = $("#workspace-home"), content = $("#ws-content"), empty = $("#ws-empty");
  let page = "summary", overview = null, sourceList = [], serial = 0, cacheKey = "", pendingOverview = null, lastExploredKey = "", navigation = 0;
  const history = [];
  let lastFilters = "[]", importing = false, removedEvidence = null;
  let previousSelection = { filters: [], quick: "" };
  const savedRecordCount = item => window.CaseEvidence?.active === true ? window.CaseEvidenceItems.count(item) : item?.rows?.length || 0;
  const openSavedRecord = item => window.CaseEvidence?.active === true ? window.CaseEvidenceItems.open(item) : showDetail(item.rows[0], item.sourceSpec);
  function rememberSelection() {
    const current = { filters: structuredClone(state.filters), quick: state.quick };
    const signature = JSON.stringify(current);
    if (signature !== lastFilters) { history.push(previousSelection); if (history.length > 30) history.shift(); previousSelection = current; lastFilters = signature; cacheKey = ""; lastExploredKey = ""; }
  }
  const titles = { summary: "Resumo", compromises: "Comprometimentos", timeline: "Linha do tempo", "case-timeline": "Linha do tempo", "case-trails": "Trilhas", journeys: "Possíveis trilhas", explore: "Explorar", compare: "Comparar", evidence: "Evidências", sources: "Arquivos", connections: "Conexões", import: "Abrir logs", "log-split": "Separar logs", forensics: "Imagens e memória", "file-viewer": "Visualizar arquivos", extraction: "Extração e normalização", sql: "Console SQL", processes: "Árvores de processos" };
  // Areas: Análise and Caso read the data; Estrutura holds what feeds it.
  const STRUCTURE = new Set(["sources", "connections", "import", "log-split", "forensics", "file-viewer", "extraction"]);
  const TIMELINE_GROUP = new Set(["timeline", "case-timeline", "case-trails", "journeys"]);
  const EXPLORE_GROUP = new Set(["explore", "sql", "processes"]);
  const ZONE_ORDER = { analysis: 0, case: 1, structure: 2 };
  const lastZonePage = { analysis: "summary", case: "summary", structure: "sources" };
  const lastGroupPage = { dataset: "case-timeline", case: "case-timeline" };
  const zoneOf = (p = page) => STRUCTURE.has(p) ? "structure" : workspaceScope() === "case" ? "case" : "analysis";
  function syncZone() {
    const zone = zoneOf(), root = document.documentElement, previous = root.dataset.zone;
    root.dataset.zone = zone; document.body.dataset.zone = zone;
    document.querySelectorAll(".nav-pages [data-zones]").forEach(b => { b.hidden = !b.dataset.zones.split(" ").includes(zone); });
    document.querySelectorAll(".zone-switch [data-zone]").forEach(b => { const on = b.dataset.zone === zone; b.classList.toggle("selected", on); b.setAttribute("aria-pressed", String(on)); });
    // Moving between areas without changing the data slides the new area in, down or up the menu.
    if (previous && previous !== zone && !window.WorkspaceContext?.changing && !(window.AnalysisPreferences?.reducedMotion?.() ?? matchMedia("(prefers-reduced-motion: reduce)").matches)) {
      const down = ZONE_ORDER[zone] > ZONE_ORDER[previous];
      requestAnimationFrame(() => [...document.querySelectorAll("#workspace-home,.shell,#view-analysis,#view-artifact-source")].find(n => !n.hidden)?.animate([{ transform: `translateY(${down ? "32%" : "-32%"})`, opacity: .3 }, { transform: "translateY(0)", opacity: 1 }], { duration: 260, easing: "cubic-bezier(.2,.7,.2,1)" }));
    }
  }
  function renderPageTabs(next) {
    const bar = $("#page-tabs");
    if (EXPLORE_GROUP.has(next)) {
      const tabs = [["explore","fa-table","Eventos"],["sql","fa-database","SQL"],["processes","fa-code-branch","Processos"]];
      bar.innerHTML = tabs.map(([id,icon,label])=>`<button type="button" role="tab" data-subpage="${id}" aria-selected="${id===next}" class="${id===next?"selected":""}"><i class="fas ${icon}" aria-hidden="true"></i>${label}</button>`).join("");
      bar.querySelectorAll("[data-subpage]").forEach(b=>b.onclick=()=>showPage(b.dataset.subpage)); bar.hidden=false; return;
    }
    if (!TIMELINE_GROUP.has(next)) { bar.hidden = true; bar.innerHTML = ""; return; }
    const current = next === "timeline" ? "case-timeline" : next;
    const tabs = [["case-timeline", "fa-timeline", "Linha do tempo"], ...(workspaceScope() === "case" ? [["case-trails", "fa-route", "Trilhas"]] : []), ["journeys", "fa-code-branch", "Possíveis trilhas"]];
    bar.innerHTML = tabs.map(([id, icon, label]) => `<button type="button" role="tab" data-subpage="${id}" aria-selected="${id === current}" class="${id === current ? "selected" : ""}"><i class="fas ${icon}" aria-hidden="true"></i>${label}</button>`).join("");
    bar.querySelectorAll("[data-subpage]").forEach(b => { b.onclick = () => showPage(b.dataset.subpage); });
    bar.hidden = false;
  }
  async function goZone(zone) {
    const target = lastZonePage[zone];
    if (zone === "case") { if (workspaceScope() !== "case") await window.WorkspaceContext.setScope("case", { page: target }); else await showPage(target); return; }
    if (workspaceScope() === "case") { await window.WorkspaceContext.setScope("dataset", { page: target }); return; }
    await showPage(target);
  }
  const fmtBytes = n => n >= 1e9 ? `${(n / 1e9).toFixed(1)} GB` : n >= 1e6 ? `${(n / 1e6).toFixed(1)} MB` : `${fmtNum(Math.ceil(n / 1000))} KB`;
  const pct = n => `${(n * 100).toLocaleString("pt-BR", { maximumFractionDigits: 1 })}%`;
  const localInput = t => { const d = new Date(t); return new Date(t - d.getTimezoneOffset() * 60000).toISOString().slice(0, 23); };
  const sourceKey = () => JSON.stringify([workspaceScope(), workspaceScope() === "case" ? caseSig() : state.currentArtifact?.id, state.currentArtifact?.loadedAt, backendFilters(), state.derivedFields]);
  const note = text => `<div class="notice">${esc(text)}</div>`;
  const iconButton = (action, icon, title, index) => `<button class="icon-btn" data-action="${action}" data-index="${index}" title="${esc(title)}" aria-label="${esc(title)}"><i class="fas ${icon}"></i></button>`;
  const metric = (label, value, foot, cls = "") => `<div class="metric ${cls}"><div class="metric-label">${label}</div><div class="metric-value">${value}</div><div class="metric-foot">${foot}</div></div>`;

  function markPage(next) {
    page = next; document.body.dataset.page = next;
    const navPage = TIMELINE_GROUP.has(next) ? "case-timeline" : EXPLORE_GROUP.has(next) ? "explore" : next;
    if (TIMELINE_GROUP.has(next)) lastGroupPage[workspaceScope()] = next === "timeline" ? "case-timeline" : next;
    lastZonePage[zoneOf(next)] = next;
    syncZone(); renderPageTabs(next);
    document.querySelectorAll("[data-page]").forEach(b => { if (b.tagName === "BUTTON") { b.classList.toggle("selected", b.dataset.page === navPage); b.setAttribute("aria-current", b.dataset.page === navPage ? "page" : "false"); } });
    $("#ws-title").textContent = titles[next] || next;
    $("#ws-reload").hidden = ["sources", "connections", "import", "log-split", "forensics", "file-viewer", "extraction", "evidence", "case-timeline", "case-trails", "journeys"].includes(next) || !state.loaded;
    $("#ws-clear-scope").hidden = !backendFilters().length || ["evidence", "compromises"].includes(next);
    updateCounts();
    updateContextBar();
  }
  function updateCounts() {
    $("#ws-evidence-count").textContent = activeCase()?.items?.length || "";
    $("#ws-source-count").textContent = sourceList.length || "";
    $("#ws-subtitle").textContent = page === "file-viewer" ? "Texto original do arquivo, sem preparar os eventos nem alterar a análise" : page === "extraction" ? "" : page === "log-split" ? "Divide arquivos grandes por texto, padrão, data ou posição, sem abri-los na análise" : page === "forensics" ? "Imagens de disco e cópias de memória, só leitura: arquivos, apagados, registro, recuperação e processos" : page === "compromises" ? `Todo o ${workspaceScope() === "case" ? "Caso ativo" : "conjunto carregado"} · independente dos filtros do Explorar` : page === "evidence" ? (activeCase()?.name || "") : page === "journeys" ? "" : workspaceScope() === "case" ? `${currentCountLabel("registros")} do Caso${backendFilters().length ? " no recorte" : ""}` : state.loaded ? `${currentCountLabel("eventos")}${backendFilters().length ? " no recorte" : ""} · ${sourceList.length || 1} ${sourceList.length === 1 ? "fonte" : "fontes"}` : "";
  }
  async function showPage(next) {
    const request = ++navigation;
    window.RemoteSources?.unmount?.();
    window.LogSplit?.unmount?.();
    window.Forensics?.unmount?.();
    window.LocalExplorer?.unmount?.();
    window.FileViewer?.unmount?.();
    window.Extraction?.unmount?.();
    // Pages saved by older versions open where their features now live.
    next = ({ text: "file-viewer", regex: "explore", maps: "extraction" })[next] ?? next;
    if (activeCase()?.kind === "preserved_case_unavailable") {
      markPage("evidence"); closeDrawer(); switchView("workspace"); home.hidden = false; empty.hidden = true; content.hidden = false;
      renderUnavailableCase(); return;
    }
    // Comparar lives in Explorar → Descobrir.
    if (next === "compare") { window.Discovery?.setMode?.("compare"); state.activeDatasetTab = "dashboard"; next = "explore"; }
    if (next === "case-timeline" && workspaceScope() === "case" && activeCase()?.workspace?.timelineMode === "volume") next = "timeline";
    if (workspaceScope() === "case" && STRUCTURE.has(next)) { await window.WorkspaceContext.setScope("dataset", { page: next }); return; }
    if (workspaceScope() === "dataset" && ["evidence", "case-trails"].includes(next) && window.WorkspaceContext && !window.WorkspaceContext.changing) { await window.WorkspaceContext.setScope("case", { page: next }); return; }
    if (window.AnalysisContexts && activeCase() && state.analysisDefinitionsPending && !await loadDerivedFields()) return;
    if (request !== navigation) return;
    markPage(next); closeDrawer();
    if (next === "case-timeline" && workspaceScope() === "case") {
      home.hidden = true;
      const savedView = activeCase()?.workspace?.analysisView;
      setAnalysisView([savedView, state.analysisView].find(view => ["timeline", "vtimeline", "timeline-table"].includes(view)) || "vtimeline");
      switchView("caso");
      return;
    }
    if (next === "explore") {
      if (workspaceScope() === "dataset" && !state.loaded) { await showPage("summary"); return; }
      const contextKey = sourceKey();
      switchView("viz", { deferAnalytics: true }); home.hidden = true;
      // Background load/profile updates skip hidden field trees. Populate the catalog
      // when returning from Summary even when the current rows are already cached.
      renderExploreTree();
      if (lastExploredKey === contextKey && state.rows?.length > 0 && !state.queryError) {
        // Restoring an area's preferences clears its Timeline runtime even when
        // source reopening already populated these rows and their summary.
        showExplorerAnalytics(loadExplorerAnalytics(explorerKey(), workspaceScope(), backendFilters()));
        switchTab(state.activeDatasetTab, { deferAnalytics: false });
        return;
      }
      const refreshed = await refresh({ analytics: false });
      if (refreshed && page === "explore" && contextKey === sourceKey()) {
        lastExploredKey = contextKey;
        switchTab(state.activeDatasetTab);
      }
      return;
    }
    switchView("workspace"); home.hidden = false;
    if (next === "file-viewer") { empty.hidden = true; content.hidden = false; content.innerHTML = ""; window.FileViewer?.mount(content); return; }
    if (next === "extraction") { empty.hidden = true; content.hidden = false; content.innerHTML = ""; await window.LazyModules?.ensure("extraction"); await window.Extraction?.mount(content); return; }
    if (window.LocalExplorer?.pages.has(next)) { empty.hidden=true; content.hidden=false; await window.LocalExplorer.mount(content,next); return; }
    if (next === "import") { empty.hidden = false; content.hidden = true; return; }
    if (next === "connections") { empty.hidden = true; content.hidden = false; content.innerHTML = ""; window.RemoteSources?.mount(content); return; }
    if (next === "log-split") { empty.hidden = true; content.hidden = false; content.innerHTML = ""; await window.LazyModules?.ensure("log-split"); await window.LogSplit?.mount(content); return; }
    if (next === "forensics") { empty.hidden = true; content.hidden = false; content.innerHTML = ""; await window.LazyModules?.ensure("forensics"); await window.Forensics?.mount(content); return; }
    if (next === "journeys") { empty.hidden = true; content.hidden = false; await window.Journeys.render(content); return; }
    empty.hidden = workspaceScope() === "case" || state.loaded || next === "evidence" || (next === "sources" && sourceList.length > 0);
    content.hidden = !empty.hidden;
    if (!empty.hidden) return;
    if (next === "compromises") { await window.Security.renderPage(content); return; }
    if (next === "evidence") { renderEvidence(); return; }
    if (next === "case-trails") { window.CaseTrails.render(content, activeCase()); return; }
    if (next === "sources") { await renderSources(); return; }
    if (next === "timeline" || next === "case-timeline") { await timeline.load(); return; }
    await renderSummary();
  }
  function renderUnavailableCase() {
    const c = activeCase(), diagnostic = state.cases.diagnostics?.find(value => value.caseId === c?.id);
    content.replaceChildren();
    const card = el("section", "ws-card"), title = el("h2", "", "Caso preservado · metadados indisponíveis"), explanation = el("p", "", diagnostic?.message || "Os metadados deste Caso não podem ser editados nesta sessão. O conteúdo original continua preservado."), controls = el("div", "evidence-actions");
    card.append(title, explanation);
    if (diagnostic?.preservedCount != null) card.append(el("p", "muted small", `${fmtNum(diagnostic.preservedCount)} ocorrências preservadas · análise indisponível`));
    const canExport = typeof window.CaseEvidenceTransfer?.openExport === "function";
    card.append(el("p", "muted small", `Selecione outro Caso ou crie um novo para continuar a análise.${canExport ? " Você pode exportar o conteúdo original deste Caso." : ""}`));
    const exportButton = el("button", "btn ghost small", "Exportar Caso preservado"); exportButton.type = "button";
    exportButton.hidden = !canExport;
    exportButton.onclick = () => { if (activeCase() !== c || !canExport) return; void window.CaseEvidenceTransfer.openExport(c).catch(error => toast(String(error.message || error), "err")); };
    const create = el("button", "btn primary small", "Novo Caso"); create.type = "button"; create.onclick = () => newCase();
    controls.append(exportButton, create); card.append(controls); content.append(card);
  }
  async function getOverview(force = false) {
    const key = sourceKey();
    if (!force && overview && key === cacheKey) return overview;
    if (!force && pendingOverview?.key === key) return pendingOverview.promise;
    const promise = api("dataset_overview", analyticsRequest(workspaceScope())).then(result => {
      if (key === sourceKey()) { overview = result; cacheKey = key; }
      return result;
    }).finally(() => { if (pendingOverview?.key === key) pendingOverview = null; });
    pendingOverview = { key, promise }; return promise;
  }
  function loading(label = "Analisando os eventos…") { content.innerHTML = `<div class="ws-loading" role="status"><i class="fas fa-circle-notch spin"></i>${esc(label)}</div>`; }
  function failed(error) { content.innerHTML = `<div class="notice">${esc(String(error))}</div><button class="btn ghost" data-action="retry">Tentar novamente</button>`; }
  async function renderSummary() {
    const version = ++serial, contextKey = sourceKey(); loading();
    startOperation("summary", "Calculando resumo", "Você pode continuar explorando os eventos.");
    try {
      const data = await getOverview(); if (version !== serial || contextKey !== sourceKey() || page !== "summary") return;
      state.queryError = null; state.total = data.total; state.dataPeriod = data.start == null ? null : { min: data.start, max: data.end }; updateContextBar();
      if (state.activeOperation?.kind === "summary") finishOperation("Resumo atualizado", `${fmtNum(data.total)} eventos analisados`);
      updateCounts();
      const dated = data.total - data.undated;
      content.innerHTML = `${!data.complete ? note("Análise interrompida. Atualize para calcular o conjunto completo.") : ""}<div id="ws-signals"></div><details class="op-secondary"><summary>Estatísticas · ${fmtNum(data.total)} eventos · ${fmtNum(data.errors)} com nível de erro ou crítico</summary><div class="metric-grid">
        ${metric("Eventos", fmtNum(data.total), data.start == null ? "Sem horário reconhecido" : `${esc(fmtTs(data.start).slice(0, 11))} — ${esc(fmtTs(data.end).slice(0, 11))}`)}
        ${metric("Erros", fmtNum(data.errors), `${pct(data.errors / Math.max(1, data.total))} do recorte`, "error")}
        ${metric("Avisos", fmtNum(data.warnings), `${pct(data.warnings / Math.max(1, data.total))} do recorte`, "warning")}
        ${metric("Com horário", pct(dated / Math.max(1, data.total)), data.undated ? `${fmtNum(data.undated)} sem data` : "Todos os eventos datados")}
        </div></details>
        <div id="ws-attention" hidden></div>
        <section class="ws-card"><div class="card-heading"><h2>Eventos no tempo</h2><button class="text-button" data-action="timeline">Ver atividade <i class="fas fa-arrow-right"></i></button></div><div class="timeline-chart" id="ws-timeline"></div></section>
        <details class="op-secondary"><summary>Padrões, origens e ferramentas</summary><div class="overview-grid"><div>
        <section class="ws-card"><div class="card-heading"><h2>Padrões de mensagem</h2><span>Mais frequentes</span></div>${data.patterns_limited ? note("O limite de 20.000 padrões foi atingido. Refine o período; padrões adicionais não aparecem nesta lista.") : ""}<table class="ws-table"><thead><tr><th>Mensagem</th><th class="num">Eventos</th></tr></thead><tbody>${data.patterns.slice(0, 14).map((p, i) => `<tr><td><button class="pattern-button" data-action="pattern" data-index="${i}">${esc(p.pattern || "Mensagem vazia")}</button><div class="pattern-meta">${esc(p.example.source || "Sem origem")}${p.errors ? ` · ${fmtNum(p.errors)} erros` : ""}</div></td><td class="num">${fmtNum(p.count)}<br><span class="count-bar" style="width:${90 * p.count / Math.max(1, data.patterns[0].count)}px"></span></td></tr>`).join("")}</tbody></table></section>
        </div><div><section class="ws-card"><div class="card-heading"><h2>Origens</h2><button class="text-button" data-action="sources">Ver fontes <i class="fas fa-arrow-right"></i></button></div>${data.sources.map(([source, count]) => `<button class="source-row source-filter" data-source="${esc(source)}"><i class="fas fa-server"></i><span class="source-name"><strong>${esc(source)}</strong><small>${pct(count / Math.max(1, data.total))} do recorte</small></span><span class="source-amount">${fmtNum(count)}</span></button>`).join("")}${data.sources_other ? `<div class="source-row"><span class="source-name">Outras origens</span><span>${fmtNum(data.sources_other)}</span></div>` : ""}</section>
        ${data.latency ? `<section class="ws-card"><div class="card-heading"><h2>${esc(colLabel(data.latency.field))}</h2><span>${fmtNum(data.latency.count)} valores · ${esc(data.latency.unit || "unidade da fonte")}</span></div><div class="latency-values">${["p50", "p95", "p99"].map(k => `<div><span>${k.toUpperCase()}</span><strong>${fmtNum(Math.round(data.latency[k] * 100) / 100)}</strong></div>`).join("")}</div><p class="quiet-empty">${data.latency.sampled < data.latency.count ? `Percentis estimados em ${fmtNum(data.latency.sampled)} valores distribuídos.` : "Percentis de todos os valores disponíveis."}${data.latency.incompatible ? ` ${fmtNum(data.latency.incompatible)} valores com outra unidade foram excluídos.` : ""}</p></section>` : ""}
        <section class="ws-card"><div class="card-heading"><h2>Investigar</h2></div><div class="recipe-list"><button data-action="errors"><i class="fas fa-circle-exclamation"></i>Ver erros e falhas<i class="fas fa-arrow-right"></i></button><button data-action="compare"><i class="fas fa-code-compare"></i>Comparar períodos<i class="fas fa-arrow-right"></i></button><button data-action="explore"><i class="fas fa-list"></i>Explorar todos os eventos<i class="fas fa-arrow-right"></i></button><button data-action="hunt"><i class="fas fa-crosshairs"></i>Caçar ameaças<i class="fas fa-chevron-down"></i></button></div></section></div></div></details>`;
      drawTimeline(data);
      const owner=window.AnalysisContexts?.capture();
      const current = () => version === serial && contextKey === sourceKey() && page === "summary" && (!owner || window.AnalysisContexts.isCurrent(owner));
      const scope=workspaceScope(), captured=analyticsRequest(scope);
      window.Operational.mount($("#ws-signals"), data, { current, captured, scope, save:saveDiagnostic, showPage,
        request:(name,args)=>api(name,{...captured,...args},{silent:true,background:true}),
        review:async (path, choice)=>{
          const spec=window.Operational.withChoice(state.currentArtifact?.source,path,choice);
          if(!spec)throw Error("Reabra o arquivo na Análise para escolher uma lista.");
          if(current() && await loadData(spec,{restoreCurrentFilters:true})){
            window.Operational.rememberChoice(path,choice); await showPage("summary");
          }
        } });
      window.Security?.fillSummary({ attention: $("#ws-attention") });
    } catch (e) { if (version === serial && contextKey === sourceKey() && page === "summary") { if (state.activeOperation?.kind === "summary") finishOperation("Resumo não concluído"); failed(e); } }
    finally { if (version === serial && contextKey === sourceKey() && state.activeOperation?.kind === "summary") finishOperation("Pronto"); }
  }
  function drawTimeline(data) {
    const box = $("#ws-timeline");
    if (!data.buckets.length) { box.innerHTML = '<p class="quiet-empty">Nenhum evento com horário neste recorte.</p>'; return; }
    const max = Math.max(1, ...data.buckets.map(b => b.count)); const n = data.buckets.length, step = 1000 / n;
    box.innerHTML = `<svg viewBox="0 0 1000 145" preserveAspectRatio="none" role="img" aria-label="Volume de eventos e erros ao longo do tempo"><path d="M0 35H1000 M0 75H1000 M0 115H1000" stroke="var(--border)" stroke-width=".7"/>${data.buckets.map((b, i) => `<g data-bucket="${i}" tabindex="0" role="button" aria-label="${esc(fmtTs(b.timestamp))}: ${fmtNum(b.count)} eventos, ${fmtNum(b.errors)} erros. Filtrar intervalo."><rect x="${i * step + 1}" y="${140 - 125 * b.count / max}" width="${Math.max(1, step - 3)}" height="${Math.max(1, 125 * b.count / max)}" rx="1.5" fill="var(--accent)" opacity=".6"><title>${esc(fmtTs(b.timestamp))} · ${fmtNum(b.count)} eventos · ${fmtNum(b.errors)} erros</title></rect><rect x="${i * step + 1}" y="${140 - 125 * b.errors / max}" width="${Math.max(1, step - 3)}" height="${125 * b.errors / max}" rx="1" fill="var(--lv-erro)"/></g>`).join("")}</svg><div class="time-labels"><span>${esc(fmtTs(data.start))}</span><span>${esc(fmtTs(data.end))}</span></div>`;
    box.onkeydown = e => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); e.target.dispatchEvent(new MouseEvent("click", { bubbles: true })); } };
    box.onclick = e => { const g = e.target.closest("[data-bucket]"); if (!g) return; const i = +g.dataset.bucket; applyRange(data.buckets[i].timestamp, data.buckets[i + 1]?.timestamp - 1 || data.end); };
  }
  function applyFilters(filters, replace = false, target = "explore") {
    state.filters = replace ? filters : [...state.filters, ...filters]; state.page = 0; renderChips(); syncCurrentSavedFilter();
    rememberSelection();
    if (target === "timeline") { timeline.invalidate(); return showPage("case-timeline"); }
    return showPage(target);
  }
  function search(text) {
    state.quick = text; setQuickSearchDraft(text); state.page = 0; renderChips(); syncCurrentSavedFilter();
    rememberSelection();
    return showPage("explore");
  }
  function applyRange(start, end) {
    applyFilters([...state.filters.filter(f => f.column !== "timestamp"), { column: "timestamp", op: "between", value: String(start), value2: String(end) }], true);
  }
  // Everything every source recorded around a moment, without the current filters.
  async function contextAround(start, end = start, margin = 5 * 60000) {
    if (workspaceScope() === "case") await window.WorkspaceContext?.setScope("dataset", { animate: false });
    if (!state.loaded) { toast("Abra os registros de origem para ver o contexto.", "info"); return; }
    state.quick = ""; setQuickSearchDraft();
    return applyFilters([{ column: "timestamp", op: "between", value: String(start - margin), value2: String(end + margin) }], true);
  }
  const timeline = window.createTimelineView({
    content, getOverview, sourceKey,
    scope: () => workspaceScope(),
    filters: () => backendFilters(),
    isActive: () => page === "timeline" || page === "case-timeline" && workspaceScope() === "dataset",
    applyRange,
    onMode: mode => { setAnalysisView(mode === "table" ? "timeline-table" : mode === "horizontal" ? "timeline" : "vtimeline"); if (activeCase()) { activeCase().workspace.analysisView = state.analysisView; activeCase().workspace.timelineMode = mode; } showPage("case-timeline"); },
  });
  function undo() { const previous = history.pop(); if (!previous) return; Object.assign(state, previous); state.page = 0; previousSelection = structuredClone(previous); lastFilters = JSON.stringify(previous); setQuickSearchDraft(state.quick); renderChips(); syncCurrentSavedFilter(); refresh(); }
  // Comparar is a mode of Explorar → Descobrir: it renders into the host it is given.
  let compareHost = null, compareCurrent = () => false;
  async function renderCompare(host, isCurrent) {
    compareHost = host; compareCurrent = isCurrent;
    const contextKey = sourceKey();
    host.innerHTML = '<div class="ws-loading"><i class="fas fa-circle-notch spin"></i>Lendo o período…</div>';
    try {
      const data = await getOverview(); if (!isCurrent() || contextKey !== sourceKey()) return;
      if (data.start == null || data.start === data.end) { host.innerHTML = '<div class="quiet-empty">Carregue eventos com horários distintos para comparar períodos.</div>'; return; }
      const middle = data.start + Math.floor((data.end - data.start) / 2) + 1;
      host.innerHTML = `<section class="ws-card"><form id="ws-compare-form" class="compare-form"><div class="compare-period"><label>Período de referência</label><div><input id="ws-before-start" aria-label="Início da referência" type="datetime-local" required value="${localInput(data.start)}"><input id="ws-before-end" aria-label="Fim da referência" type="datetime-local" required value="${localInput(middle - 1)}"></div></div><div class="compare-period"><label>Período de análise</label><div><input id="ws-after-start" aria-label="Início da análise" type="datetime-local" required value="${localInput(middle)}"><input id="ws-after-end" aria-label="Fim da análise" type="datetime-local" required value="${localInput(data.end)}"></div></div><button class="btn primary" type="submit">Comparar</button></form></section><div id="ws-comparison"></div>`;
      $("#ws-compare-form").onsubmit = async e => { e.preventDefault(); await runComparison(); };
      for (const input of host.querySelectorAll('input[type="datetime-local"]')) input.step = "0.001";
      host.onclick = event => {
        const b = event.target.closest('[data-action="change"]'); if (!b || !comparison) return;
        const c = comparison.changes[+b.dataset.index], period = c.after ? comparisonPeriods.after : comparisonPeriods.before;
        state.activeDatasetTab = "table";
        applyFilters([...state.filters.filter(f => f.column !== "timestamp"), { column: "message", op: "pattern", value: c.pattern }, { column: "timestamp", op: "between", value: String(period.start), value2: String(period.end) }], true, "explore");
      };
      await runComparison();
    } catch (e) { if (isCurrent() && contextKey === sourceKey()) host.innerHTML = note(String(e)); }
  }
  let comparison = null, comparisonPeriods = null;
  async function runComparison() {
    const contextKey = sourceKey();
    const area = $("#ws-comparison"), button = $("#ws-compare-form button");
    const before = { start: +new Date($("#ws-before-start").value), end: +new Date($("#ws-before-end").value) };
    const after = { start: +new Date($("#ws-after-start").value), end: +new Date($("#ws-after-end").value) };
    if (![before.start, before.end, after.start, after.end].every(Number.isFinite) || before.start > before.end || after.start > after.end || (before.start <= after.end && after.start <= before.end)) { area.innerHTML = note("Escolha dois períodos válidos, sem sobreposição."); return; }
    button.disabled = true; area.innerHTML = '<div class="ws-loading"><i class="fas fa-circle-notch spin"></i>Comparando…</div>';
    try {
      const res = await api("compare_periods", { ...analyticsRequest(workspaceScope()), filters: backendFilters().filter(f => f.column !== "timestamp"), before, after });
      if (!compareCurrent() || contextKey !== sourceKey() || !area.isConnected) return; comparison = res; comparisonPeriods = { before, after };
      area.innerHTML = `<div class="metric-grid">${metric("Referência", fmtNum(res.before_total), "eventos")}${metric("Análise", fmtNum(res.after_total), "eventos")}${metric("Erros · referência", pct(res.before_errors / Math.max(1, res.before_total)), fmtNum(res.before_errors) + " erros", "error")}${metric("Erros · análise", pct(res.after_errors / Math.max(1, res.after_total)), fmtNum(res.after_errors) + " erros", "error")}</div>${res.limited ? note("Limite de padrões atingido. Refine os períodos para detalhar as diferenças.") : ""}${!res.before_total || !res.after_total ? note("Um dos períodos não contém eventos. Revise a cobertura antes de interpretar as diferenças.") : ""}<section class="ws-card"><div class="card-heading"><h2>O que mudou</h2><span>Participação no volume de cada período</span></div><table class="ws-table"><thead><tr><th>Padrão</th><th class="num">Referência</th><th class="num">Análise</th><th class="num">Diferença</th></tr></thead><tbody>${res.changes.map((c, i) => `<tr><td><button class="pattern-button" data-action="change" data-index="${i}">${esc(c.pattern)}</button>${!c.before && c.after ? '<div class="pattern-meta">Aparece somente no período de análise</div>' : ""}</td><td class="num">${fmtNum(c.before)}<div class="pattern-meta">${pct(c.before_rate)}</div></td><td class="num">${fmtNum(c.after)}<div class="pattern-meta">${pct(c.after_rate)}</div></td><td class="num ${c.delta > 0 ? "delta-plus" : "delta-minus"}">${c.delta > 0 ? "+" : ""}${(c.delta * 100).toLocaleString("pt-BR", { maximumFractionDigits: 1 })} pp</td></tr>`).join("")}</tbody></table></section>`;
    } catch (e) { if (compareCurrent() && contextKey === sourceKey() && area.isConnected) area.innerHTML = note(String(e)); } finally { button.disabled = false; }
  }
  // Source actions capture a rendered source, not an index reused by a later list.
  let sourceView = null, sourceDateRequest = 0;
  const sourceContextCurrent = target => !!target && page === "sources" && !home.hidden && !content.hidden && target.view.key === sourceKey()
    && (!target.view.owner || window.AnalysisContexts.isCurrent(target.view.owner));
  const sourceActionCurrent = target => sourceContextCurrent(target) && sourceView === target.view
    && sourceList === target.view.sources && target.view.table.isConnected
    && sourceList.includes(target.source) && target.source.path === target.path;
  function sourceActionAllowed(target) {
    if (sourceActionCurrent(target)) return true;
    toast("A fonte mudou. Abra suas ações novamente.", "info"); return false;
  }
  function sourceFocusFallback() {
    return [$("#ws-source-add"), document.querySelector('.nav-pages button[aria-current="page"]')].filter(Boolean);
  }
  function resolveSourceFocus(target, selector) {
    if (!sourceContextCurrent(target) || !sourceView?.table.isConnected) return null;
    return [...sourceView.table.querySelectorAll("[data-source-row]")]
      .find(row => row._sourceTarget?.path === target.path)?.querySelector(selector) || null;
  }
  const sourceMenu = window.ContextMenu.create({
    captureReturnFocus: origin => {
      const target = origin?.closest?.("[data-source-row]")?._sourceTarget;
      const selector = origin?.closest?.(".source-path-toggle") ? ".source-path-toggle"
        : origin?.closest?.(".source-check") ? ".source-check" : ".source-menu-trigger";
      return target ? () => resolveSourceFocus(target, selector) : null;
    },
    fallbackFocus: sourceFocusFallback,
  });
  async function copySourceText(target, value, success) {
    if (!sourceActionAllowed(target)) return;
    try {
      await navigator.clipboard.writeText(value);
      if (sourceActionCurrent(target)) toast(success, "ok");
    } catch { if (sourceActionCurrent(target)) toast("Não foi possível copiar. Selecione o texto e tente novamente.", "err"); }
  }
  function toggleSourcePath(target, expanded = target.details.hidden) {
    if (!sourceActionAllowed(target)) return;
    const restore = !expanded && target.details.contains(document.activeElement);
    target.details.hidden = !expanded;
    target.toggle.setAttribute("aria-expanded", String(expanded));
    if (restore) target.toggle.focus({ preventScroll: true });
  }
  async function configureSourceTime(target) {
    if (!sourceActionAllowed(target)) return;
    const request = ++sourceDateRequest;
    const current = () => sourceActionCurrent(target) && request === sourceDateRequest;
    await openTsModal(target.path, current, () => resolveSourceFocus(target, ".source-menu-trigger"));
  }
  async function hashSources(target) {
    if (!sourceActionAllowed(target) || target.view.hashing) return;
    const view = target.view, c = activeCase(), artifact = c?.artifacts?.find(a => a.id === state.currentArtifact?.id);
    view.hashing = true;
    target.status.textContent = "Calculando SHA-256…"; target.status.hidden = false;
    try {
      const hashes = await api("source_hashes", {}, { silent: true });
      if (!sourceActionCurrent(target)) return;
      for (const row of view.table.querySelectorAll("[data-source-row]")) {
        const rowTarget = row._sourceTarget, own = hashes.find(hash => hash.path === rowTarget.path);
        rowTarget.hashes.replaceChildren();
        if (!own) continue;
        const pack = rowTarget.path.includes("!/") ? hashes.find(hash => hash.path === rowTarget.path.split("!/")[0]) : null;
        for (const [hash, label] of [[own, own.origin === "extraído" ? "SHA-256 (extraído)" : "SHA-256"], ...(pack ? [[pack, "SHA-256 do pacote"]] : [])]) {
          const button = el("button", "hash-copy", `${label} ${hash.sha256.slice(0, 12)}…${hash.sha256.slice(-8)}`);
          button.type = "button"; button.title = `${hash.name} · ${fmtBytes(hash.bytes)}\n${hash.sha256}\nClique para copiar`;
          button.setAttribute("aria-label", `Copiar ${label} de ${hash.name}: ${hash.sha256}`);
          button.onclick = () => copySourceText(rowTarget, hash.sha256, "SHA-256 copiado.");
          rowTarget.hashes.append(button);
        }
      }
      toggleSourcePath(target, true);
      if (c === activeCase() && artifact && c.artifacts?.includes(artifact) && recordCustody(artifact, hashes)) saveCases();
    } catch (error) { if (sourceActionCurrent(target)) toast(`Não foi possível calcular SHA-256: ${String(error)}`, "err"); }
    finally {
      view.hashing = false;
      if (sourceActionCurrent(target)) { target.status.textContent = ""; target.status.hidden = true; }
    }
  }
  function openSourceMenu(event, target) {
    event.preventDefault(); event.stopPropagation();
    if (!sourceActionAllowed(target)) return;
    window.CanonicalFields?.cancel();
    const origin = event.target?.closest?.(".source-path-toggle,.source-menu-trigger,.source-check") || target.menu;
    const box = origin.getBoundingClientRect();
    sourceMenu.open(event.type === "contextmenu" ? event.clientX : box.left, event.type === "contextmenu" ? event.clientY : box.bottom, [
      { icon: "fa-folder-open", label: target.details.hidden ? "Ver caminho completo" : "Ocultar caminho completo", onClick: () => toggleSourcePath(target) },
      { icon: "fa-copy", label: "Copiar caminho", onClick: () => copySourceText(target, target.path, "Caminho copiado.") },
      { sep: true },
      { icon: "fa-file-lines", label: "Visualizar arquivo", title: target.path.includes("!/") ? "Membros de pacotes são lidos pela análise, não pelo visualizador" : "Examina o texto original sem preparar os eventos", disabled: target.path.includes("!/"), onClick: () => { if (sourceActionAllowed(target)) void window.FileViewer?.open(target.path).catch(error => toast(String(error.message || error), "err")); } },
      { icon: "fa-clock", label: "Data/hora", onClick: () => configureSourceTime(target) },
      { icon: "fa-fingerprint", label: target.view.hashing ? "Calculando SHA-256…" : "Calcular SHA-256", disabled: target.view.hashing,
        title: "Calcular o SHA-256 dos arquivos para a cadeia de custódia", onClick: () => hashSources(target) },
      { sep: true },
      { icon: "fa-trash-can", label: "Remover da análise", danger: true, onClick: async () => {
        if (!sourceActionAllowed(target)) return;
        await removeSource(sourceList.indexOf(target.source));
        if (document.activeElement === document.body && page === "sources") $("#ws-source-add")?.focus({ preventScroll: true });
      } },
    ], { trigger: origin, label: `Ações da fonte ${target.source.name}` });
  }
  function buildSourceRow(source, index, view) {
    const row = el("tr"); row.dataset.sourceRow = String(index);
    const target = { source, path: source.path, view }; row._sourceTarget = target;
    const selection = el("td", "source-selection-cell"), check = el("input", "source-check");
    check.type = "checkbox"; check.checked = true; check.dataset.sourceIndex = String(index);
    check.setAttribute("aria-label", `Selecionar ${source.name}: ${source.path}`); selection.append(check);
    const file = el("td", "source-file-cell"), toggle = el("button", "source-path-toggle");
    toggle.type = "button"; toggle.title = source.path;
    toggle.setAttribute("aria-label", `Caminho completo de ${source.name}: ${source.path}`);
    toggle.setAttribute("aria-expanded", "false"); toggle.setAttribute("aria-controls", `source-path-${view.version}-${index}`);
    const chevron = el("i", "fas fa-chevron-right"); chevron.setAttribute("aria-hidden", "true");
    toggle.append(chevron, el("span", "", source.name));
    const range = el("div", "pattern-meta", source.start != null ? `${fmtTs(source.start)} — ${fmtTs(source.end)}` : "Sem horário reconhecido");
    const details = el("div", "source-path-details"); details.id = `source-path-${view.version}-${index}`; details.hidden = true;
    const path = el("textarea", "source-full-path"); path.readOnly = true; path.rows = 3; path.spellcheck = false; path.value = source.path;
    path.setAttribute("aria-label", `Caminho completo de ${source.name}`);
    path.setAttribute("data-native-context-menu", "");
    const copy = el("button", "text-button", "Copiar caminho"); copy.type = "button";
    const hashes = el("div", "source-hashes"), status = el("div", "pattern-meta source-action-status");
    status.hidden = true; status.setAttribute("role", "status");
    details.append(path, copy, hashes); file.append(toggle, range, status, details);
    const format = el("td", "source-format-cell"); format.append(el("span", "tag", source.format));
    const bytes = el("td", "num source-number-cell", source.bytes ? fmtBytes(source.bytes) : "—");
    const count = el("td", "num source-number-cell", fmtNum(source.count));
    const reading = el("td", "source-reading-cell");
    reading.append(el("span", source.unparsed ? "tag" : "tag good", source.unparsed ? `${source.unparsed}/${source.sampled} não interpretados na amostra` : "Disponível"));
    if (source.undated) reading.append(el("div", "pattern-meta", `${fmtNum(source.undated)} sem horário`));
    const actions = el("td", "num source-menu-cell"), menu = el("button", "icon-btn source-menu-trigger");
    menu.type = "button"; menu.title = `Ações de ${source.name}`;
    menu.setAttribute("aria-label", `Ações de ${source.name}: ${source.path}`); menu.setAttribute("aria-haspopup", "menu");
    const icon = el("i", "fas fa-ellipsis"); icon.setAttribute("aria-hidden", "true"); menu.append(icon); actions.append(menu);
    Object.assign(target, { toggle, details, hashes, status, menu });
    toggle.onclick = () => toggleSourcePath(target);
    copy.onclick = () => copySourceText(target, target.path, "Caminho copiado.");
    menu.onclick = event => openSourceMenu(event, target);
    row.oncontextmenu = event => { if (!event.target?.closest?.("textarea")) openSourceMenu(event, target); };
    row.append(selection, file, format, bytes, count, reading, actions);
    return row;
  }
  async function renderSources() {
    const version = ++serial, contextKey = sourceKey(), owner = window.AnalysisContexts?.capture();
    const current = () => page === "sources" && !home.hidden && !content.hidden && version === serial && contextKey === sourceKey() && (!owner || window.AnalysisContexts.isCurrent(owner));
    loading("Lendo fontes…");
    try {
      const sources = await api("list_sources", {}, { silent: true }); if (!current()) return; sourceList = sources; updateCounts();
      content.innerHTML = `<div class="source-controls source-toolbar"><button id="ws-source-add" class="btn primary"><i class="fas fa-plus"></i> Adicionar arquivos</button><button id="ws-source-folder" class="btn ghost">Adicionar pasta</button><button id="ws-source-config" class="btn ghost">Formato e data/hora</button><div class="spacer"></div><button id="ws-source-clear" class="btn ghost danger" title="Descarregar todas as fontes da análise"><i class="fas fa-trash"></i> Limpar análise</button><button id="ws-source-apply" class="btn ghost" ${sourceList.length < 2 ? "disabled" : ""}>Explorar seleção</button></div><section class="ws-card source-table-card"><div class="source-table-scroll" role="region" aria-label="Arquivos carregados" tabindex="0"><table class="ws-table sources-table"><thead><tr><th class="source-selection-cell" aria-label="Seleção"></th><th>Arquivo</th><th class="source-format-cell">Formato</th><th class="num source-number-cell">Tamanho</th><th class="num source-number-cell">Eventos</th><th class="source-reading-cell">Leitura</th><th class="source-menu-cell" aria-label="Ações"></th></tr></thead><tbody></tbody></table></div></section>`;
      const table = content.querySelector(".sources-table");
      sourceView = { version, key: contextKey, owner, sources, table, hashing: false };
      const tbody = table.querySelector("tbody");
      sources.forEach((source, index) => tbody.append(buildSourceRow(source, index, sourceView)));
      const reload = el("button", "btn ghost", "Recarregar fontes");
      $("#ws-source-config").after(reload);
      reload.onclick = async () => { if (state.currentArtifact?.source && await loadData(state.currentArtifact.source)) await showPage("sources"); };
      $("#ws-source-clear").onclick = async () => {
        if (!confirm("Deseja realmente descarregar todas as fontes e limpar a análise atual?")) return;
        await clearAnalysis();
      };
      $("#ws-source-add").onclick = () => openFiles(false, true);
      $("#ws-source-folder").onclick = () => openFiles(true, true);
      $("#ws-source-config").onclick = () => { home.hidden = true; switchView("source"); showSourceMode("load"); };
      $("#ws-source-apply").onclick = () => {
        const selected = [...content.querySelectorAll("[data-source-index]:checked")].map(c => sourceList[+c.dataset.sourceIndex].path).filter(Boolean);
        if (!selected.length) { toast("Selecione ao menos uma fonte.", "info"); return; }
        const all = selected.length === sourceList.length;
        applyFilters([...state.filters.filter(f => f.column !== "caminho"), ...(all ? [] : [{ column: "caminho", op: "regex", value: `^(?:${selected.map(escapeRegex).join("|")})$` }])], true);
      };
    } catch (e) { if (current()) failed(e); }
  }
  async function removeSource(index) {
    const target = sourceList[index];
    if (!target) return;
    if (!confirm(`Remover "${target.name}" da análise?`)) return;
    const currentSource = state.currentArtifact?.source;
    if (!currentSource) return;

    if (currentSource.kind === "bundle") {
      const remainingMembers = [];
      for (const m of currentSource.members) {
        if (m.kind === "file") {
          const allPaths = m.paths?.length ? m.paths : (m.path ? [m.path] : []);
          const remainingPaths = allPaths.filter(p => p !== target.path && p !== target.name);
          if (remainingPaths.length > 0) {
            remainingMembers.push({ ...m, path: remainingPaths[0], paths: remainingPaths });
          }
        } else if (m.kind === "eventlog") {
          if (m.channel !== target.name && m.channel !== target.path) {
            remainingMembers.push(m);
          }
        }
      }
      if (remainingMembers.length === 0) {
        await clearAnalysis();
        return;
      }
      let newSource;
      if (remainingMembers.length === 1 && remainingMembers[0].kind === "file" && (remainingMembers[0].paths?.length || 1) === 1) {
        const single = remainingMembers[0];
        newSource = { kind: "file", path: single.path, paths: [single.path], format: single.format || "auto" };
      } else {
        newSource = { kind: "bundle", members: remainingMembers, path: remainingMembers[0].path || remainingMembers[0].channel };
      }
      if (await loadData(newSource)) {
        toast(`Fonte "${target.name}" removida da análise.`, "ok");
        await showPage("sources");
      }
    } else if (currentSource.kind === "file") {
      const allPaths = currentSource.paths?.length ? currentSource.paths : (currentSource.path ? [currentSource.path] : []);
      const remainingPaths = allPaths.filter(p => p !== target.path && p !== target.name);
      if (remainingPaths.length === 0) {
        await clearAnalysis();
        return;
      }
      const newSource = { kind: "file", path: remainingPaths[0], paths: remainingPaths, format: currentSource.format || "auto" };
      if (await loadData(newSource)) {
        toast(`Fonte "${target.name}" removida da análise.`, "ok");
        await showPage("sources");
      }
    } else {
      await clearAnalysis();
    }
  }
  async function clearAnalysis() {
    if (!await clearData({ removeCurrent: true })) return;
    state.loaded = false;
    state.currentArtifact = null;
    state.columns = [];
    state.visibleCols = [];
    state.filters = [];
    state.quick = "";
    state.rows = [];
    state.total = 0;
    sourceList = [];
    sessionStorage.removeItem("loginsight_current_artifact");
    applySourceSpec({ kind: "file", path: "", paths: [], format: "auto" });
    toast("Análise limpa.", "info");
    await showPage("summary");
  }
  function escapeRegex(text) { return String(text).replace(/[.*+?^${}()|[\]\\]/g, "\\$&"); }
  async function openFiles(folder = false, merge = state.loaded, dropped = null) {
    if (importing) return; importing = true;
    try {
      const priorCase=activeCase(),priorScope=workspaceScope();
      const owner=priorCase&&window.AnalysisContexts?await window.AnalysisContexts.prepare(window.AnalysisContexts.capture(),{metadata:true}):null;
      let chosen = dropped || await dialogApi.open({ multiple: !folder, directory: folder });
      if (!chosen) return;
      if(owner)window.AnalysisContexts.assertOwner(owner);
      if(activeCase()!==priorCase||workspaceScope()!==priorScope)throw new Error("O Caso ou a área mudou durante a escolha dos arquivos. Abra-os no contexto desejado.");
      let paths = Array.isArray(chosen) ? chosen : [chosen];
      paths = await api("expand_paths", { paths });
      if(owner)window.AnalysisContexts.assertOwner(owner);
      if(activeCase()!==priorCase||workspaceScope()!==priorScope)throw new Error("O contexto mudou durante a leitura da pasta. Abra-a novamente.");
      if (await loadData({ kind: "file", paths, path: paths[0], format: "auto" }, { merge })) await showPage("summary");
    } catch (e) { if (!String(e).includes("cancelada")) toast(String(e), "err"); }
    finally { importing = false; }
  }
  async function loaded() {
    cacheKey = ""; overview = null;
    void window.ExclusionVisibility?.refresh();
    history.length = 0; previousSelection = { filters: structuredClone(state.filters), quick: state.quick }; lastFilters = JSON.stringify(previousSelection);
    const contextKey = sourceKey();
    try {
      const confirmed = await api("list_sources", {}, { silent: true });
      if (contextKey !== sourceKey()) return;
      sourceList = confirmed;
    } catch {
      // A transient listing error cannot mean that every imported file vanished.
      // The Sources page retries the authoritative list before offering actions.
    }
    updateCounts();
  }
  async function saveNativeRows(rows, metadata, { guard = () => true } = {}) {
    try {
      const c = ensureCase(), owner = await window.AnalysisContexts.prepare(window.AnalysisContexts.capture(), { metadata: true }), current = () => guard() && activeCase() === c && window.AnalysisContexts.isCurrent(owner);
      const actions = nativeEvidenceServices().actions, selected = await actions.selection(rows, { guard: current });
      const item = await actions.add(selected, { id: nid(), createdAt: Date.now(), note: "", tags: [], relevance: "normal", origin: state.currentOrigin, artifactId: state.currentArtifact?.id, stationId: null,
        sourceFilters: structuredClone(backendFilters()), sourceSpec: structuredClone(state.currentArtifact?.source), ...metadata }, { guard: current });
      if (item) { updateCounts(); window.WorkspaceContext?.refreshMembership(); toast("Ocorrências preservadas no Caso.", "ok"); return item; }
    } catch (error) { toast(String(error.message || error), "err"); }
    return null;
  }
  async function removeSavedItem(c, item) {
    if (window.CaseEvidence?.active === true) {
      try { const receipt = await nativeEvidenceServices().actions.detach(c, item); removedEvidence = { native: true, receipt, caseId: c.id }; if (activeCase() === c) renderEvidence(); return true; }
      catch (error) { toast(String(error.message || error), "err"); return false; }
    }
    const index = c.items.indexOf(item); if (index < 0) return false;
    removedEvidence = { item, caseId: c.id, index }; c.items.splice(index, 1); await saveCases(); renderEvidence(); return true;
  }
  async function saveDiagnostic(rows, metadata, guard) {
    if (!guard() || !rows.length) return null;
    if (window.CaseEvidence?.active === true) return saveNativeRows(rows, metadata, { guard });
    const c = ensureCase();
    const item = { id:nid(), createdAt:Date.now(), kind:"grupo", relevance:"normal", origin:state.currentOrigin,
      artifactId:state.currentArtifact?.id, sourceSpec:structuredClone(state.currentArtifact?.source), stationId:null,
      includedCount:rows.length, rows:structuredClone(rows), ...metadata };
    queueCustody(registerCurrentArtifact(c));
    c.items.push(item);
    if (await saveCases()) { updateCounts(); return item; }
    return null;
  }
  async function saveFinding(finding) {
    if (workspaceScope() === "case") { toast("Estes registros já pertencem ao Caso.", "info"); return; }
    const c = ensureCase();
    if (window.CaseEvidence?.active === true) {
      const owner = window.AnalysisContexts.capture(), guard = () => activeCase() === c && window.AnalysisContexts.isCurrent(owner);
      if (finding.event_id == null) { toast("Abra os registros do achado para escolher as ocorrências a preservar.", "info"); return; }
      const row = state.rows.find(row => row.id === finding.event_id);
      if (!row?.event_ref) { toast("Abra o registro do achado na Análise antes de preservá-lo.", "info"); return; }
      return saveNativeRows([row], { kind: "grupo", label: finding.title, note: finding.detail, foundCount: 1 }, { guard });
    }
    const row = finding.event_id != null ? await api("event_detail", { id: finding.event_id }) : null;
    const filters = [...backendFilters().filter(f => f.column !== "timestamp")];
    if (finding.start != null && finding.end != null) filters.push({ column: "timestamp", op: "between", value: String(finding.start), value2: String(finding.end) });
    queueCustody(registerCurrentArtifact(c));
    c.items.push({ id: nid(), kind: "grupo", label: finding.title, note: finding.detail, createdAt: Date.now(), rows: row ? [row] : [], sourceFilters: filters, sourceSpec: structuredClone(state.currentArtifact?.source), foundCount: null, includedCount: row ? 1 : 0, tags: [], relevance: "normal", origin: state.currentOrigin, artifactId: state.currentArtifact?.id, stationId: null });
    if (await saveCases()) { updateCounts(); toast("Evidência salva.", "ok"); }
  }
  async function saveEvent(ev) {
    if (!ev) return;
    if (workspaceScope() === "case") { toast("Este registro já pertence ao Caso.", "info"); return; }
    if (window.CaseEvidence?.active === true) return saveNativeRows([ev], { kind: "evento", label: String(ev.message || ev.name || "Registro preservado").split("\n")[0].slice(0, 140), foundCount: 1 });
    const c = ensureCase(); const key = caseRecordKey(ev, state.currentArtifact?.id, state.currentOrigin);
    if (c.items.some(it => it.rows?.some(r => caseRecordKey(r, it.artifactId, it.origin) === key))) { toast("Este evento já está nas evidências.", "info"); return; }
    queueCustody(registerCurrentArtifact(c));
    c.items.push({ id: nid(), kind: "evento", label: ev.message.split("\n")[0].slice(0, 140), note: "", createdAt: Date.now(), rows: [structuredClone(ev)], sourceFilters: backendFilters(), sourceSpec: structuredClone(state.currentArtifact?.source), foundCount: 1, includedCount: 1, tags: [], relevance: "normal", origin: state.currentOrigin, artifactId: state.currentArtifact?.id, stationId: null });
    if (await saveCases()) { updateCounts(); window.WorkspaceContext?.refreshMembership(); toast("Evento salvo.", "ok"); }
  }
  let evidencePage = 0, evidenceSearch = "", evidenceCaseId = null;
  function renderEvidence() {
    const c = activeCase(), items = c?.items || []; updateCounts();
    if (evidenceCaseId !== c?.id) { evidenceCaseId = c?.id; evidencePage = 0; evidenceSearch = ""; }
    const query = evidenceSearch.toLocaleLowerCase("pt-BR"), selected = items.map((item,index)=>({item,index})).filter(({item})=>!query||[item.label,...Object.values(CaseContent.narrative(item))].join(" ").toLocaleLowerCase("pt-BR").includes(query));
    const pages = Math.max(1, Math.ceil(selected.length / 40)); evidencePage = Math.min(evidencePage, pages-1);
    const visible = selected.slice(evidencePage*40,evidencePage*40+40);
    content.innerHTML = `<div class="source-controls"><button class="btn primary" id="ws-evidence-pdf"><i class="fas fa-file-pdf"></i> Relatório PDF</button><button class="btn ghost" id="ws-evidence-trails"><i class="fas fa-route"></i> Trilhas</button><button class="btn ghost" id="ws-evidence-advanced">Linha do tempo</button><button class="btn ghost" id="ws-evidence-export" title="Exportar a investigação com seus textos e imagens"><i class="fas fa-arrow-up-from-bracket"></i> Exportar</button></div><div class="evidence-list-controls"><input id="ws-evidence-search" type="search" placeholder="Buscar nos itens…" aria-label="Buscar nos itens de Achados" value="${esc(evidenceSearch)}"><span class="muted small">${fmtNum(selected.length)} itens</span><div class="spacer"></div><button class="icon-btn" id="ws-evidence-prev" aria-label="Página anterior" ${evidencePage===0?'disabled':''}><i class="fas fa-chevron-left"></i></button><span class="muted small">${evidencePage+1} / ${pages}</span><button class="icon-btn" id="ws-evidence-next" aria-label="Próxima página" ${evidencePage+1===pages?'disabled':''}><i class="fas fa-chevron-right"></i></button></div>${visible.length ? visible.map(({item:it,index:i}) => { const narrative=CaseContent.narrative(it);return `<article class="ws-card evidence-card" data-item-index="${i}"><div class="evidence-top"><div><h2>${esc(it.label || "Item de Achados")}</h2><span class="subtle">${esc(fmtTs(it.createdAt))}${savedRecordCount(it) ? ` · ${fmtNum(savedRecordCount(it))} registros preservados` : " · Recorte salvo"}</span></div>${iconButton("remove-evidence", "fa-trash-can", "Remover item de Achados", i)}</div>${narrative.summary?`<p class="case-narrative-summary">${esc(narrative.summary)}</p>`:''}${narrative.details?`<details class="case-item-details"><summary>Detalhes</summary><p>${esc(narrative.details)}</p></details>`:''}<div data-item-images></div><div class="evidence-actions"><button class="btn ghost small" data-action="explain-evidence" data-index="${i}"><i class="fas fa-pen-to-square"></i> Explicação e imagens</button>${savedRecordCount(it) ? `<button class="btn ghost small" data-action="evidence-event" data-index="${i}">${savedRecordCount(it)>1?'Primeiro registro':'Ver registro'}</button>` : ""}<button class="btn ghost small" data-action="reopen-evidence" data-index="${i}">Reabrir recorte</button>${it.relevance&&it.relevance!=='normal'?`<span class="tag">${esc(it.relevance)}</span>`:''}</div></article>`; }).join("") : '<section class="ws-card"><p class="quiet-empty">Nenhum item encontrado. Salve registros da Análise para reuni-los no Caso.</p></section>'}`;
    if (window.CaseEvidence?.active === true) {
      const services = nativeEvidenceServices(), status = services.session.status();
      if (status === "retry_required" || status === "reconcile_required") {
        const notice = el("div", "ws-card", status === "retry_required" ? "O último salvamento aguarda confirmação. O rascunho e as ocorrências preparadas permanecem preservados." : "A investigação mudou em outra revisão. Preserve o rascunho antes de reabrir a investigação.");
        if (status === "retry_required") { const retry = el("button", "btn ghost small", "Repetir salvamento"); retry.type = "button"; retry.onclick = async () => { retry.disabled = true; try { await services.session.retry(); if (activeCase() === c) renderEvidence(); window.WorkspaceContext?.refreshMembership(); } catch (error) { toast(String(error.message || error), "err"); retry.disabled = false; } }; notice.append(retry); }
        content.prepend(notice);
      }
    }
    window.CaseIntel?.mount(content, c);
    $("#ws-evidence-pdf").onclick = () => CaseReport.open();
    $("#ws-evidence-trails").onclick = () => showPage("case-trails");
    $("#ws-evidence-export").onclick = () => { openExport(); $("#ws-export-kind").value = "case"; $("#ws-export-kind").dispatchEvent(new Event("change")); };
    $("#ws-evidence-advanced").onclick = () => showPage("case-timeline");
    $("#ws-evidence-prev").onclick = () => { evidencePage--; renderEvidence(); };
    $("#ws-evidence-next").onclick = () => { evidencePage++; renderEvidence(); };
    $("#ws-evidence-search").oninput = event => { evidenceSearch=event.target.value;evidencePage=0;renderEvidence();const search=$("#ws-evidence-search");search.focus(); };
    for(const card of content.querySelectorAll("[data-item-index]")){
      const index = +card.dataset.itemIndex;
      const item = items[index];
      window.EvidenceUI?.mountCase(card, item);
      if (window.CaseEvidence?.active === true) window.CaseEvidenceItems.attachRecords(card, c, item);
      if(item?.attachments?.length)CaseContent.mountAttachments(card.querySelector("[data-item-images]"),item);
      card.oncontextmenu = (e) => {
        e.preventDefault();
        showCtxMenu(e.clientX, e.clientY, [
          {
            icon: "fa-trash-can",
            label: "Remover item de Achados",
            danger: true,
            onClick: async () => {
              if (await removeSavedItem(c, item)) toast("Item removido do Caso.", "ok");
            }
          },
          { sep: true },
          {
            icon: "fa-pen-to-square",
            label: "Explicação e imagens",
            onClick: () => CaseContent.editItem(item)
          },
          ...(window.CaseIntel?.menuItems(item) || []),
          ...(savedRecordCount(item) ? [{
            icon: "fa-eye",
            label: savedRecordCount(item) > 1 ? "Primeiro registro" : "Ver registro",
            onClick: () => openSavedRecord(item)
          }] : []),
          {
            icon: "fa-rotate-left",
            label: "Reabrir recorte",
            onClick: async () => {
              await window.WorkspaceContext?.setScope("dataset", { animate: false });
              if (item.sourceSpec && JSON.stringify(item.sourceSpec) !== JSON.stringify(state.currentArtifact?.source) && !await loadData(item.sourceSpec)) return;
              if (!state.loaded) { toast("Abra a fonte original para reexecutar este recorte.", "info"); return; }
              applyFilters(structuredClone(item.sourceFilters || []), true);
            }
          }
        ]);
      };
    }
    if (removedEvidence?.caseId === c?.id) {
      const restore = el("button", "btn ghost", "Desfazer remoção");
      $("#ws-evidence-advanced").after(restore);
      restore.onclick = async () => {
        const captured = removedEvidence; restore.disabled = true;
        try { if (captured.native) await nativeEvidenceServices().actions.undo(captured.receipt); else { c.items.splice(captured.index, 0, captured.item); if (await saveCases() === false) return; }
          if (removedEvidence === captured) removedEvidence = null; if (activeCase() === c) renderEvidence();
        } catch (error) { toast(String(error.message || error), "err"); } finally { restore.disabled = false; }
      };
    }
    const importButton = el("button", "btn ghost", "Importar investigação");
    $("#ws-evidence-advanced").after(importButton);
    if (window.CaseEvidence?.active === true && window.CaseEvidenceTransfer?.service().status() !== "ready") importButton.textContent = "Repetir importação pendente";
    importButton.onclick = async () => {
      try {
        if (window.CaseEvidence?.active === true) { importButton.disabled = true; try { await window.CaseEvidenceTransfer.openImport(); } finally { importButton.disabled = false; } return; }
        const path = await dialogApi.open({ multiple: false, filters: [{ name: "Investigação", extensions: ["licase", "json"] }] });
        if (!path) return;
        const data = normalizeCaseStore(await api("import_investigation", { path }));
        for (const c of data.cases) { if (state.cases.cases.some(saved => saved.id === c.id)) c.id = nid(); clearVisiblePreferences([c.id]); state.cases.cases.push(c); }
        if (await saveCases()) { renderCaseBar(); toast("Investigação importada. Selecione-a no menu de casos.", "ok"); }
      } catch (error) { toast(String(error), "err"); }
    };
  }
  function synthesisMarkdown(c) {
    const facts = window.CaseIntel?.synthesis(c);
    if (!facts) return "";
    const parts = [];
    if (facts.hypotheses.length) parts.push(`## Hipóteses\n\n${facts.hypotheses.map(h => `- **${h.status}** · ${h.text}${h.refs.length ? ` (evidências: ${h.refs.join("; ")})` : ""}`).join("\n")}`);
    if (facts.techniques.length) parts.push(`## Técnicas observadas (MITRE ATT&CK)\n\n${facts.techniques.map(t => `- ${t.id} ${t.name}${t.tactics.length ? ` · ${t.tactics.join(", ")}` : ""}`).join("\n")}`);
    if (facts.indicators.length) parts.push(`## Indicadores\n\n| Valor | Tipo | Estado | Nas fontes |\n|---|---|---|---|\n${facts.indicators.map(i => `| \`${i.value.replace(/\|/g, "\\|")}\` | ${i.kind} | ${i.status} | ${window.CaseIntel.sightingText(i.sightings)} |`).join("\n")}`);
    if (facts.custody.length) parts.push(`## Integridade das fontes (SHA-256)\n\n${facts.custody.map(a => a.files.map(f => `- ${a.label} · ${f.name}${f.origin === "extraído" ? " (extraído do pacote)" : ""} · ${fmtBytes(f.bytes)}\n  \`${f.sha256}\``).join("\n")).join("\n")}`);
    return parts.length ? `${parts.join("\n\n")}\n\n` : "";
  }
  async function report() {
    const c = activeCase();
    if (window.CaseEvidence?.active === true) {
      const timeline = await window.CaseTimeline.rows(c, () => true, { includeUndated: true }), lines = [`# ${c.name || "Investigação"}`, synthesisMarkdown(c)];
      for (const item of c.items || []) lines.push(`## ${item.label || "Item de Achados"}`, Object.values(CaseContent.narrative(item)).filter(Boolean).join("\n\n"), `${savedRecordCount(item)} ocorrências preservadas.`);
      lines.push("## Cronologia preservada");
      for (const row of timeline.rows) lines.push(`- ${row.start === null ? "Sem horário" : fmtTsFull(row.start)} · ${row.title} · ${row.source}\n  ${row.detail}${row.notes?.length ? `\n  ${row.notes.map(note => note.text).join("; ")}` : ""}`);
      return lines.join("\n\n");
    }
    return `# ${c?.name || "Investigação"}\n\n${synthesisMarkdown(c)}${(c?.items || []).map(it => `## ${it.label}\n\n${Object.values(CaseContent.narrative(it)).filter(Boolean).join("\n\n")}\n\n${window.EvidenceUI?.redact(window.EvidenceUI.report(it)) || ""}\n\n${it.rows?.length || 0} eventos preservados.\n\n${(it.rows || []).map(e => `- ${fmtTsFull(e.timestamp)} · ${e.source} · ${e.message.replaceAll("\n", " ")}\n  Referência: ${e.event_ref || e.id}`).join("\n")}\n\nFiltros: ${JSON.stringify(it.sourceFilters || [])}`).join("\n\n")}`;
  }
  function renderExportScope() {
    const kind = $("#ws-export-kind").value, c = activeCase(), scope = $("#ws-export-scope");
    const wholeCase = ["case", "case-pdf", "report"].includes(kind);
    scope.textContent = wholeCase
      ? !c ? "Nenhum Caso selecionado." : `${c.kind === "preserved_case_unavailable" ? "Caso preservado" : "Caso completo"} · ${Array.isArray(c.items) ? `${fmtNum(c.items.length)} itens` : "quantidade de itens indisponível"}. Os filtros do Explorar não se aplicam.`
      : `Recorte atual ${workspaceScope() === "case" ? "do Caso" : "da Análise"} · ${currentCountLabel("registros")}.`;
    let help = $("#ws-export-help");
    if (!help) { help = el("p", "muted small"); help.id = "ws-export-help"; scope.after(help); $("#ws-export-kind").setAttribute("aria-describedby", "ws-export-scope ws-export-help"); }
    if (kind === "case") {
      const json = window.CaseEvidence?.active === true ? "JSON recusa Casos com referências ou histórico de exclusões." : "JSON legado não transporta os arquivos das referências e recusa histórico de exclusões.";
      help.textContent = `LICASE com evidências, configuração, imagens, referências e histórico de exclusões. ${json} A exportação integral com referências originais ou proveniência de exclusões é recusada quando a ocultação de textos está marcada. Imagens não recebem ocultação.`;
    } else if (kind === "case-pdf") {
      help.textContent = "PDF com cronologia, trilhas, explicações e imagens. O próximo passo abre a geração do relatório, com proteção de textos própria.";
    } else if (kind === "report") {
      help.textContent = `Markdown com textos dos itens e ${window.CaseEvidence?.active === true ? "cronologia preservada" : "registros preservados"}, sem imagens.`;
    } else {
      help.textContent = `${kind.toUpperCase()} com todos os resultados dos filtros, além da página visível.`;
    }
    $("#ws-mask").closest("label").hidden = kind === "case-pdf";
  }
  function openExport() { renderExportScope(); $("#ws-export-modal").hidden = false; $("#ws-export-kind").focus(); }
  async function exportFile() {
    const kind = $("#ws-export-kind").value, mask = $("#ws-mask").checked;
    if (window.CaseEvidence?.active === true && kind === "case") {
      const restore = btnBusy($("#ws-export-save"), "Exportando…");
      try { const result = await window.CaseEvidenceTransfer.openExport(activeCase(), { mask }); if (result) $("#ws-export-modal").hidden = true; }
      catch (error) { toast(String(error.message || error), "err"); } finally { restore(); } return;
    }
    if (kind === "case-pdf") { $("#ws-export-modal").hidden = true; window.CaseReport.open(); return; }
    const extension = kind === "report" ? "md" : kind === "case" ? "licase" : kind;
    const filters = kind === "case" ? [{ name: "Investigação portátil", extensions: ["licase"] }, { name: "JSON legado · sem exclusões", extensions: ["json"] }] : [{ name: extension.toUpperCase(), extensions: [extension] }];
    const path = await dialogApi.save({ defaultPath: `loginsight.${extension}`, filters });
    if (!path) return; const button = $("#ws-export-save"), restore = btnBusy(button, "Exportando…");
    try {
      if (kind === "report" || kind === "case") {
        if (kind === "case") { window.WorkspaceContext?.capture(); syncVisiblePreferenceMetadata(); }
        const data = kind === "report" ? await report() : { schemaVersion: 2, active: activeCase()?.id, cases: activeCase() ? [activeCase()] : [] };
        if (kind === "case") await api("export_investigation", { path, data, mask });
        else await api("export_document", { path, content: mask ? redactValue(data) : data });
      } else { await api("export_events", { path, format: kind, ...analyticsRequest(workspaceScope()), mask }); }
      toast("Arquivo exportado.", "ok"); $("#ws-export-modal").hidden = true;
    } catch {} finally { restore(); }
  }
  function redactValue(value) {
    if (typeof value === "string") return value.replace(/(password|passwd|token|secret|authorization|api[_-]?key)(["']?\s*[:=]\s*)(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|(?:Bearer|Basic)\s+[^\s",;]+|[^\s",;]+)/gi, '$1$2"[oculto]"');
    if (Array.isArray(value)) return value.map(redactValue);
    if (value && typeof value === "object") return Object.fromEntries(Object.entries(value).map(([key, val]) => [key, /^(password|passwd|token|secret|authorization|apikey|accesstoken|refreshtoken)$/i.test(key.replace(/[_-]/g, "")) ? "[oculto]" : redactValue(val)]));
    return value;
  }
  content.addEventListener("click", async e => {
    const source = e.target.closest("[data-source]"); if (source) { applyFilters([{ column: "source", op: "equals_exact", value: source.dataset.source }]); return; }
    const b = e.target.closest("[data-action]"); if (!b) return;
    const i = +b.dataset.index, action = b.dataset.action;
    if (["sources", "compare", "explore", "timeline"].includes(action)) { await showPage(action); return; }
    if (action === "retry") { await showPage(page); return; }
    if (action === "errors") { applyFilters([{ column: "level", op: "regex", value: "^(Erro|Crítico)$" }]); return; }
    if (action === "hunt") { const r = b.getBoundingClientRect(); window.Security?.recipesMenu(r.left, r.bottom + 4); return; }
    if (action === "pattern") { applyFilters([{ column: "message", op: "pattern", value: overview.patterns[i].pattern }]); return; }
    if (action === "finding") { const f = overview.findings[i]; if (f.kind === "quality") openTsModal(); else if (f.kind === "pattern") { await showPage("explore"); await openDetail(f.event_id); } else if (f.start != null) applyRange(f.start, f.end); return; }
    if (action === "save-finding") { await saveFinding(overview.findings[i]); return; }
    if (action === "change") { const c = comparison.changes[i], period = c.after ? comparisonPeriods.after : comparisonPeriods.before; applyFilters([...state.filters.filter(f => f.column !== "timestamp"), { column: "message", op: "pattern", value: c.pattern }, { column: "timestamp", op: "between", value: String(period.start), value2: String(period.end) }], true); return; }
    const item = activeCase()?.items?.[i]; if (!item) return;
    if (action === "remove-evidence") { await removeSavedItem(activeCase(), item); }
    if (action === "evidence-event") { await openSavedRecord(item); }
    if (action === "explain-evidence") { await CaseContent.editItem(item); }
    if (action === "reopen-evidence") {
      await window.WorkspaceContext?.setScope("dataset", { animate: false });
      if (item.sourceSpec && JSON.stringify(item.sourceSpec) !== JSON.stringify(state.currentArtifact?.source) && !await loadData(item.sourceSpec)) return;
      if (!state.loaded) { toast("Abra a fonte original para reexecutar este recorte.", "info"); return; }
      applyFilters(structuredClone(item.sourceFilters || []), true);
    }
  });
  document.querySelectorAll(".workspace-nav [data-page]").forEach(b => b.onclick = () => showPage(b.dataset.page));
  $(".workspace-brand").onclick = e => { e.preventDefault(); showPage("summary"); };
  $("#ws-open").onclick = () => openFiles(false, state.loaded);
  $("#case-timeline-volume").onclick = () => { if (activeCase()) activeCase().workspace.timelineMode = "volume"; saveCases(); showPage("timeline"); };
  $("#ws-empty-open").onclick = () => openFiles(); $("#ws-folder").onclick = () => openFiles(true);
  $("#ws-text-direct").onclick = () => showPage("file-viewer");
  $("#ws-windows").onclick = () => { home.hidden = true; switchView("source"); showSourceMode("load"); setSource("eventlog"); };
  document.querySelectorAll(".zone-switch [data-zone]").forEach(b => { b.onclick = () => goZone(b.dataset.zone); });
  // The Linha do tempo menu reopens the section last used in this area.
  $('.nav-pages [data-page="case-timeline"]').onclick = () => showPage(lastGroupPage[workspaceScope()] || "case-timeline");
  $("#ws-reload").onclick = async () => { cacheKey = ""; timeline.invalidate(); window.Security?.invalidate(); await showPage(page); };
  $("#ws-clear-scope").onclick = () => { state.filters = []; state.quick = ""; setQuickSearchDraft(); state.page = 0; renderChips(); syncCurrentSavedFilter(); refresh().then(() => showPage(page)); };
  $("#ws-export").onclick = openExport; $("#ws-export-close").onclick = () => { $("#ws-export-modal").hidden = true; }; $("#ws-export-save").onclick = exportFile;
  $("#ws-export-kind").onchange = renderExportScope;
  $("#ws-export-modal").onclick = e => { if (e.target.id === "ws-export-modal") e.target.hidden = true; };
  $("#btn-load").onclick = async () => { if (await loadData()) await showPage("summary"); };
  $("#btn-merge").onclick = async () => { if (await loadData(null, { merge: true })) await showPage("summary"); };
  $("#workbar-cancel").onclick = cancelWorkbarTask;
  $("#tabbtn-group").innerHTML = '<i class="fas fa-layer-group"></i> Agrupar';
  $("#tabbtn-dashboard").innerHTML = '<i class="fas fa-chart-line"></i> Gráficos';
  $("#tabbtn-cube").innerHTML = '<i class="fas fa-table-cells"></i> Tabela dinâmica';
  $("#btn-back-drive").onclick = () => showPage("sources"); $("#btn-back-drive").innerHTML = '<i class="fas fa-layer-group"></i> Fontes';
  const tools = el("div", "explore-tools"); tools.innerHTML = '<button class="icon-btn" id="ws-undo" title="Desfazer filtro (Alt + ←)" aria-label="Desfazer filtro"><i class="fas fa-rotate-left"></i></button><button class="icon-btn" id="ws-wrap" title="Quebrar linhas" aria-label="Quebrar linhas"><i class="fas fa-align-left"></i></button><button class="icon-btn" id="ws-density" title="Alternar densidade" aria-label="Alternar densidade"><i class="fas fa-grip-lines"></i></button>';
  $(".viewbar").appendChild(tools); $("#ws-undo").onclick = undo;
  $("#ws-wrap").onclick = () => { document.body.dataset.wrap = document.body.dataset.wrap !== "true"; };
  $("#ws-density").onclick = () => { const d = document.body.dataset.density === "compact" ? "comfortable" : "compact"; document.body.dataset.density = d; void saveCases(); };
  // Legacy profile-wide values are preserved in storage, but have no proved Case owner.
  document.body.dataset.density = "comfortable";
  state.favoriteFields = [];
  const detailActions = el("div", "detail-quick-actions"); detailActions.innerHTML = '<button class="btn ghost small" id="ws-detail-save"><i class="fas fa-bookmark"></i> Salvar</button><button class="btn ghost small" id="ws-detail-context">Ver contexto</button><button class="btn ghost small" id="ws-detail-follow">Seguir requisição</button>';
  $(".drawer-tabs").after(detailActions);
  $("#ws-detail-save").onclick = () => saveEvent(state.currentDetailEv);
  async function restoreDetailSource() {
    const source = state.detailSourceSpec;
    return !source || JSON.stringify(source) === JSON.stringify(state.currentArtifact?.source) || await loadData(source);
  }
  $("#ws-detail-context").onclick = async () => { if (!state.currentDetailEv) return; if (!await restoreDetailSource()) return; if (window.EventContext) window.EventContext.sticky = true; switchDetailTab("context"); };
  $("#ws-detail-follow").onclick = async () => {
    const ev = state.currentDetailEv; if (!ev) return;
    const field = ["trace_id", "trace.id", "request_id", "requestId", "correlation_id", "session_id"].find(k => ev.fields?.[k]);
    if (!field) { toast("Nenhum identificador de requisição neste evento.", "info"); return; }
    if (!await restoreDetailSource()) return;
    applyFilters([{ column: field, op: "equals_exact", value: String(ev.fields[field]) }], true);
  };
  document.addEventListener("keydown", e => {
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "o") { e.preventDefault(); openFiles(); }
    if (e.altKey && e.key === "ArrowLeft") { e.preventDefault(); undo(); }
    if (e.key === "Tab") {
      const modal = [...document.querySelectorAll(".modal-overlay:not([hidden])")].at(-1);
      const controls = modal ? [...modal.querySelectorAll("button,input,select,textarea,a[href],[tabindex='0']")].filter(n => !n.disabled && n.tabIndex >= 0 && n.getClientRects().length) : [];
      if (controls.length) { const first=controls[0], last=controls.at(-1); if (e.shiftKey && (document.activeElement===first || !modal.contains(document.activeElement))) {e.preventDefault();last.focus();} else if (!e.shiftKey && (document.activeElement===last || !modal.contains(document.activeElement))) {e.preventDefault();first.focus();} }
    }
    if (e.key === "Escape") { $("#ws-export-modal").hidden = true; $("#ws-drop").hidden = true; }
  });
  let dragDepth = 0;
  document.addEventListener("dragenter", e => { if (e.dataTransfer?.types?.includes("Files")) { e.preventDefault(); dragDepth++; $("#ws-drop").hidden = false; } });
  document.addEventListener("dragover", e => { if (e.dataTransfer?.types?.includes("Files")) e.preventDefault(); });
  document.addEventListener("dragleave", () => { if (--dragDepth <= 0) $("#ws-drop").hidden = true; });
  document.addEventListener("drop", e => { e.preventDefault(); dragDepth = 0; $("#ws-drop").hidden = true; });
  window.__TAURI__.event?.listen("tauri://drag-drop", ({ payload }) => { $("#ws-drop").hidden = true; if (payload?.paths?.length) openFiles(false, state.loaded, payload.paths); }).catch(() => {});
  function focusTimeline(start, end) {
    const pad = Math.max(60000, Math.round((end - start) * 0.15));
    timeline.restore({ range: { start: start - pad, end: end + pad }, history: [] });
  }
  window.Workspace = {
    openPaths: (paths, merge = state.loaded) => openFiles(false, merge, paths),
    loaded, showPage, saveEvent, applyFilters, applyRange, contextAround, search, sourceKey, focusTimeline, syncZone, renderCompare,
    overview: () => getOverview(),
    openItem: itemId => { const c=activeCase(), matches=typeof itemId === "object" && window.CaseEvidence?.active === true ? [window.CaseEvidenceItems.resolve(c,itemId)].filter(value=>value.state === "unique").map(value=>value.item) : (c?.items||[]).filter(item=>item.id===itemId);if(matches.length !== 1){toast("A associação está ausente ou é ambígua. Abra o item desejado em Evidências.","info");return;}if(savedRecordCount(matches[0]))return openSavedRecord(matches[0]); },
    page: () => page,
    capture: () => ({ history: structuredClone(history), previousSelection: structuredClone(previousSelection), lastFilters, timeline: timeline.capture() }),
    restore: snapshot => { serial++; cacheKey = ""; overview = null; pendingOverview = null; history.splice(0, history.length, ...(snapshot?.history || [])); previousSelection = snapshot?.previousSelection || { filters: structuredClone(state.filters), quick: state.quick }; lastFilters = snapshot?.lastFilters || JSON.stringify(previousSelection); timeline.restore(snapshot?.timeline); },
    invalidateAnalysis: () => { serial++; cacheKey = ""; overview = null; pendingOverview = null; lastExploredKey = ""; timeline.invalidate(); },
    onFiltersChanged: () => { lastExploredKey = ""; if (["summary", "timeline", "case-timeline", "compare", "journeys"].includes(page)) showPage(page); },
    onView(which) {
      if (which === "workspace") return;
      home.hidden = true;
      markPage(which === "viz" || which === "trail" ? "explore" : which === "source" ? "sources" : which === "caso" && ["timeline", "vtimeline", "timeline-table"].includes(state.analysisView) ? "case-timeline" : "evidence");
    },
    onCountChanged: updateCounts,
    onAnalyticsStateChanged: updateCounts,
    onRefresh() {
      rememberSelection();
      lastExploredKey = sourceKey();
      updateCounts();
      if (page === "journeys") window.Journeys?.refresh();
    },
  };
  // Existing workspaces restore asynchronously; an empty launch remains immediately useful.
  showPage("summary");
})();
