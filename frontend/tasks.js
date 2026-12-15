/* Work in progress, per menu and tab. Loading continues when the user navigates away; returning to a
   tab joins the same request. The status bar summarizes what is loading and lists it for cancelling. */
window.Tasks = (() => {
  "use strict";
  const base = api;
  // Commands that only read: identical requests in flight are shared and survive a selective cancel.
  const READS = new Set(["threat_catalog", "threat_scan", "threat_events", "journey_fields", "journey_index", "journey_events", "dataset_overview", "triage", "triage_evidence_event", "event_insights", "detection_rules", "timeline_lanes", "entity_summary", "ioc_sightings", "source_hashes", "timeline_range", "compare_periods", "list_sources", "source_summary", "source_snapshot", "query_page", "query_events", "explore_snapshot", "aggregate_events", "trail_events", "count_filtered", "tree_aggs", "stats_events", "event_detail", "profile_fields", "discover_patterns", "compute_series", "pivot", "list_channels", "list_formats", "list_derived_fields", "get_codes", "get_codes_path", "system_codes_count", "remote_list", "get_ts_config"]);
  // Bookkeeping calls never show as work.
  const QUIET = new Set(["validate_filters", "case_sync", "ui_zoom", "cancel_operation", "cancel_task", "engine_status", "cases_save", "cases_load", "mcp_status", "get_codes_path", "system_codes_count", "list_formats"]);
  QUIET.add("analysis_context_snapshot"); QUIET.add("exclusion_capabilities"); QUIET.add("exclusion_discard");
  const SCOPED = new Set(["exclusion_capabilities", "exclusion_preview", "exclusion_commit", "exclusion_list", "exclusion_archive_page", "exclusion_restore_batch", "exclusion_restore_selected", "engine_status", "engine_retry", "source_hashes", "triage_episode", "test_ts_config", "set_ts_config", "clear_events", "load_file", "load_files", "load_bundle", "load_event_log", "threat_scan", "threat_events", "journey_fields", "journey_index", "journey_events", "dataset_overview", "triage", "triage_evidence_event", "event_insights", "timeline_lanes", "grouped_timeline", "entity_summary", "ioc_sightings", "timeline_range", "compare_periods", "query_page", "query_events", "explore_snapshot", "aggregate_events", "trail_events", "count_filtered", "tree_aggs", "stats_events", "event_detail", "profile_fields", "discover_patterns", "compute_series", "pivot", "list_derived_fields", "save_derived_field", "delete_derived_field", "export_events"]);
  for (const command of ["exclusion_capabilities", "exclusion_preview", "exclusion_list", "exclusion_archive_page", "preview_field_transform", "grouped_timeline", "engine_status", "triage_episode", "test_ts_config"]) READS.add(command);
  READS.add("operational_report"); SCOPED.add("operational_report");
  READS.add("validate_filters"); SCOPED.add("validate_filters");
  const METADATA = new Set(["validate_filters", "exclusion_capabilities", "exclusion_list", "exclusion_archive_page", "exclusion_restore_batch", "exclusion_restore_selected", "list_derived_fields", "engine_status", "engine_retry", "test_ts_config", "set_ts_config"]);
  for (const command of ["list_sources", "source_summary"]) { SCOPED.add(command); METADATA.add(command); }
  for (const command of ["get_codes", "save_codes", "harvest_codes", "system_codes_count", "list_formats", "save_custom_format", "get_ts_config", "detection_rules", "threat_catalog", "detection_settings_save", "sigma_import", "sigma_clear", "threat_catalog_update"]) { SCOPED.add(command); METADATA.add(command); }
  SCOPED.add("exclusion_visibility"); READS.add("exclusion_visibility"); METADATA.add("exclusion_visibility"); QUIET.add("exclusion_visibility");
  for (const command of ["reference_inspect", "reference_list", "reference_import", "reference_remove", "reference_save_lookup"]) { SCOPED.add(command); METADATA.add(command); }
  READS.add("reference_inspect"); READS.add("reference_list");
  READS.add("analysis_field_text"); SCOPED.add("analysis_field_text");
  READS.add("java_trace_detail"); SCOPED.add("java_trace_detail");
  READS.add("investigation_narrative_review");SCOPED.add("investigation_narrative_review");
  READS.add("client_inventory"); SCOPED.add("client_inventory");
  READS.add("investigation_page"); SCOPED.add("investigation_page"); SCOPED.add("investigation_profile_train");
  SCOPED.add("investigation_learning");
  READS.add("investigation_proposal_evaluate"); SCOPED.add("investigation_proposal_evaluate"); SCOPED.add("investigation_proposal_accept");
  // Native evidence requests own their admission inside request; never inject
  // the currently selected Case over their captured store/member identity.
  for (const command of ["cases_load_view", "cases_save_view", "case_evidence_discard", "case_export_native", "case_recovery_status", "case_recovery_prepare_restart", "case_recovery_return_original"]) QUIET.add(command);
  const evidenceReads = ["case_evidence_source_receipt", "case_evidence_find_members", "case_evidence_open", "case_evidence_preview", "case_evidence_member_detail", "case_evidence_member_field_text", "case_evidence_member_java_trace", "case_evidence_timeline", "case_evidence_display_timeline", "case_evidence_display_members"];
  for (const command of evidenceReads) READS.add(command);
  const evidencePreparations = new Set(["case_evidence_prepare", "case_evidence_prepare_membership"]);
  const evidenceCommits = new Set(["case_import_native"]);
  // Past their commit point these finish even when cancelled: report what really happened.
  const committedWork = new Set(["split_run", "split_recover"]);
  const WHAT = { operational_report: "Indícios operacionais", exclusion_preview: "Prévia da exclusão", exclusion_commit: "Arquivando registros", exclusion_list: "Lotes excluídos", exclusion_archive_page: "Registros arquivados", exclusion_restore_batch: "Restaurando lote", exclusion_restore_selected: "Restaurando seleção", dataset_overview: "Visão geral", triage: "Comprometimentos", triage_evidence_event: "Evento da evidência", timeline_range: "Volume no tempo", timeline_lanes: "Faixas", query_page: "Registros", engine_retry: "Preparando índices", query_events: "Registros", explore_snapshot: "Registros e campos", tree_aggs: "Campos", aggregate_events: "Grupos", profile_fields: "Perfil dos campos", compute_series: "Gráficos", pivot: "Tabela dinâmica", discover_patterns: "Padrões", threat_scan: "Ameaças", threat_events: "Registros de ameaça", compare_periods: "Comparação de períodos", journey_index: "Possíveis trilhas", journey_events: "Registros da trilha", journey_fields: "Campos de ligação", entity_summary: "Entidades", ioc_sightings: "Indicadores nas fontes", source_hashes: "SHA-256 das fontes", stats_events: "Timeline", grouped_timeline: "Timeline por campo", preview_field_transform: "Prévia da transformação", count_filtered: "Contagem", trail_events: "Vizinhança do registro", load_file: "Abrindo logs", load_files: "Abrindo logs", load_bundle: "Abrindo logs", load_event_log: "Lendo o Event Log", remote_import: "Importação remota", remote_test: "Teste de conexão", export_events: "Exportação", export_investigation: "Exportação", import_investigation: "Importação da investigação", harvest_codes: "Catálogo do sistema", sigma_import: "Importação Sigma", expand_paths: "Lendo pastas", event_detail: "Detalhe do registro", list_sources: "Fontes", event_insights: "Detalhe do registro" };
  WHAT.client_inventory = "Clientes e navegadores";
  Object.assign(WHAT, { reference_inspect: "Inspecionando referência", reference_list: "Referências do Caso", reference_import: "Importando referência", reference_remove: "Removendo referência", reference_save_lookup: "Salvando campo por referência" });
  WHAT.analysis_field_text = "Valor exato do campo";
  WHAT.java_trace_detail = "Estrutura Java do registro";
  Object.assign(WHAT, { case_evidence_source_receipt: "Confirmando a seleção", case_evidence_open: "Abrindo evidências do Caso", case_evidence_preview: "Prévia das evidências", case_evidence_prepare: "Preservando a seleção", case_evidence_prepare_membership: "Preparando ocorrências", case_evidence_member_detail: "Evidência preservada", case_evidence_member_field_text: "Valor original do campo", case_evidence_member_java_trace: "Estrutura Java preservada", case_import_native: "Importando a investigação" });
  WHAT.case_recovery_return_original = "Preparando o retorno ao perfil original";
  WHAT.case_recovery_status = "Recuperações de Casos disponíveis";
  WHAT.case_recovery_prepare_restart = "Verificando e preparando a recuperação de Casos";
  WHAT.case_export_native = "Exportando a investigação preservada";
  WHAT.case_evidence_display_timeline = "Buscando na cronologia completa do Caso";
  WHAT.case_evidence_display_members = "Ocorrências preservadas da entrada da cronologia";
  WHAT.case_evidence_timeline = "Cronologia das evidências preservadas";
  WHAT.case_evidence_find_members = "Identificando ocorrências preservadas";
  const ZONES = { analysis: "Análise", case: "Caso", structure: "Estrutura" };
  const PAGES = { "log-split": "Separar logs", forensics: "Imagens e memória", summary: "Resumo", compromises: "Comprometimentos", evidence: "Evidências", sources: "Arquivos", connections: "Conexões", import: "Abrir logs", "case-timeline": "Linha do tempo", "case-trails": "Trilhas", journeys: "Possíveis trilhas" };
  const TABS = { table: "Registros", group: "Resumir", dashboard: "Descobrir", cube: "Cruzar dados" };
  Object.assign(PAGES, { "file-viewer": "Visualizar arquivos", extraction: "Extração e normalização", sql: "SQL", processes: "Processos" });
  const VISIBLE_AFTER = 300;
  const tasks = new Map(), inflight = new Map(), ids = new WeakMap();
  let serial = 0, arrays = 0, dialog = null, ticker = null;
  const named = new Set(["set_ts_config", "remote_import", "remote_test", "load_bundle", "journey_fields", "journey_index", "journey_events", "discover_patterns", "timeline_range", "query_page", "query_events", "explore_snapshot", "count_filtered", "stats_events", "tree_aggs", "aggregate_events", "compute_series", "pivot", "load_file", "load_files", "load_event_log", "engine_retry"]);
  const sourceMutations = new Set(["set_ts_config", "load_file", "load_files", "load_bundle", "load_event_log", "clear_events"]);
  named.add("triage");
  // Separar logs: cancellable, never shared; the pickers and listings are bookkeeping.
  for (const command of ["split_run", "split_preview", "split_recover"]) named.add(command);
  for (const command of ["split_choose_input", "split_choose_output", "split_inspect", "split_pending"]) QUIET.add(command);
  Object.assign(WHAT, { split_run: "Separando o log", split_preview: "Testando a separação", split_recover: "Retomando a separação" });
  // Imagens e memória: long readings are cancellable; pickers and browsing are bookkeeping.
  const forensicWork = { forensic_filesystem: "Lendo o sistema de arquivos", forensic_find: "Procurando na imagem", forensic_hash: "Calculando hashes", forensic_verify: "Verificando a integridade da imagem", forensic_extract: "Extraindo arquivos da imagem", forensic_triage: "Triagem da imagem", forensic_collect: "Coletando todos os logs da imagem", forensic_carve: "Recuperando dados por assinatura", forensic_memory: "Analisando a memória", forensic_memory_scan: "Procurando indicadores na memória", forensic_memory_export: "Gerando eventos da memória", forensic_inventory: "Identificando o conteúdo da imagem", forensic_extract_group: "Extraindo arquivos por tipo", forensic_open_inner: "Abrindo evidência de dentro da imagem" };
  for (const command of Object.keys(forensicWork)) named.add(command);
  for (const command of ["forensic_extract", "forensic_extract_group", "forensic_triage", "forensic_collect", "forensic_carve", "forensic_memory_export"]) committedWork.add(command);
  for (const command of ["forensic_open", "forensic_overview", "forensic_close", "forensic_list", "forensic_stat", "forensic_choose_output", "forensic_registry", "forensic_read"]) QUIET.add(command);
  Object.assign(WHAT, forensicWork);
  for (const command of ["investigation_page", "investigation_profile_train", "investigation_narrative_review"]) named.add(command);
  named.add("investigation_learning"); WHAT.investigation_learning = "Atualizando aprendizado local";
  for (const command of ["investigation_proposal_evaluate", "investigation_proposal_accept"]) named.add(command);
  Object.assign(WHAT, { investigation_proposal_evaluate: "Avaliando proposta e controles", investigation_proposal_accept: "Salvando regra revisada" });
  Object.assign(WHAT, { investigation_narrative_review:"Conferindo citações da síntese",investigation_page: "Investigação do comportamento", investigation_profile_train: "Congelando referência histórica" });
  SCOPED.add("triage_timeline"); READS.add("triage_timeline");
  named.add("clear_events"); named.add("grouped_timeline"); named.add("preview_field_transform"); for (const command of ["exclusion_visibility", "exclusion_preview", "exclusion_list", "exclusion_archive_page"]) named.add(command);
  const latest = new Map();
  SCOPED.add("field_index_status"); SCOPED.add("field_index_create"); SCOPED.add("field_index_remove");
  READS.add("field_index_status"); QUIET.add("field_index_status");
  named.add("field_index_create"); named.add("field_index_remove");
  WHAT.field_index_create = "Criando índice do campo"; WHAT.field_index_remove = "Removendo índice do campo";
  named.add("analysis_field_text"); named.add("event_detail"); named.add("java_trace_detail");
  for (const command of ["reference_inspect", "reference_list", "reference_import", "reference_remove", "reference_save_lookup"]) named.add(command);
  for (const command of [...evidenceReads, ...evidencePreparations, ...evidenceCommits]) named.add(command);
  const background = window.PerformanceTools.queue(1);
  SCOPED.add("local_analysis"); named.add("local_analysis"); WHAT.local_analysis = "Exploração local";

  // Where the work was asked from: the menu item, its tab and its area.
  function origin() {
    const page = document.body.dataset.page || "summary", zone = document.documentElement.dataset.zone || "analysis";
    const marks = [`.zone-switch [data-zone="${zone}"]`];
    let label, key;
    if (page === "explore") {
      const tab = state.activeDatasetTab || "table";
      marks.push('.nav-pages [data-page="explore"]', `#tabbtn-${tab}`);
      label = `Explorar · ${TABS[tab] || tab}`; key = `explore:${tab}`;
      if (tab === "dashboard" && window.Discovery?.mode) { const mode = window.Discovery.mode(); marks.push(`.discovery-mode[data-mode="${mode}"]`); label += ` · ${window.Discovery.modeLabel()}`; key += `:${mode}`; }
    } else if (["sql", "processes"].includes(page)) {
      marks.push('.nav-pages [data-page="explore"]', `#page-tabs [data-subpage="${page}"]`);
      label = `Explorar · ${PAGES[page]}`; key = `explore:${page}`;
    } else if (["timeline", "case-timeline", "case-trails", "journeys"].includes(page)) {
      const sub = page === "timeline" ? "case-timeline" : page;
      marks.push('.nav-pages [data-page="case-timeline"]', `#page-tabs [data-subpage="${sub}"]`);
      label = PAGES[sub]; key = `timeline:${sub}`;
    } else { marks.push(`.nav-pages [data-page="${page}"]`); label = PAGES[page] || page; key = page; }
    return { key: `${zone}:${key}`, label: zone === "analysis" ? label : `${label} (${ZONES[zone]})`, marks };
  }
  const signature = (cmd, args) => cmd + JSON.stringify(args, (k, v) => {
    if (Array.isArray(v) && v.length > 64) { if (!ids.has(v)) ids.set(v, ++arrays); return `#${ids.get(v)}:${v.length}`; }
    return v;
  });

  async function run(entry) {
    const execute = async () => {
      if (entry.cancelled) throw new Error("Operação cancelada.");
      if (entry.analysisOwner) {
        entry.analysisOwner = await window.AnalysisContexts.prepare(entry.analysisOwner, { metadata: METADATA.has(entry.cmd) || sourceMutations.has(entry.cmd) });
        if (entry.cancelled) throw new Error("Operação cancelada.");
        entry.args = { ...entry.args, analysisContext: entry.analysisOwner.identity, sourceGeneration: entry.analysisOwner.sourceGeneration };
      }
      entry.status = "running";
      return base(entry.cmd, entry.args, { ...entry.opts, silent: true,
        cancelled: () => entry.cancelled || !!entry.analysisOwner && !window.AnalysisContexts.isCurrent(entry.analysisOwner) });
    };
    return entry.opts.background ? background.add(execute, () => !entry.cancelled) : execute();
  }
  function start(cmd, args, opts, analysisOwner) {
    const from = origin(), id = ++serial, operationId = named.has(cmd) ? `ui-${Date.now()}-${id}` : null;
    const entry = { id, cmd, analysisOwner, args: operationId ? { ...args, operationId } : args, operationId, opts, read: READS.has(cmd), cancelled: false, owners: new Set(opts.latest ? [opts.latest] : []), keepAlive: !opts.latest, status: opts.background ? "queued" : "running", started: performance.now(), ...from };
    tasks.set(entry.id, entry);
    entry.promise = run(entry).then(async result => {
      // A prepared payload can finish just before Cancel reaches the native task.
      // Release that uncommitted token even when its result is rejected by the UI.
      if (entry.cmd === "exclusion_preview" && result?.previewToken && entry.analysisOwner && (entry.cancelled || !window.AnalysisContexts.isCurrent(entry.analysisOwner))) {
        void base("exclusion_discard", { previewToken: result.previewToken, analysisContext: entry.analysisOwner.identity, sourceGeneration: result.sourceGeneration }, { silent: true }).catch(() => {});
      }
      if (entry.cancelled && evidencePreparations.has(entry.cmd)) {
        const reference = entry.cmd === "case_evidence_prepare" ? result : result?.reference, store = entry.args.request?.expectedStore;
        if (reference?.kind === "pending_native_evidence" && store) void base("case_evidence_discard", {
          request: { store: { storeId: store.storeId, epoch: store.epoch }, reference }
        }, { silent: true }).catch(() => {});
      }
      if (entry.analysisOwner && window.AnalysisContexts.validSnapshot(result?.analysisContext)) await window.AnalysisContexts.receipt(result, entry.analysisOwner);
      if (entry.read && entry.analysisOwner) window.AnalysisContexts.assertOwner(entry.analysisOwner);
      // A successful source mutation already crossed the native commit boundary.
      // Cancellation may have arrived too late; retain the committed result so the
      // source intent guard can reconcile it instead of pretending it rolled back.
      if (entry.cancelled && !sourceMutations.has(entry.cmd) && !evidenceCommits.has(entry.cmd) && !committedWork.has(entry.cmd) && !window.AnalysisContexts?.validSnapshot(result?.analysisContext)) throw new Error("Operação cancelada.");
      return result;
    }, error => { if (!entry.cancelled && !opts.silent) toast(String(error), "err"); throw error; })
      .finally(() => { tasks.delete(entry.id); schedule(); if (inflight.get(entry.key2) === entry) inflight.delete(entry.key2); for (const [key, owner] of latest) if (owner === entry) latest.delete(key); });
    if (opts.latest) latest.set(opts.latest, entry);
    if (operationId && opts.latest && typeof CustomEvent === "function") document.dispatchEvent?.(new CustomEvent("task-state-change", {
      detail: { operationId, state: entry.status, latestKey: opts.latest, started: true },
    }));
    setTimeout(schedule, VISIBLE_AFTER + 10);
    return entry;
  }
  api = function(cmd, args = {}, opts = {}) {
    if (QUIET.has(cmd) && !SCOPED.has(cmd)) return base(cmd, args, opts);
    // Dataset identity belongs to the signature; identical arguments on a replacement source are different work.
    const analysisOwner = SCOPED.has(cmd) ? opts.analysisOwner || window.AnalysisContexts?.capture() : null;
    const context = JSON.stringify([state.datasetRevision, state.currentArtifact?.id, state.currentArtifact?.loadedAt, state.cases?.active, state.derivedFields, analysisOwner]);
    const key = READS.has(cmd) ? context + signature(cmd, args) : null, shared = key && inflight.get(key);
    if (shared && !shared.cancelled) { if (opts.latest) { if (latest.get(opts.latest) !== shared) cancelLatest(opts.latest); latest.set(opts.latest, shared); shared.owners.add(opts.latest); } else shared.keepAlive = true; return shared.promise; }
    if (opts.latest) cancelLatest(opts.latest);
    const entry = start(cmd, args, opts, analysisOwner); entry.key2 = key;
    if (entry.read) inflight.set(key, entry);
    return entry.promise;
  };

  const visible = () => [...tasks.values()].filter(t => !QUIET.has(t.cmd) && performance.now() - t.started >= VISIBLE_AFTER);
  function groups() {
    const map = new Map();
    for (const t of visible()) { const g = map.get(t.key) || map.set(t.key, { key: t.key, label: t.label, marks: t.marks, tasks: [] }).get(t.key); g.tasks.push(t); }
    return [...map.values()];
  }
  function summary(list) {
    const names = list.map(g => g.label);
    if (names.length === 1) return `Carregando ${names[0]}`;
    if (names.length === 2) return `Carregando ${names[0]} e ${names[1]}`;
    return `Carregando ${names[0]}, ${names[1]} e mais ${names.length - 2}`;
  }
  let pending = false;
  function schedule() { if (pending) return; pending = true; requestAnimationFrame(() => { pending = false; render(); }); }
  function render() {
    const list = groups();
    const marked = new Set(list.flatMap(g => g.marks.flatMap(selector => [...document.querySelectorAll(selector)])));
    // One compact spinner per busy control; preserve any pre-existing busy state.
    document.querySelectorAll('[data-loading="task"]').forEach(node => { if (!marked.has(node)) { node.removeAttribute("data-loading"); if(node.__taskBusyBefore == null)node.removeAttribute("aria-busy");else node.setAttribute("aria-busy",node.__taskBusyBefore); delete node.__taskBusyBefore; node.querySelector(":scope > .li-loader")?.remove(); } });
    marked.forEach(node => { if(node.dataset.loading!=="task")node.__taskBusyBefore=node.getAttribute("aria-busy"); node.setAttribute("aria-busy","true"); node.setAttribute("data-loading", "task"); if (!node.querySelector(":scope > .li-loader")) node.append(loader()); });
    const bar = $("#workbar"), button = $("#workbar-tasks");
    bar.classList.toggle("has-tasks", list.length > 0);
    if (list.length) { button.querySelector("span").textContent = summary(list); button.title = "Ver e cancelar o que está carregando"; }
    const selectedId = state.loadOverlay
      ? latest.get(state.loadOverlayProgressKey || "source-load")?.operationId
      : state.progressOperationId;
    const selected = selectedId ? [...tasks.values()].find(t => t.operationId === selectedId) : null;
    if (state.progressOperationId && !selected && !state.loadOverlay) {
      state.progressOperationId = null;
      setWorkbar(tasks.size ? "Tarefas em andamento" : "Nenhuma tarefa em andamento", "", null, false);
    }
    if (selected) {
      const timing = `${detail(selected)} · ${elapsed(selected)} decorridos`;
      $("#workbar-detail").textContent = timing;
      if (state.loadOverlay) window.LoadProgress?.tick();
    }
    if (dialog) drawDialog();
    // Menus and tabs are redrawn by their pages; marks are refreshed while work goes on.
    clearInterval(ticker); ticker = list.length || tasks.size ? setInterval(schedule, 500) : null;
  }

  function cancel(entry) {
    if (!entry || entry.cancelled) return;
    entry.cancelled = true; entry.status = "cancelling";
    // Notify presentation observers of this exact operation immediately. Native
    // settlement still owns completion; no cancelled receipt may restart motion.
    if (typeof CustomEvent === "function") document.dispatchEvent?.(new CustomEvent("task-state-change", {
      detail: { operationId: entry.operationId, state: "cancelling" },
    }));
    if (inflight.get(entry.key2) === entry) inflight.delete(entry.key2);
    // Never cancel unrelated engine work. Keep the row until the invocation settles.
    if (entry.operationId) base("cancel_task", { operationId: entry.operationId }, { silent: true }).catch(error => { entry.cancelError = String(error); schedule(); });
    schedule();
  }
  function cancelLatest(key) { const entry = latest.get(key); latest.delete(key); if (!entry) return; entry.owners.delete(key); if (!entry.keepAlive && !entry.owners.size) cancel(entry); }
  function cancelStaleAnalysis() {
    for (const entry of tasks.values()) if (entry.read && entry.analysisOwner?.identity && !window.AnalysisContexts.isCurrent(entry.analysisOwner)) cancel(entry);
  }
  function cancelAll() { for (const task of tasks.values()) cancel(task); inflight.clear(); latest.clear(); schedule(); }
  function progress(payload) {
    if (!payload?.operationId) return null;
    const entry = [...tasks.values()].find(t => t.operationId === payload.operationId);
    if (!entry || entry.cancelled || entry.analysisOwner && window.AnalysisContexts && !window.AnalysisContexts.isCurrent(entry.analysisOwner)) return null;
    if (payload.triage) {
      const next = window.CompromiseProgress?.merge(entry.triage, payload.triage);
      if (next === entry.triage) return entry;
      entry.triage = next;
    }
    entry.progress = payload;
    entry.estimate = window.PerformanceTools.estimate(entry.estimate, payload);
    if (typeof CustomEvent === "function") document.dispatchEvent?.(new CustomEvent("task-progress", { detail: { operationId: entry.operationId } }));
    schedule(); return entry;
  }
  function detail(t) {
    const p = t.progress, estimate = t.estimate;
    if (t.cancelError) return `Falha ao cancelar: ${t.cancelError}`;
    if (t.cancelled) return "Cancelando · aguardando confirmação";
    if (t.status === "queued") return "Na fila";
    if (!p) return "Em execução";
    const items = [p.phase || "Em execução"];
    if (p.total > 0) items.push(`${fmtNum(p.completed)} / ${fmtNum(p.total)} ${p.unit || "itens"}`);
    else if (p.completed > 0) items.push(`${fmtNum(p.completed)} ${p.unit || "itens"}`);
    const phaseSeconds = window.PerformanceTools.phaseSeconds(p, estimate);
    if (phaseSeconds != null) items.push(`${window.PerformanceTools.duration(phaseSeconds)} nesta etapa`);
    if (p.unit === "candidatos" && Number.isFinite(p.selected)) items.push(`${fmtNum(p.selected)} selecionados`);
    const fresh = estimate && performance.now() - estimate.updated <= 10000;
    if (fresh && estimate.rate > 0) items.push(`${fmtNum(Math.round(estimate.rate))} ${p.unit || "itens"}/s`);
    if (fresh && estimate.eta != null) items.push(`≈ ${window.PerformanceTools.duration(estimate.eta)} nesta etapa`);
    if (p.resumedRows > 0) items.push(`${fmtNum(p.resumedRows)} retomados`);
    if (p.checkpointRows > 0) items.push(`${fmtNum(p.checkpointRows)} salvos`);
    if (p.error) items.push(p.error);
    if (estimate && performance.now() - estimate.updated > 10000) items.push("Aguardando atualização de progresso");
    return items.join(" · ");
  }

  function loader() { const node = document.createElement("span"); node.className = "li-loader"; node.setAttribute("aria-hidden", "true"); return node; }
  const elapsed = t => { const s = Math.round((performance.now() - t.started) / 1000); return s < 60 ? `${s} s` : `${Math.floor(s / 60)} min ${s % 60} s`; };
  const dialogViews = new Map(), dialogGroups = new Map();
  function destroyDialogViews() { for (const view of dialogViews.values()) { view.visual?.destroy(); view.checks?.destroy(); } dialogViews.clear(); dialogGroups.clear(); }
  function updateDialogTask(t) {
    const view = dialogViews.get(t.id); if (!view) return;
    const receipt = window.WaitingProgress?.snapshot(t.progress, { operationId: t.operationId || `task-${t.id}`, elapsedMs: performance.now() - t.started,
      estimateMs: t.estimate && performance.now() - t.estimate.updated <= 10000 && t.estimate.eta != null ? t.estimate.eta * 1000 : undefined }) || {};
    view.visual?.update({ ...receipt, operationId: t.operationId || `task-${t.id}`, phaseId: receipt.phaseId || `command:${t.cmd}`, state: t.cancelled ? "cancelling" : t.status === "queued" ? "queued" : receipt.state || "running", label: receipt.label || WHAT[t.cmd] || "Em execução" });
    view.checks?.update(t);
  }
  function drawDialog() {
    const list = groups(), body = dialog.querySelector(".tasks-list");
    const live = new Set(list.flatMap(group => group.tasks.map(t => t.id))), liveGroups = new Set(list.map(group => group.key));
    for (const [id, view] of dialogViews) if (!live.has(id)) { view.visual?.destroy(); view.checks?.destroy(); view.row.remove(); dialogViews.delete(id); }
    for (const [key, group] of dialogGroups) if (!liveGroups.has(key)) { group.remove(); dialogGroups.delete(key); }
    body.querySelector('.quiet-empty')?.remove();
    if (!list.length) { const empty = el("p", "quiet-empty"); empty.textContent = "Nada carregando agora."; body.append(empty); }
    for (const [groupIndex, g] of list.entries()) {
      let group = dialogGroups.get(g.key);
      if (!group) { group = el("div", "task-group"); const origin = el("div", "task-origin"); origin.textContent = g.label; group.append(origin); dialogGroups.set(g.key, group); }
      if (body.children[groupIndex] !== group) body.insertBefore(group, body.children[groupIndex] || null);
      for (const [rowIndex, t] of g.tasks.entries()) {
        let view = dialogViews.get(t.id);
        if (!view) {
          const row = el("div", "task-row");
          row.innerHTML = `<div class="task-visual"></div><span class="task-description">${esc(WHAT[t.cmd] || t.cmd)}<small data-status style="display:block;max-width:36rem"></small></span><small data-elapsed></small>${t.operationId ? `<button type="button" class="btn ghost small" data-cancel="${t.id}">Cancelar</button>` : ""}${t.cmd === "triage" && !t.args.cacheOnly ? '<div class="task-checks"></div>' : ""}`;
          group.append(row);
          const checkHost = row.querySelector('.task-checks');
          view = { row, visual: window.WaitingVisuals?.mount(row.querySelector('.task-visual'), {}, { text: false }), checks: checkHost ? window.CompromiseProgress?.mount(checkHost) : null };
          dialogViews.set(t.id, view);
          const cancelButton = row.querySelector('[data-cancel]'); if (cancelButton) cancelButton.onclick = () => cancel(tasks.get(t.id));
        }
        if (group.children[rowIndex + 1] !== view.row) group.insertBefore(view.row, group.children[rowIndex + 1] || null);
        view.row.querySelector('[data-elapsed]').textContent = elapsed(t);
        view.row.querySelector('[data-status]').textContent = detail(t);
        const cancelButton = view.row.querySelector('[data-cancel]'); if (cancelButton) cancelButton.disabled = t.cancelled;
        updateDialogTask(t);
      }
    }
    dialog.querySelector("[data-cancel-all]").hidden = !list.length;
  }
  function openDialog() {
    if (dialog) return;
    dialog = el("div", "modal-overlay tasks-overlay");
    dialog.innerHTML = `<section class="modal tasks-modal" role="dialog" aria-modal="true" aria-labelledby="tasks-title"><div class="modal-head"><h3 id="tasks-title">Em andamento</h3><button class="icon-btn" type="button" data-close aria-label="Fechar"><i class="fas fa-xmark"></i></button></div><div class="modal-body"><p class="muted small">Trocar de menu ou aba não interrompe o carregamento.</p><div class="tasks-list"></div><div class="modal-actions"><button type="button" class="btn ghost" data-cancel-all>Cancelar tudo</button></div></div></section>`;
    const opener = document.activeElement;
    const close = () => { destroyDialogViews(); dialog?.remove(); dialog = null; if (opener?.isConnected) opener.focus(); };
    dialog.onclick = e => { if (e.target === dialog) close(); };
    dialog.querySelector("[data-close]").onclick = close;
    dialog.querySelector("[data-cancel-all]").onclick = () => { cancelAll(); base("cancel_operation", {}, { silent: true }).catch(() => {}); };
    dialog.addEventListener("keydown", e => {
      if (e.key === "Escape") { e.stopPropagation(); close(); }
      if (e.key === "Tab") {
        const controls = [...dialog.querySelectorAll('button:not(:disabled), select, summary')].filter(node => node.getClientRects().length);
        const first = controls[0], last = controls.at(-1);
        if (e.shiftKey && document.activeElement === first) { e.preventDefault(); last?.focus(); }
        else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first?.focus(); }
      }
    });
    document.body.append(dialog); drawDialog(); dialog.querySelector("[data-close]").focus();
  }

  const button = el("button", "workbar-tasks"); button.id = "workbar-tasks"; button.type = "button";
  button.innerHTML = '<i class="li-pulse" aria-hidden="true"></i><span></span>';
  button.onclick = openDialog;
  $("#workbar-label").before(button);
  return { cancelAll, cancelStaleAnalysis, cancelLatest, cancelOperation: id => cancel([...tasks.values()].find(t => t.operationId === id)), progress, detail, entryFor: key => latest.get(key) || null, operationFor: key => latest.get(key)?.operationId || null, pendingSources: () => [...tasks.values()].some(task => sourceMutations.has(task.cmd)), pending: () => tasks.size, open: openDialog, running: () => visible().length, groups };
})();
