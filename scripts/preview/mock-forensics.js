/* Imagens e memória: answers the page's commands from fixtures/forensics.json,
   which the real backend generated (cargo test … forensics::session::fixtures). */
let fixture;
const load = async () => (fixture ||= await (await fetch("/__forensics-fixture__.json")).json());
const delay = ms => new Promise(r => setTimeout(r, ms));
let kind = "disk", output = null;
// Evidence opened from inside other evidence: the kinds below the open one.
const stack = [];
const current = f => kind === "logical" ? f.logical : f.disk;

function progress(args, phase, completed, total) {
  if (!args.operationId) return;
  window.__mockEmitProgress?.({ operationId: args.operationId, phaseId: "work", operation: "forense", phase, completed, total, unit: "MB", cancellable: true });
}

async function slow(args, label, ms = 300) {
  for (let i = 1; i <= 3; i++) {
    progress(args, label, i, 3);
    await delay(ms / 3);
  }
}

const wildcard = text => new RegExp("^" + text.split("*").map(p => p.replace(/[.+?^${}()|[\]\\]/g, "\\$&")).join(".*") + "$", "i");

export async function invoke(cmd, args = {}) {
  const f = await load();
  const m = f.memory, d = current(f);
  const overview = () => structuredClone(kind === "memory" ? m.overview : current(f).overview);
  switch (cmd) {
    case "forensic_open":
      if (window.__mockForensicsCancel) return null;
      stack.length = 0; output = null;
      kind = args.kind === "memory" ? "memory" : window.__mockForensicsLogical ? "logical" : "disk";
      return overview();
    case "forensic_open_inner":
      await slow(args, "Abrindo");
      stack.push(kind); kind = "memory";
      return { ...structuredClone(f.logical.innerMemory), output };
    case "forensic_close": if (stack.length) kind = stack.pop(); return null;
    case "forensic_overview": return overview();
    case "forensic_filesystem": await slow(args, "Lendo a MFT"); return d.fs[String(args.volume)];
    case "forensic_list": {
      const l = d.lists[args.dir ?? "root"];
      if (!l) throw "Pasta não encontrada na imagem.";
      return structuredClone(l);
    }
    case "forensic_stat": {
      const s = d.stats[args.id];
      if (!s) throw "Item não encontrado.";
      return structuredClone(s);
    }
    case "forensic_inventory": await slow(args, "Identificando o conteúdo"); return structuredClone(f.logical.inventory);
    case "forensic_extract_group": await slow(args, "Extraindo"); return structuredClone(f.logical.extractGroup);
    case "forensic_find": {
      await slow(args, "Procurando");
      const q = args.query || {};
      if (q.deletedOnly && !q.text && d.deleted) return structuredClone(d.deleted);
      if (q.category === "artifacts" && !q.text && d.hives) return structuredClone(d.hives);
      const text = (q.text || "").trim();
      const re = text.includes("*") ? wildcard(text) : null;
      const pool = Object.values(d.stats).map(s => s.entry && { ...s.entry, path: s.path });
      const seen = new Set(), entries = [];
      for (const e of pool) {
        if (!e || seen.has(e.id)) continue;
        seen.add(e.id);
        if (q.deletedOnly && !e.deleted) continue;
        if (text && !(re ? re.test(e.name) : e.name.toLowerCase().includes(text.toLowerCase()))) continue;
        entries.push(e);
      }
      return { entries, total: entries.length, truncated: false, byRecovery: [] };
    }
    case "forensic_choose_output": return window.__mockForensicsNoOutput ? null : (output = "E:\\Pericia\\caso-0142");
    case "forensic_extract": await slow(args, "Copiando"); return structuredClone(f.disk.extract);
    case "forensic_triage": await slow(args, "Triagem", 900); return structuredClone(f.disk.triage);
    case "forensic_collect": await slow(args, "Coletando todos os logs", 900); return { ...structuredClone(f.disk.collect), triage: structuredClone(f.disk.triage), ...(args.options?.carve ? {} : { scanned: 0, carved: 0 }) };
    case "forensic_carve": await slow(args, "Recuperando por assinatura", 600); return structuredClone(f.disk.carve);
    case "forensic_registry": {
      const r = f.disk.registry[args.key || ""];
      if (!r) return { ...structuredClone(f.disk.registry[""]), path: args.key, subkeys: [], values: [], deleted: [] };
      return structuredClone(r);
    }
    case "forensic_hash": await slow(args, "Hashes"); return structuredClone(f.disk.hash);
    case "forensic_verify": await slow(args, "Verificando", 600); return structuredClone(kind === "memory" ? f.disk.verify : d.verify);
    case "forensic_memory": await slow(args, "Analisando a memória", 600); return structuredClone(m.view);
    case "forensic_memory_scan": await slow(args, "Indicadores", 600); return structuredClone(m.scan);
    case "forensic_memory_export": await slow(args, "Gerando eventos"); return structuredClone(m.export);
    case "forensic_read": return [];
  }
  throw `mock: comando não implementado: ${cmd}`;
}
