/* Imagens e memória: answers the page's commands from fixtures/forensics.json,
   which the real backend generated (cargo test … forensics::session::fixtures). */
let fixture;
const load = async () => (fixture ||= await (await fetch("/__forensics-fixture__.json")).json());
const delay = ms => new Promise(r => setTimeout(r, ms));
let kind = "disk";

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
  const d = f.disk, m = f.memory;
  switch (cmd) {
    case "forensic_open":
      if (window.__mockForensicsCancel) return null;
      kind = args.kind === "memory" ? "memory" : "disk";
      return structuredClone(kind === "memory" ? m.overview : d.overview);
    case "forensic_close": return null;
    case "forensic_overview": return structuredClone(kind === "memory" ? m.overview : d.overview);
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
    case "forensic_find": {
      await slow(args, "Procurando");
      const q = args.query || {};
      if (q.deletedOnly && !q.text) return structuredClone(d.deleted);
      if (q.category === "artifacts" && !q.text) return structuredClone(d.hives);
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
    case "forensic_choose_output": return window.__mockForensicsNoOutput ? null : "E:\\Pericia\\caso-0142";
    case "forensic_extract": await slow(args, "Copiando"); return structuredClone(d.extract);
    case "forensic_triage": await slow(args, "Triagem", 900); return structuredClone(d.triage);
    case "forensic_collect": await slow(args, "Coletando todos os logs", 900); return { ...structuredClone(d.collect), triage: structuredClone(d.triage), ...(args.options?.carve ? {} : { scanned: 0, carved: 0 }) };
    case "forensic_carve": await slow(args, "Recuperando por assinatura", 600); return structuredClone(d.carve);
    case "forensic_registry": {
      const r = d.registry[args.key || ""];
      if (!r) return { ...structuredClone(d.registry[""]), path: args.key, subkeys: [], values: [], deleted: [] };
      return structuredClone(r);
    }
    case "forensic_hash": await slow(args, "Hashes"); return structuredClone(d.hash);
    case "forensic_verify": await slow(args, "Verificando", 600); return structuredClone(d.verify);
    case "forensic_memory": await slow(args, "Analisando a memória", 600); return structuredClone(m.view);
    case "forensic_memory_scan": await slow(args, "Indicadores", 600); return structuredClone(m.scan);
    case "forensic_memory_export": await slow(args, "Gerando eventos"); return structuredClone(m.export);
    case "forensic_read": return [];
  }
  throw `mock: comando não implementado: ${cmd}`;
}
