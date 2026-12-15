/* Imagens e memória: the page against responses the real backend produced
   (fixtures/forensics.json, from `cargo test … forensics::session::fixtures::ui_fixtures`). */
import assert from "node:assert/strict";
import { mkdirSync } from "node:fs";
import { launchBrowser } from "./browser.mjs";

const browser = await launchBrowser(),
  page = await browser.newPage({ viewport: { width: 1440, height: 900 }, reducedMotion: "reduce" });
const errors = [];
page.on("pageerror", (e) => errors.push(e.message));
mkdirSync("output/playwright", { recursive: true });
const main = page.locator("#workspace-home");
const tab = (id) => page.click(`[data-tab="${id}"]`);

try {
  await page.goto(process.argv[2] || "http://127.0.0.1:4173");
  await page.waitForFunction(() => window.WorkspaceContext?.ready && state.loaded && !state.loadOverlay);
  await page.click('.zone-switch [data-zone="structure"]');
  await page.click('[data-page="forensics"]');
  await main.getByRole("button", { name: /imagem de disco/ }).click();
  await main.getByText("131 itens").waitFor();
  assert.match(await main.innerText(), /68 apagados/);

  // Nothing is written before a working folder exists.
  assert.equal(await main.getByRole("button", { name: "Executar triagem" }).isDisabled(), true);
  await main.getByRole("button", { name: /Escolher pasta/ }).click();
  await main.getByText("E:\\Pericia\\caso-0142").waitFor();

  await main.getByRole("button", { name: "Executar triagem" }).click();

  // The triage lands on its conclusions: incident window, anti-forensic signals,
  // stories joined by file/account/address and the disk state of cited paths.
  await main.getByRole("heading", { name: "Janela provável do incidente" }).waitFor();
  const conclusions = await main.innerText();
  for (const text of ["Registros faltando na numeração de Application.evtx", "Security.evtx não está em uso", "arquivos apagados em 10 minutos", "Datas possivelmente alteradas", "baixado de 198.51.100.7", "apagado do disco depois de usado (ainda recuperável)", "datas do arquivo possivelmente alteradas", "Na Lixeira", "planilha-salarios.xlsx"]) assert.ok(conclusions.includes(text), text);
  const mimi = page.locator(".fx-story", { hasText: "mimi.exe" }).first();
  assert.match(await mimi.innerText(), /Atenção alta/);
  assert.match(await mimi.locator(".fx-conf small").innerText(), /^[4-9] fonte/);
  await mimi.getByRole("button", { name: "Recuperar" }).click();
  await page.getByText(/arquivo\(s\) extraídos/).first().waitFor();
  // Low-attention stories stay out until asked for.
  const relevant = await page.locator(".fx-story").count();
  await page.selectOption('[data-insights="show"]', "all");
  assert.ok(await page.locator(".fx-story").count() >= relevant);
  await page.locator(".fx-story", { hasText: "svc.exe" }).first().getByRole("button", { name: "Abrir no disco" }).click();
  await page.locator(".fx-detail h3", { hasText: "svc.exe" }).waitFor();
  assert.match(await page.locator(".fx-detail").innerText(), /Datas possivelmente alteradas/);

  await tab("overview");
  await main.getByRole("heading", { name: "Itens que merecem atenção" }).waitFor();
  const triage = await main.innerText();
  for (const text of ["Nome do computador: ESTACAO-07", "Serviço AtualizadorSvc", "Depurador forçado para sethc.exe", "Exclusão do Microsoft Defender", "Atalho para", "Tarefa agendada"]) assert.ok(triage.includes(text), text);
  assert.match(triage, /Último desligamento registrado · \d{2}\/\d{2}\/\d{4}/);
  await main.getByText(/arquivo\(s\) prontos para a Análise/).waitFor();

  // Files: rows stay aligned (one table row per entry) and the detail opens.
  await tab("files");
  await page.click('[data-act="root"]');
  await page.locator('tr[data-entry]', { hasText: "Temp" }).first().dblclick();
  const row = page.locator('tr[data-entry]', { hasText: "Security-antigo.evtx" });
  await row.click();
  assert.equal(await row.locator("td").count(), 7);
  await page.locator(".fx-detail h3", { hasText: "Security-antigo.evtx" }).waitFor();
  assert.match(await page.locator(".fx-detail").innerText(), /Log de eventos do Windows/);

  // Deleted and registry load on first visit.
  await tab("deleted");
  await main.getByText("68 apagados").waitFor();
  await tab("registry");
  await main.getByRole("button", { name: "Abrir", exact: true }).first().click();
  await main.getByText(/Colmeia “SYSTEM” gravada pela última vez/).waitFor();
  for (const key of ["ControlSet001", "Services", "AtualizadorSvc"]) await page.locator("tr.fx-click", { hasText: key }).first().click();
  await main.getByText("C:\\Users\\Public\\svc.exe -k netsvcs").waitFor();

  await tab("carve");
  await main.getByRole("button", { name: "Procurar" }).click();
  await main.getByText("arquivos gravados").waitFor();

  // One click collects everything and opens it in the Análise; the incident
  // window then narrows the Análise to its period.
  await tab("overview");
  await main.getByRole("button", { name: "Coletar tudo" }).click();
  // Long work has progress and can be cancelled (it gets an operation id).
  await page.locator("#fx-progress", { hasText: /de 3 MB/ }).waitFor();
  await page.locator("#fx-progress button", { hasText: "Cancelar" }).waitFor();
  await page.waitForFunction(() => window.Workspace?.page?.() === "summary");
  await page.click('.zone-switch [data-zone="structure"]');
  await page.click('[data-page="forensics"]');
  await tab("insights");
  const loads = await page.evaluate(() => ({ ...window.__mockCommandCalls }));
  await main.getByRole("button", { name: "Levar para a Análise neste período" }).click();
  await page.waitForFunction(() => state.filters.some(f => f.column === "timestamp" && f.op === "between"));
  const range = await page.evaluate(() => state.filters.find(f => f.column === "timestamp"));
  assert.equal(Number(range.value), Date.parse("2025-11-30T20:00:00Z") - 3600000);
  // The files already in the Análise are not loaded (merged) a second time.
  const after = await page.evaluate(() => ({ ...window.__mockCommandCalls }));
  for (const cmd of ["load_file", "load_files"]) assert.equal(after[cmd] || 0, loads[cmd] || 0, cmd);
  await page.click('.zone-switch [data-zone="structure"]');
  await page.click('[data-page="forensics"]');

  // Memory: processes found without symbols, the terminated one included.
  await main.getByRole("button", { name: "Fechar" }).click();
  await main.getByRole("button", { name: /cópia da memória/ }).click();
  await main.getByRole("heading", { name: "Processos que merecem atenção" }).waitFor();
  await tab("processes");
  await page.locator("tr[data-pid]", { hasText: "evil.exe" }).waitFor();
  await page.locator("tr[data-pid]", { hasText: "powershell.exe" }).first().click();
  const detail = await main.innerText();
  assert.match(detail, /whoami/);
  assert.match(detail, /EPROCESS \(físico\)/);

  // Logical image (AD1): what it holds by kind, what deserves attention, and the
  // evidence inside it opened in place (here a memory copy), then back.
  await page.evaluate(() => { window.__mockForensicsLogical = true; });
  await main.getByRole("button", { name: "Fechar" }).click();
  await main.getByRole("button", { name: /imagem de disco/ }).click();
  await main.getByRole("heading", { name: /O que há nesta coleta/ }).waitFor();
  const content = await main.innerText();
  for (const text of ["Memória", "Logs", "Executáveis e bibliotecas", "Evidências dentro desta", "Merecem atenção", "Help.hta", "foto.jpg", "Possível nota de resgate"]) assert.ok(content.includes(text), text);
  assert.equal(await page.locator('[data-tab="deleted"]').count(), 0);
  assert.equal(await page.locator('[data-tab="carve"]').count(), 0);
  await page.locator(".fx-group", { hasText: "Executáveis e bibliotecas" }).getByRole("button", { name: "Ver", exact: true }).click();
  await page.locator(".fx-group-list tr", { hasText: "libwasys.sys" }).waitFor();
  await page.locator(".fx-group").filter({ has: page.locator("header strong", { hasText: /^Logs$/ }) }).getByRole("button", { name: "Extrair todos" }).click();
  await page.getByText(/arquivo\(s\) extraídos/).first().waitFor();

  await tab("files");
  await page.locator("tr[data-entry]", { hasText: "caso" }).first().click();
  const photo = page.locator("tr[data-entry]", { hasText: "foto.jpg" });
  await photo.waitFor();
  assert.equal(await photo.locator("td").count(), 6);
  assert.match(await photo.innerText(), /Executável do Windows/);
  await photo.click();
  await page.locator(".fx-detail .fx-alert").waitFor();
  assert.match(await page.locator(".fx-detail").innerText(), /MD5 gravado/);

  await tab("content");
  await page.locator("tr", { hasText: "memoria.mem" }).first().getByRole("button", { name: "Abrir aqui" }).click();
  await main.getByRole("heading", { name: "Processos que merecem atenção" }).waitFor();
  assert.match(await page.locator(".fx-chain").innerText(), /externo\.ad1/);
  await main.getByRole("button", { name: "Voltar" }).click();
  await main.getByRole("heading", { name: /O que há nesta coleta/ }).waitFor();
  await main.getByRole("button", { name: "Verificar integridade" }).click();
  await main.getByText(/arquivos conferem com o MD5\/SHA-1 gravado na aquisição/).waitFor();

  await page.screenshot({ path: "output/playwright/forensics.png" });
  assert.deepEqual(errors, []);
  console.log("forensics: ok");
} finally {
  await browser.close();
}
