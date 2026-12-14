//! Scoped correlations. Never manufacture an origin or a link from a missing key.
use super::*;
use crate::entities::Role;
use rusqlite::Statement;

fn field(ev: &Event, names: &[&str]) -> String {
    names
        .iter()
        .find_map(|key| {
            let value = ev.col_ref(key)?;
            let v = value.trim();
            (!matches!(v, "" | "-" | "--" | "null" | "N/A" | "n/a") && v.len() <= 256)
                .then(|| v.to_owned())
        })
        .unwrap_or_default()
}

pub(super) fn prepare(db: &Connection) -> Result<Statement<'_>, String> {
    db.execute_batch(
        "CREATE TEMP TABLE evidence(
       i INTEGER PRIMARY KEY, phase TEXT,actor TEXT,ip TEXT,device TEXT,
       sid TEXT,boot TEXT,target TEXT,channel TEXT,rec INTEGER,errors INTEGER,
       volume TEXT,obj TEXT,seq INTEGER,size INTEGER,name TEXT);",
    )
    .map_err(failure)?;
    db.prepare("INSERT INTO evidence VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)")
        .map_err(failure)
}

pub(super) fn observe(
    stmt: &mut Statement<'_>,
    i: usize,
    ev: &Event,
    outcome: (Option<&str>, Option<&str>),
) -> Result<(), String> {
    let (action, result) = outcome;
    let phase = match (action, result) {
        (Some("logon" | "auth_success"), Some("success")) => "open",
        (Some("logon"), Some("failure" | "blocked")) => "reject",
        (Some("credential_validation"), Some("success")) => "verified",
        (Some("credential_validation"), Some("failure")) => "invalid",
        (Some("privileged_logon"), _) => "rights",
        (Some("logoff"), _) => "end",
        (Some("logon_explicit"), _) => "explicit",
        (Some("account_lockout"), _) => "locked",
        (Some("service_install"), _) => "install",
        (Some("log_clear"), _) => "clear",
        (Some("file_delete"), _) => "delete",
        _ if ev.code == "INVENTORY" && ev.source == "Inventário" => "inventory",
        _ => match ev.code.as_str() {
            "7031" | "7034" if ev.source.eq_ignore_ascii_case("Service Control Manager") => "stop",
            "USN_OLD" if ev.source == "NTFS USN" => "old",
            "USN_NEW" if ev.source == "NTFS USN" => "new",
            "WER" if ev.source == "Windows Error Reporting" => "crash",
            "PREFETCH" if ev.source == "Prefetch" => "run",
            _ => "",
        },
    };
    let rec = field(ev, &["EventRecordID", "winlog.record_id"])
        .parse::<i64>()
        .ok()
        .filter(|v| *v > 0);
    let errors = field(ev, &["log.read.errors"]).parse::<u32>().unwrap_or(0);
    let partial = field(ev, &["log.read.truncated"]) == "true";
    if phase.is_empty() && rec.is_none() && errors == 0 && !partial {
        return Ok(());
    }
    let channel = field(ev, &["channel", "winlog.channel"]);
    let read = if partial { -1i64 } else { i64::from(errors) };
    if phase.is_empty() {
        // Only continuity reads these rows: skip the role lookups.
        stmt.execute(params![i, phase, "", "", "", "", "", "", channel, rec, read, "", "", None::<i64>, None::<i64>, ""])
            .map_err(failure)?;
        return Ok(());
    }
    let mut actor = if phase == "rights" {
        field(
            ev,
            &[
                "SubjectUserName",
                "winlog.event_data.SubjectUserName",
                "user.name",
            ],
        )
    } else {
        field(
            ev,
            &[
                "TargetUserName",
                "winlog.event_data.TargetUserName",
                "user.name",
                "user",
                "account",
            ],
        )
    };
    let mut sid = String::new();
    if matches!(phase, "open" | "rights" | "end" | "explicit") {
        sid = if phase == "rights" || phase == "explicit" {
            field(
                ev,
                &[
                    "SubjectLogonId",
                    "winlog.event_data.SubjectLogonId",
                    "session.id",
                ],
            )
        } else {
            field(
                ev,
                &[
                    "TargetLogonId",
                    "winlog.event_data.TargetLogonId",
                    "session.id",
                ],
            )
        };
        if sid.starts_with("0x") || sid.starts_with("0X") {
            sid = u64::from_str_radix(&sid[2..], 16)
                .map(|v| v.to_string())
                .unwrap_or_default();
        }
        if sid == "0" {
            sid.clear()
        }
    }
    let auth = matches!(phase, "reject" | "open" | "invalid" | "verified");
    if auth && actor.is_empty() {
        actor = entities::value(ev, Role::User)
            .unwrap_or_default()
            .into_owned();
    }
    let ip = if auth {
        entities::value(ev, Role::SrcIp)
            .unwrap_or_default()
            .into_owned()
    } else {
        String::new()
    };
    let station = field(
        ev,
        &[
            "WorkstationName",
            "Workstation",
            "winlog.event_data.WorkstationName",
            "source.device.name",
        ],
    );
    let target = field(
        ev,
        &[
            "TargetServerName",
            "destination.domain",
            "ServiceName",
            "param1",
            "AppName",
            "process.name",
        ],
    );
    let boot = field(ev, &["host.boot.id", "boot.id", "BootId"]);
    let volume = field(
        ev,
        &[
            "usn.stream_id",
            "volume.id",
            "VolumeSerialNumber",
            "VolumeId",
        ],
    );
    let obj = field(ev, &["file.reference", "FileReferenceNumber"]);
    let seq = field(ev, &["usn"]).parse::<i64>().ok();
    let size = field(ev, &["usn.length"]).parse::<i64>().ok();
    let name = field(ev, &["file.name", "FileName"]);
    stmt.execute(params![
        i,
        phase,
        actor,
        ip,
        station,
        sid,
        boot,
        target,
        channel,
        rec,
        read,
        volume,
        obj,
        seq,
        size,
        name
    ])
    .map_err(failure)?;
    Ok(())
}

fn limited(report: &mut Report, mut s: Signal, max: usize) {
    if s.count > max {
        s.detail.push_str(&format!(" Amostra de até {max} grupos."));
    }
    report.signals.push(s);
}

pub(super) fn finish(
    db: &Connection,
    view: &journeys::View<'_>,
    report: &mut Report,
) -> Result<(), String> {
    db.execute_batch(
        "CREATE TEMP VIEW related AS SELECT f.*,evidence.* FROM f JOIN evidence USING(i);
        CREATE INDEX phases ON evidence(phase,i);",
    )
    .map_err(failure)?;
    coverage(db, view, report)?;
    sessions(db, view, report)?;
    waves(db, view, report)?;
    changes(db, view, report)?;
    integrity(db, view, report)
}

fn coverage(db: &Connection, view: &journeys::View<'_>, report: &mut Report) -> Result<(), String> {
    let mut query=db.prepare("SELECT coalesce(nullif(host,''),src),phase,count(*),sum(ip=''),sum(ip='' AND device<>''),count(distinct nullif(actor,'')),
         min(CASE WHEN ip='' AND device='' THEN i END),min(CASE WHEN ip='' AND device<>'' THEN i END),min(CASE WHEN ip<>'' THEN i END)
         FROM related WHERE phase IN ('reject','invalid') GROUP BY ns,host,src,phase
         HAVING count(*)>=5 ORDER BY count(*) DESC,1,2 LIMIT 5").map_err(failure)?;
    let mut rows = query.query([]).map_err(failure)?;
    while let Some(row) = rows.next().map_err(failure)? {
        let host: String = row.get(0).map_err(failure)?;
        let total: usize = row.get(2).map_err(failure)?;
        let missing: usize = row.get(3).map_err(failure)?;
        let named: usize = row.get(4).map_err(failure)?;
        let actors: usize = row.get(5).map_err(failure)?;
        let label = if row.get::<_, String>(1).map_err(failure)? == "reject" {
            "Falhas de acesso"
        } else {
            "Validações recusadas"
        };
        let mut s=new_signal("coverage",format!("{label} · {actors} contas"),host,missing,total,
            format!("{missing} de {total} falhas sem IP utilizável. Em {named} delas há uma estação declarada. Compare com registros do serviço de origem. Cada ausência permanece independente."));
        s.dimension = Some(
            if label == "Falhas de acesso" {
                "logon"
            } else {
                "credential_validation"
            }
            .to_string(),
        );
        s.priority = if missing > 0 && total >= 20 { 79 } else { 39 };
        s.measures = vec![
            ("Com IP".into(), (total - missing) as f64),
            ("Só estação".into(), named as f64),
            ("Sem ambos".into(), (missing - named) as f64),
        ];
        for (j, role) in [(6, "Sem IP e estação"), (7, "Só estação"), (8, "Com IP")] {
            if let Some(i) = row.get::<_, Option<usize>>(j).map_err(failure)? {
                s.examples.push(proof(view, i, role)?);
            }
        }
        report.signals.push(s);
    }
    Ok(())
}

fn sessions(db: &Connection, view: &journeys::View<'_>, report: &mut Report) -> Result<(), String> {
    // Reject reused local IDs and competing identities, including when no boot was exported.
    let mut query=db.prepare("WITH g AS (
       SELECT ns,host,boot,sid,max(CASE WHEN phase='open' THEN actor END) who,
       min(i) FILTER(WHERE phase='open') login,min(i) FILTER(WHERE phase='rights') granted,
       min(i) FILTER(WHERE phase='end') logout,min(ts) FILTER(WHERE phase='open') started,
       min(ts) FILTER(WHERE phase='rights') privileged,min(ts) FILTER(WHERE phase='end') ended
       FROM related WHERE phase IN ('open','rights','end') AND host<>'' AND sid<>'' AND ts IS NOT NULL
       GROUP BY ns,host,boot,sid
       HAVING sum(phase='open')=1 AND sum(phase='rights')=1 AND sum(phase='end')<=1
       AND count(distinct nullif(lower(actor),''))=1 AND min(length(actor))>0)
       SELECT host,who,sid,login,granted,logout,count(*) OVER(),sum(ended IS NOT NULL) OVER(),boot
       FROM g WHERE privileged BETWEEN started-2000 AND started+5000 AND
       (ended IS NULL OR ended>=started AND ended>=privileged)
       ORDER BY started DESC,login LIMIT 24").map_err(failure)?;
    let mut rows = query.query([]).map_err(failure)?;
    let mut s=new_signal("session","Sessões com privilégios".into(),"Identidade".into(),0,0,
        "Mesmo ambiente, host, conta e sessão. O privilégio foi registrado entre 2 s antes e 5 s depois da abertura. Sem ID de inicialização, o vínculo é provável. IDs reutilizados no recorte foram excluídos. A atribuição não indica uso.".into());
    s.priority = 83;
    while let Some(r) = rows.next().map_err(failure)? {
        let host: String = r.get(0).map_err(failure)?;
        let actor: String = r.get(1).map_err(failure)?;
        let sid: String = r.get(2).map_err(failure)?;
        let mut list = vec![
            proof(view, r.get(3).map_err(failure)?, "Abertura")?,
            proof(view, r.get(4).map_err(failure)?, "Privilégio")?,
        ];
        if let Some(i) = r.get::<_, Option<usize>>(5).map_err(failure)? {
            list.push(proof(view, i, "Fim")?)
        }
        s.count = r.get(6).map_err(failure)?;
        s.population = s.count;
        let boot: String = r.get(8).map_err(failure)?;
        let strength = if boot.is_empty() { " · provável" } else { "" };
        s.cases
            .push((format!("{actor} · {host} · {sid}{strength}"), list));
        if s.measures.is_empty() {
            let closed: usize = r.get(7).map_err(failure)?;
            s.measures = vec![
                ("Com fim".into(), closed as f64),
                ("Fim ausente".into(), (s.count - closed) as f64),
            ];
        }
    }
    if s.count > 0 {
        limited(report, s, 24);
    }
    Ok(())
}

// Distinct identities in a rolling interval. Keep the densest window per
// destination and phase. Grouping by timestamp avoids quadratic joins.
fn waves(db: &Connection, view: &journeys::View<'_>, report: &mut Report) -> Result<(), String> {
    let mut q=db.prepare("SELECT ns,host,src,phase,ts,actor,i FROM related
        WHERE phase IN ('open','verified','reject','invalid') AND ts IS NOT NULL AND actor<>'' AND host<>''
        ORDER BY ns,host,src,phase,ts,i").map_err(failure)?;
    let mut rows = q.query([]).map_err(failure)?;
    let mut key = None;
    let mut queue = std::collections::VecDeque::<(i64, String, usize)>::new();
    let mut users = std::collections::BTreeMap::<String, usize>::new();
    let mut best: Vec<(usize, String)> = Vec::new();
    let mut largest = 0;
    let mut hits = Vec::new();
    let flush = |k: &Option<(String, String, String, String)>,
                 n: usize,
                 sample: &mut Vec<(usize, String)>,
                 out: &mut Vec<(usize, String, String, Vec<(usize, String)>)>| {
        if let Some((_, host, _, phase)) = k {
            if n >= 3 {
                out.push((n, host.clone(), phase.clone(), std::mem::take(sample)));
                out.sort_by_key(|x| std::cmp::Reverse(x.0));
                out.truncate(5);
            }
        }
    };
    while let Some(r) = rows.next().map_err(failure)? {
        let k = (
            r.get(0).map_err(failure)?,
            r.get(1).map_err(failure)?,
            r.get(2).map_err(failure)?,
            r.get(3).map_err(failure)?,
        );
        if key.as_ref() != Some(&k) {
            flush(&key, largest, &mut best, &mut hits);
            key = Some(k);
            largest = 0;
            best.clear();
            queue.clear();
            users.clear();
        }
        let ts: i64 = r.get(4).map_err(failure)?;
        let user: String = r.get(5).map_err(failure)?;
        let id: usize = r.get(6).map_err(failure)?;
        while queue
            .front()
            .is_some_and(|a| a.0 < ts.saturating_sub(30_000))
        {
            if let Some((_, u, _)) = queue.pop_front() {
                if let Some(num) = users.get_mut(&u) {
                    *num -= 1;
                    if *num == 0 {
                        users.remove(&u);
                    }
                }
            }
        }
        if queue.len() >= 16_384 {
            report.limited = true;
            continue;
        }
        *users.entry(user.clone()).or_default() += 1;
        queue.push_back((ts, user, id));
        if users.len() > largest && users.len() >= 3 {
            largest = users.len();
            if best.len() < 8 || largest.is_power_of_two() {
                let mut seen = std::collections::HashSet::new();
                best = queue
                    .iter()
                    .filter(|a| seen.insert(&a.1))
                    .take(8)
                    .map(|a| (a.2, a.1.clone()))
                    .collect();
            } else {
                best.clear();
                let mut seen = std::collections::HashSet::new();
                best = queue
                    .iter()
                    .rev()
                    .filter(|a| seen.insert(&a.1))
                    .take(8)
                    .map(|a| (a.2, a.1.clone()))
                    .collect();
                best.reverse();
            }
        }
    }
    flush(&key, largest, &mut best, &mut hits);
    for (n, host, phase, ids) in hits {
        let what = match phase.as_str() {
            "verified" => "Validações aceitas",
            "open" => "Sessões abertas",
            "invalid" => "Validações recusadas",
            _ => "Acessos recusados",
        };
        let mut s=new_signal("wave",format!("{what} · 30 s"),host,n,n,
            "Maior número observado de contas distintas em 30 segundos na mesma fonte e no mesmo host. Uma rotina automática também pode produzir a sequência. Confira a estação e a periodicidade.".into());
        s.priority = if phase == "verified" || phase == "open" {
            74
        } else {
            55
        };
        for (id, u) in ids {
            s.examples.push(proof(view, id, &u)?);
        }
        limited(report, s, 8);
    }
    Ok(())
}

fn changes(db: &Connection, view: &journeys::View<'_>, report: &mut Report) -> Result<(), String> {
    let mut q=db.prepare("WITH grouped AS (
       SELECT ns,host,src,phase,CASE WHEN phase='explicit' THEN target ELSE '' END destination,
       count(*) total,count(distinct nullif(actor,'')) actors,min(i) first_id,max(i) last_id,
       min(ts) a,max(ts) b FROM related WHERE phase IN ('explicit','install','stop','clear','crash','run','delete','locked','inventory')
       GROUP BY ns,host,src,phase,destination)
       SELECT host,src,phase,destination,total,actors,first_id,last_id FROM grouped
       WHERE phase NOT IN ('stop','locked') OR total>=3 ORDER BY phase='clear' DESC,phase='explicit' DESC,total DESC,host,src LIMIT 13").map_err(failure)?;
    let mut rows = q.query([]).map_err(failure)?;
    let mut remaining = 12;
    while let Some(r) = rows.next().map_err(failure)? {
        if remaining == 0 {
            report.limited = true;
            break;
        }
        remaining -= 1;
        let host: String = r.get(0).map_err(failure)?;
        let source: String = r.get(1).map_err(failure)?;
        let phase: String = r.get(2).map_err(failure)?;
        let target: String = r.get(3).map_err(failure)?;
        let n: usize = r.get(4).map_err(failure)?;
        let first: usize = r.get(6).map_err(failure)?;
        let last: usize = r.get(7).map_err(failure)?;
        let (title,detail,priority)=match phase.as_str(){
            "inventory"=>("Artefatos inventariados","Somente hash, tamanho e assinatura. O conteúdo interno destes arquivos não foi analisado.",51),
            "explicit"=>("Credencial explícita","Tentativa registrada. Procure a validação e a sessão no destino para confirmar o acesso.",76),
            "clear"=>("Limpeza de log","Verifique a conta responsável, o canal, as políticas de retenção e a coleta externa.",90),
            "stop"=>("Serviços interrompidos","Encerramentos inesperados. Compare com o histórico de reinicializações e manutenção.",60),
            "install"=>("Serviço instalado","A instalação registra uma configuração. Procure o processo, módulo ou início de serviço correspondente.",62),
            "crash"=>("Relatórios de falha","Horário declarado pelo relatório de erro. Verifique instâncias e versões.",49),
            "run"=>("Execuções em Prefetch","Horários internos disponíveis. A retenção limita a quantidade de execuções visíveis.",48),
            "locked"=>("Bloqueios de conta","Ocorrências de bloqueio. Confira as tentativas anteriores e as políticas de conta.",56),
            _=>("Remoções observadas","Confira o objeto, a origem e as cópias disponíveis.",52)
        };
        let mut s = new_signal(
            "activity",
            if target.is_empty() {
                title.to_owned()
            } else {
                format!("{title} · {target}")
            },
            if host.is_empty() { source } else { host },
            n,
            n,
            detail.into(),
        );
        s.priority = priority;
        s.examples.push(proof(view, first, "Registro")?);
        if first != last {
            s.examples.push(proof(view, last, "Outro registro")?);
        }
        report.signals.push(s);
    }
    let mut q=db.prepare("WITH changes AS (
        SELECT *,count(*) OVER (PARTITION BY ns,host,volume,seq) copies,lead(phase) OVER w next_phase,lead(seq) OVER w next_seq,lead(i) OVER w next_i,
        lead(name) OVER w next_name FROM related WHERE phase IN ('old','new') AND volume<>'' AND obj<>''
        WINDOW w AS (PARTITION BY ns,host,volume,obj ORDER BY seq,i))
        SELECT name,next_name,i,next_i,count(*) OVER() FROM (SELECT *,lead(copies) OVER (PARTITION BY ns,host,volume,obj ORDER BY seq,i) next_copies FROM changes)
        WHERE copies=1 AND next_copies=1 AND phase='old' AND next_phase='new' AND size>0 AND seq>=0 AND seq+size=next_seq ORDER BY seq,i LIMIT 24").map_err(failure)?;
    let mut rows = q.query([]).map_err(failure)?;
    let mut signal=new_signal("rename","Mudanças de nome".into(),"Diário de arquivos".into(),0,0,"Mesmo diário e referência de arquivo, com posições adjacentes. A troca de nome não determina quem alterou o conteúdo.".into());
    while let Some(r) = rows.next().map_err(failure)? {
        let old: String = r.get(0).map_err(failure)?;
        let new: String = r.get(1).map_err(failure)?;
        signal.count = r.get(4).map_err(failure)?;
        signal.population = signal.count;
        signal.priority = 72;
        signal.cases.push((
            format!("{old} → {new}"),
            vec![
                proof(view, r.get(2).map_err(failure)?, "Antes")?,
                proof(view, r.get(3).map_err(failure)?, "Depois")?,
            ],
        ));
    }
    if signal.count > 0 {
        limited(report, signal, 24);
    }
    Ok(())
}

fn integrity(
    db: &Connection,
    view: &journeys::View<'_>,
    report: &mut Report,
) -> Result<(), String> {
    let mut q = db
        .prepare(
            "WITH unique_ids AS (
      SELECT ns,host,channel,rec,min(i) sample,count(*) n FROM related
      WHERE rec IS NOT NULL AND host<>'' AND channel<>'' GROUP BY ns,host,channel,rec),
      ordered AS (SELECT *,lag(rec) OVER w prev,lag(sample) OVER w before_id FROM unique_ids
      WINDOW w AS (PARTITION BY ns,host,channel ORDER BY rec))
      SELECT host,channel,sum(n),sum(n-1),sum(CASE WHEN rec-prev>1 THEN 1 ELSE 0 END),
      min(CASE WHEN rec-prev>1 THEN sample END),min(CASE WHEN n>1 THEN sample END)
      FROM ordered GROUP BY ns,host,channel HAVING sum(n)>count(*) OR max(rec-prev)>1
      ORDER BY 4 DESC,5 DESC,1 LIMIT 4",
        )
        .map_err(failure)?;
    let mut rows = q.query([]).map_err(failure)?;
    while let Some(r) = rows.next().map_err(failure)? {
        let host: String = r.get(0).map_err(failure)?;
        let channel: String = r.get(1).map_err(failure)?;
        let n: usize = r.get(2).map_err(failure)?;
        let repeats: usize = r.get(3).map_err(failure)?;
        let gaps: usize = r.get(4).map_err(failure)?;
        let mut s=new_signal("continuity",format!("Sequência · {channel}"),host,repeats+gaps,n,
          "IDs presentes no recorte, ordenados por número, por host e canal. Filtros, rotação e cópias sobrepostas podem explicar diferenças. Um salto não demonstra limpeza.".into());
        s.measures = vec![
            ("Saltos".into(), gaps as f64),
            ("Repetições".into(), repeats as f64),
        ];
        for (col, label) in [(5, "Após salto"), (6, "ID repetido")] {
            if let Some(id) = r.get::<_, Option<usize>>(col).map_err(failure)? {
                s.examples.push(proof(view, id, label)?);
            }
        }
        s.priority = 40;
        report.signals.push(s)
    }
    let mut q = db
        .prepare("SELECT i,src,errors FROM related WHERE errors<>0 ORDER BY i LIMIT 8")
        .map_err(failure)?;
    let mut rows = q.query([]).map_err(failure)?;
    while let Some(r) = rows.next().map_err(failure)? {
        let errors: i64 = r.get(2).map_err(failure)?;
        let mut s = new_signal(
            "continuity",
            "Leitura parcial".into(),
            r.get(1).map_err(failure)?,
            0,
            0,
            match errors {
                ..=-1 => "Limite de leitura atingido. Registros seguintes não foram importados.".into(),
                1 => "Um trecho do arquivo não pôde ser interpretado. Confira o original.".into(),
                n => format!("{n} registros não puderam ser interpretados. Confira o original."),
            },
        );
        s.priority = 85;
        s.examples.push(proof(
            view,
            r.get(0).map_err(failure)?,
            "Limite da leitura",
        )?);
        report.signals.push(s);
    }
    Ok(())
}
