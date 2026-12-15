//! What a file is, from its name and, when read, its first bytes: a specific
//! type with a label and an icon, the group it belongs to and what can be done
//! with it here (open as memory or as a disk image, send to the Análise).
//! Only generic signatures and well-known names; nothing about a given case.

use serde::Serialize;

#[derive(Serialize, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Kind {
    pub id: &'static str,
    pub label: &'static str,
    pub group: &'static str,
    /// Font Awesome classes (`fas fa-…` or `fab fa-…`).
    pub icon: &'static str,
    /// `memory` or `disk` when it opens here as evidence.
    pub open: Option<&'static str>,
    /// The Análise reads it as it is.
    pub analysis: bool,
}

/// Groups in the order the page shows them: (id, label, icon, hint).
pub const GROUPS: &[(&str, &str, &str, &str)] = &[
    ("memory", "Memória", "fas fa-memory", "Cópias da memória, crash dumps, hibernação e paginação."),
    ("disk", "Imagens de disco e contêineres", "fas fa-hard-drive", "Imagens E01, AD1, discos virtuais e imagens brutas, que abrem aqui mesmo."),
    ("log", "Logs", "fas fa-scroll", "Logs de eventos, de texto e de serviços: a Análise lê direto."),
    ("artifact", "Artefatos do sistema", "fas fa-fingerprint", "Rastros de execução, atalhos, Lixeira, NTFS, históricos, caches."),
    ("registry", "Registro do Windows", "fas fa-sitemap", "Colmeias e logs de transação do registro."),
    ("executable", "Executáveis e bibliotecas", "fas fa-gears", "Programas, DLLs e drivers (Windows, Linux, macOS)."),
    ("script", "Scripts", "fas fa-terminal", "PowerShell, lotes, VBScript, JavaScript, HTA, Python, shell."),
    ("credential", "Chaves, certificados e senhas", "fas fa-key", "Chaves privadas, certificados, cofres de senhas e identidades."),
    ("archive", "Compactados", "fas fa-file-zipper", "ZIP, 7-Zip, RAR, gzip, tar, CAB."),
    ("email", "E-mail", "fas fa-envelope", "Caixas do Outlook e mensagens."),
    ("database", "Bancos de dados", "fas fa-database", "SQLite, ESE e Access."),
    ("network", "Capturas de rede", "fas fa-network-wired", "PCAP e PCAPNG."),
    ("document", "Documentos", "fas fa-file-lines", "PDF, Office, texto, páginas e dados."),
    ("config", "Configuração", "fas fa-sliders", "Arquivos de configuração, conexões salvas e exportações do registro."),
    ("image", "Imagens", "fas fa-image", "Fotos, capturas e bitmaps."),
    ("media", "Áudio e vídeo", "fas fa-film", "Gravações de áudio e vídeo."),
    ("other", "Outros", "fas fa-file", "Binários sem formato reconhecido, dados cifrados e vazios."),
];

macro_rules! kinds {
    ($($id:literal => $label:literal, $group:literal, $icon:literal, $open:expr, $analysis:expr;)*) => {
        pub const KINDS: &[Kind] = &[$(Kind { id: $id, label: $label, group: $group, icon: $icon, open: $open, analysis: $analysis }),*];
    };
}

kinds! {
    // Memory
    "crash-dump" => "Crash dump do Windows", "memory", "fas fa-memory", Some("memory"), false;
    "minidump" => "Minidump de processo", "memory", "fas fa-bug", Some("memory"), false;
    "lime" => "Cópia da memória Linux (LiME)", "memory", "fab fa-linux", Some("memory"), false;
    "elf-core" => "Núcleo de memória ELF (core dump)", "memory", "fas fa-memory", Some("memory"), false;
    "vmem" => "Memória de máquina virtual (VMware)", "memory", "fas fa-memory", Some("memory"), false;
    "vm-state" => "Estado suspenso de máquina virtual", "memory", "fas fa-pause", None, false;
    "raw-memory" => "Cópia bruta da memória", "memory", "fas fa-memory", Some("memory"), false;
    "hiberfil" => "Hibernação do Windows (hiberfil.sys)", "memory", "fas fa-moon", None, false;
    "pagefile" => "Paginação do Windows (pagefile/swapfile)", "memory", "fas fa-layer-group", None, false;
    // Disk images and containers
    "e01" => "Imagem de disco E01 (EnCase)", "disk", "fas fa-compact-disc", Some("disk"), false;
    "e01-segment" => "Segmento seguinte de imagem E01", "disk", "fas fa-compact-disc", None, false;
    "l01" => "Imagem lógica L01 (EnCase)", "disk", "fas fa-box-archive", None, false;
    "ex01" => "Imagem Ex01/Lx01 (EWF2)", "disk", "fas fa-compact-disc", None, false;
    "ad1" => "Imagem lógica AD1 (FTK)", "disk", "fas fa-box-archive", Some("disk"), false;
    "ad1-segment" => "Segmento seguinte de imagem AD1", "disk", "fas fa-box-archive", None, false;
    "ad1-encrypted" => "Imagem AD1 criptografada", "disk", "fas fa-lock", None, false;
    "vhdx" => "Disco virtual VHDX (Hyper-V)", "disk", "fas fa-hard-drive", Some("disk"), false;
    "vhd" => "Disco virtual VHD", "disk", "fas fa-hard-drive", Some("disk"), false;
    "vmdk" => "Disco virtual VMDK (VMware)", "disk", "fas fa-hard-drive", Some("disk"), false;
    "qcow2" => "Disco virtual qcow2 (QEMU/KVM)", "disk", "fas fa-hard-drive", Some("disk"), false;
    "vdi" => "Disco virtual VDI (VirtualBox)", "disk", "fas fa-hard-drive", None, false;
    "iso" => "Imagem de CD/DVD (ISO)", "disk", "fas fa-compact-disc", None, false;
    "aff" => "Imagem AFF/AFF4", "disk", "fas fa-compact-disc", None, false;
    "raw-disk" => "Imagem bruta de disco (com partições)", "disk", "fas fa-hard-drive", Some("disk"), false;
    "raw-volume" => "Imagem bruta de volume", "disk", "fas fa-hard-drive", Some("disk"), false;
    "raw-image" => "Imagem bruta (.dd/.img/.raw)", "disk", "fas fa-hard-drive", Some("disk"), false;
    "raw-split" => "Imagem bruta segmentada (.001)", "disk", "fas fa-hard-drive", Some("disk"), false;
    "raw-segment" => "Segmento seguinte de imagem bruta", "disk", "fas fa-hard-drive", None, false;
    // Logs
    "evtx" => "Log de eventos do Windows (EVTX)", "log", "fab fa-windows", None, true;
    "evt" => "Log de eventos antigo (EVT, XP/2003)", "log", "fab fa-windows", None, false;
    "etl" => "Rastreamento de eventos (ETL/ETW)", "log", "fas fa-wave-square", None, false;
    "iis-log" => "Log do IIS", "log", "fas fa-server", None, true;
    "httperr-log" => "Log de erros do HTTP.sys", "log", "fas fa-server", None, true;
    "setupapi-log" => "Log de instalação de dispositivos (SetupAPI)", "log", "fab fa-usb", None, true;
    "firewall-log" => "Log do Firewall do Windows", "log", "fas fa-shield-halved", None, true;
    "auth-log" => "Log de autenticação (Linux)", "log", "fas fa-user-lock", None, true;
    "syslog" => "Syslog", "log", "fab fa-linux", None, true;
    "web-log" => "Log de servidor web", "log", "fas fa-globe", None, true;
    "json-log" => "Log em JSON (JSONL)", "log", "fas fa-scroll", None, true;
    "csv-log" => "Log em CSV", "log", "fas fa-file-csv", None, true;
    "text-log" => "Log em texto", "log", "fas fa-scroll", None, true;
    "journal" => "Journal do systemd", "log", "fab fa-linux", None, false;
    "utmp" => "Registro de logins (wtmp/btmp/utmp)", "log", "fas fa-right-to-bracket", None, false;
    "wer" => "Relatório de erro do Windows (WER)", "log", "fas fa-triangle-exclamation", None, true;
    // Artifacts
    "prefetch" => "Prefetch (execução de programas)", "artifact", "fas fa-bolt", None, true;
    "lnk" => "Atalho do Windows (LNK)", "artifact", "fas fa-link", None, false;
    "jumplist" => "Jump List (itens recentes)", "artifact", "fas fa-list-check", None, false;
    "recycle-info" => "Lixeira: metadados de exclusão ($I)", "artifact", "fas fa-recycle", None, false;
    "recycle-data" => "Lixeira: conteúdo apagado ($R)", "artifact", "fas fa-trash-can", None, false;
    "mft" => "Tabela de arquivos do NTFS ($MFT)", "artifact", "fas fa-table", None, false;
    "usn" => "Diário de alterações do NTFS (USN)", "artifact", "fas fa-clock-rotate-left", None, true;
    "ntfs-logfile" => "Log de transações do NTFS ($LogFile)", "artifact", "fas fa-clock-rotate-left", None, false;
    "i30" => "Índice de pasta do NTFS ($I30)", "artifact", "fas fa-folder-tree", None, false;
    "task" => "Tarefa agendada do Windows", "artifact", "fas fa-calendar-check", None, false;
    "browser-history" => "Histórico de navegador", "artifact", "fas fa-globe", None, false;
    "rdp-cache" => "Cache de bitmaps do RDP (telas remotas)", "artifact", "fas fa-desktop", None, false;
    "thumbcache" => "Cache de miniaturas do Windows", "artifact", "fas fa-images", None, false;
    "pshistory" => "Histórico do PowerShell", "artifact", "fas fa-terminal", None, false;
    "shell-history" => "Histórico do shell", "artifact", "fas fa-terminal", None, false;
    "wmi-repository" => "Repositório WMI", "artifact", "fas fa-cubes", None, false;
    "srum" => "SRUM (uso de rede e recursos)", "artifact", "fas fa-chart-line", None, false;
    // Registry
    "hive" => "Colmeia do registro", "registry", "fas fa-sitemap", None, false;
    "hive-log" => "Log de transação do registro", "registry", "fas fa-sitemap", None, false;
    "reg-export" => "Exportação do registro (.reg)", "config", "fas fa-sitemap", None, false;
    // Executables
    "pe-exe" => "Executável do Windows", "executable", "fas fa-gears", None, false;
    "pe-dll" => "Biblioteca do Windows (DLL)", "executable", "fas fa-puzzle-piece", None, false;
    "pe-driver" => "Driver do Windows", "executable", "fas fa-microchip", None, false;
    "msi" => "Instalador do Windows (MSI)", "executable", "fas fa-box-open", None, false;
    "elf" => "Executável Linux (ELF)", "executable", "fab fa-linux", None, false;
    "macho" => "Executável macOS (Mach-O)", "executable", "fab fa-apple", None, false;
    "jar" => "Pacote Java (JAR)", "executable", "fab fa-java", None, false;
    "apk" => "Aplicativo Android (APK)", "executable", "fab fa-android", None, false;
    // Scripts
    "powershell" => "Script PowerShell", "script", "fas fa-terminal", None, false;
    "batch" => "Script em lote (BAT/CMD)", "script", "fas fa-terminal", None, false;
    "vbscript" => "Script VBScript", "script", "fas fa-file-code", None, false;
    "javascript" => "Script JavaScript", "script", "fab fa-js", None, false;
    "hta" => "Aplicativo HTML (HTA)", "script", "fas fa-file-code", None, false;
    "wsf" => "Script do Windows (WSF)", "script", "fas fa-file-code", None, false;
    "python" => "Script Python", "script", "fab fa-python", None, false;
    "shell" => "Script de shell", "script", "fas fa-terminal", None, false;
    "php" => "Script PHP", "script", "fab fa-php", None, false;
    "perl" => "Script Perl", "script", "fas fa-file-code", None, false;
    // Credentials
    "private-key" => "Chave privada", "credential", "fas fa-key", None, false;
    "ssh-key" => "Chave SSH", "credential", "fas fa-key", None, false;
    "certificate" => "Certificado digital", "credential", "fas fa-certificate", None, false;
    "pfx" => "Certificado com chave (PFX/P12)", "credential", "fas fa-certificate", None, false;
    "keepass" => "Cofre de senhas KeePass", "credential", "fas fa-vault", None, false;
    "ssh-trust" => "Chaves SSH confiáveis (authorized_keys/known_hosts)", "credential", "fas fa-key", None, false;
    "tox-profile" => "Perfil do Tox (identidade e contatos do mensageiro)", "credential", "fas fa-user-secret", None, false;
    // Archives
    "zip" => "Compactado ZIP", "archive", "fas fa-file-zipper", None, false;
    "7z" => "Compactado 7-Zip", "archive", "fas fa-file-zipper", None, false;
    "rar" => "Compactado RAR", "archive", "fas fa-file-zipper", None, false;
    "gzip" => "Compactado gzip", "archive", "fas fa-file-zipper", None, false;
    "bzip2" => "Compactado bzip2", "archive", "fas fa-file-zipper", None, false;
    "xz" => "Compactado xz", "archive", "fas fa-file-zipper", None, false;
    "zstd" => "Compactado zstd", "archive", "fas fa-file-zipper", None, false;
    "tar" => "Pacote tar", "archive", "fas fa-box-archive", None, false;
    "cab" => "Gabinete do Windows (CAB)", "archive", "fas fa-box-archive", None, false;
    // E-mail
    "pst" => "Caixa do Outlook (PST/OST)", "email", "fas fa-envelope", None, false;
    "eml" => "Mensagem de e-mail (EML)", "email", "fas fa-envelope-open-text", None, false;
    "msg" => "Mensagem do Outlook (MSG)", "email", "fas fa-envelope-open-text", None, false;
    "mbox" => "Caixa de e-mail (mbox)", "email", "fas fa-envelope", None, false;
    // Databases
    "sqlite" => "Banco de dados SQLite", "database", "fas fa-database", None, false;
    "ese" => "Banco de dados ESE do Windows", "database", "fas fa-database", None, false;
    "access" => "Banco de dados Access", "database", "fas fa-database", None, false;
    // Network
    "pcap" => "Captura de rede (PCAP)", "network", "fas fa-network-wired", None, true;
    "pcapng" => "Captura de rede (PCAPNG)", "network", "fas fa-network-wired", None, false;
    // Documents
    "pdf" => "Documento PDF", "document", "fas fa-file-pdf", None, false;
    "word" => "Documento Word", "document", "fas fa-file-word", None, false;
    "excel" => "Planilha Excel", "document", "fas fa-file-excel", None, false;
    "powerpoint" => "Apresentação PowerPoint", "document", "fas fa-file-powerpoint", None, false;
    "opendocument" => "Documento OpenDocument", "document", "fas fa-file-lines", None, false;
    "ole" => "Documento OLE (Office antigo)", "document", "fas fa-file-lines", None, false;
    "rtf" => "Documento RTF", "document", "fas fa-file-lines", None, false;
    "html" => "Página HTML", "document", "fas fa-file-code", None, false;
    "markdown" => "Texto Markdown", "document", "fab fa-markdown", None, false;
    "csv" => "Tabela CSV", "document", "fas fa-file-csv", None, false;
    "json" => "Dados JSON", "document", "fas fa-file-code", None, false;
    "xml" => "Dados XML", "document", "fas fa-file-code", None, false;
    "text" => "Texto", "document", "fas fa-file-lines", None, false;
    // Configuration
    "rdp" => "Conexão de Área de Trabalho Remota (.rdp)", "config", "fas fa-desktop", None, false;
    "vpn" => "Configuração de VPN", "config", "fas fa-shield-halved", None, false;
    "hosts" => "Arquivo hosts", "config", "fas fa-sliders", None, false;
    "config" => "Arquivo de configuração", "config", "fas fa-sliders", None, false;
    // Images and media
    "bmp" => "Imagem BMP", "image", "fas fa-image", None, false;
    "png" => "Imagem PNG", "image", "fas fa-image", None, false;
    "jpeg" => "Foto JPEG", "image", "fas fa-image", None, false;
    "gif" => "Imagem GIF", "image", "fas fa-image", None, false;
    "tiff" => "Imagem TIFF", "image", "fas fa-image", None, false;
    "webp" => "Imagem WebP", "image", "fas fa-image", None, false;
    "icon" => "Ícone", "image", "fas fa-icons", None, false;
    "svg" => "Imagem vetorial (SVG)", "image", "fas fa-bezier-curve", None, false;
    "video" => "Vídeo", "media", "fas fa-film", None, false;
    "audio" => "Áudio", "media", "fas fa-music", None, false;
    // Other
    "encrypted" => "Dados cifrados ou compactados (alta entropia)", "other", "fas fa-lock", None, false;
    "binary" => "Binário sem formato reconhecido", "other", "fas fa-file", None, false;
    "empty" => "Arquivo vazio", "other", "far fa-file", None, false;
    "unknown" => "Tipo não verificado", "other", "fas fa-file", None, false;
}

pub fn kind(id: &str) -> &'static Kind {
    KINDS.iter().find(|k| k.id == id).unwrap_or_else(|| KINDS.iter().find(|k| k.id == "unknown").expect("unknown kind"))
}

/// What was found about a file.
#[derive(Serialize, Debug)]
#[serde(rename_all = "camelCase")]
pub struct Identified {
    #[serde(flatten)]
    pub kind: &'static Kind,
    /// Decided from the content (not only the name).
    pub by_content: bool,
    /// Extra detail: "64 bits", ".NET", "Windows 10+", "Excel"…
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    /// Things worth attention: extension that hides an executable, ransom note…
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub alerts: Vec<String>,
}

fn ext_of(name: &str) -> String {
    name.rsplit_once('.').map(|(_, e)| e.to_ascii_lowercase()).filter(|e| !e.is_empty() && e.len() <= 32 && !e.contains(' ')).unwrap_or_default()
}

const EXECUTABLE_EXT: &[&str] = &["exe", "dll", "sys", "scr", "cpl", "ocx", "drv", "efi", "com", "mui", "ax", "node", "so", "ko", "elf", "bin", "out", "acm", "tlb", "winmd", "pyd", "xll", "msstyles", "tsp", "ime", "fon", "spl"];

/// The type suggested by the name alone (`None` when the name says nothing).
pub fn by_name(name: &str) -> Option<&'static str> {
    let lower = name.to_ascii_lowercase();
    let ext = ext_of(name);
    let starts = |p: &str| lower.starts_with(p);
    // Exact names first.
    let exact = match lower.as_str() {
        "hiberfil.sys" => "hiberfil",
        "pagefile.sys" | "swapfile.sys" => "pagefile",
        "$mft" | "$mftmirr" => "mft",
        "$logfile" => "ntfs-logfile",
        "$j" | "$usnjrnl" | "$usnjrnl:$j" => "usn",
        "$i30" => "i30",
        "consolehost_history.txt" => "pshistory",
        ".bash_history" | ".zsh_history" | ".sh_history" | ".ash_history" | ".history" | ".python_history" | ".mysql_history" | ".psql_history" => "shell-history",
        "wtmp" | "btmp" | "utmp" | "wtmp.1" | "btmp.1" | "lastlog" => "utmp",
        "auth.log" | "secure" | "auth.log.1" | "secure.1" => "auth-log",
        "syslog" | "messages" | "kern.log" | "daemon.log" | "syslog.1" | "messages.1" => "syslog",
        "pfirewall.log" | "pfirewall.log.old" => "firewall-log",
        "authorized_keys" | "authorized_keys2" | "known_hosts" => "ssh-trust",
        "id_rsa" | "id_dsa" | "id_ecdsa" | "id_ed25519" => "ssh-key",
        "hosts" | "lmhosts" => "hosts",
        "objects.data" | "index.btr" => "wmi-repository",
        "srudb.dat" => "srum",
        "history" | "places.sqlite" | "webcachev01.dat" | "history.db" => "browser-history",
        "system" | "software" | "sam" | "security" | "default" | "ntuser.dat" | "usrclass.dat" | "amcache.hve" | "bcd" | "components" | "drivers" => "hive",
        _ => "",
    };
    if !exact.is_empty() {
        return Some(exact);
    }
    if (starts("ntuser.dat.log") || starts("usrclass.dat.log") || starts("amcache.hve.log")) || (matches!(ext.as_str(), "log1" | "log2") && ["system", "software", "sam", "security", "default", "ntuser.dat", "usrclass.dat", "amcache.hve"].iter().any(|h| lower.starts_with(h))) {
        return Some("hive-log");
    }
    if starts("$i") && lower.len() > 2 && !lower.contains('\\') && lower.as_bytes().get(2).map(|c| c.is_ascii_alphanumeric()).unwrap_or(false) && !starts("$i30") {
        return Some("recycle-info");
    }
    if starts("$r") && lower.len() > 2 && lower.as_bytes().get(2).map(|c| c.is_ascii_alphanumeric()).unwrap_or(false) {
        return Some("recycle-data");
    }
    if starts("u_ex") && ext == "log" || starts("ex") && ext == "log" && lower[2..].starts_with(|c: char| c.is_ascii_digit()) {
        return Some("iis-log");
    }
    if starts("httperr") && ext == "log" {
        return Some("httperr-log");
    }
    if starts("setupapi") && ext == "log" {
        return Some("setupapi-log");
    }
    if (lower.contains("access") || lower.contains("error")) && (lower.ends_with(".log") || lower.contains(".log.")) && (lower.contains("apache") || lower.contains("nginx") || lower.contains("httpd") || starts("access") || starts("error") || starts("ssl_")) {
        return Some("web-log");
    }
    if starts("thumbcache_") && ext == "db" || starts("iconcache_") && ext == "db" {
        return Some("thumbcache");
    }
    if (starts("bcache") && ext == "bmc") || (starts("cache") && ext == "bin" && lower.len() == 13 && lower[5..9].bytes().all(|c| c.is_ascii_digit())) {
        return Some("rdp-cache");
    }
    if lower.ends_with(".automaticdestinations-ms") || lower.ends_with(".customdestinations-ms") {
        return Some("jumplist");
    }
    if lower.ends_with(".log.gz") || (ext.parse::<u32>().is_ok() && lower.contains(".log.")) {
        return Some("text-log");
    }
    let e = match ext.as_str() {
        "dmp" | "mdmp" | "hdmp" => "crash-dump",
        "vmem" => "vmem",
        "vmss" | "vmsn" | "vmrs" | "sav" => "vm-state",
        "lime" | "mem" => "raw-memory",
        "e01" => "e01",
        "l01" => "l01",
        "ex01" | "lx01" => "ex01",
        "ad1" => "ad1",
        "vhdx" | "avhdx" => "vhdx",
        "vhd" | "avhd" => "vhd",
        "vmdk" => "vmdk",
        "qcow2" | "qcow" => "qcow2",
        "vdi" => "vdi",
        "iso" => "iso",
        "aff" | "aff4" => "aff",
        "dd" | "img" | "raw" => "raw-image",
        "001" => "raw-split",
        "evtx" => "evtx",
        "evt" => "evt",
        "etl" => "etl",
        "log" | "txt_log" => "text-log",
        "jsonl" | "ndjson" => "json-log",
        "journal" => "journal",
        "wer" => "wer",
        "pf" => "prefetch",
        "lnk" => "lnk",
        "usn" => "usn",
        "exe" | "scr" | "com" | "cpl" => "pe-exe",
        "dll" | "ocx" | "mui" | "drv" => "pe-dll",
        "sys" => "pe-driver",
        "msi" | "msp" => "msi",
        "so" | "ko" | "elf" => "elf",
        "dylib" => "macho",
        "jar" | "class" => "jar",
        "apk" => "apk",
        "ps1" | "psm1" | "psd1" | "ps1xml" => "powershell",
        "bat" | "cmd" => "batch",
        "vbs" | "vbe" => "vbscript",
        "js" | "jse" | "mjs" => "javascript",
        "hta" => "hta",
        "wsf" | "wsh" => "wsf",
        "py" | "pyw" => "python",
        "sh" | "bash" | "zsh" | "ksh" => "shell",
        "php" | "phtml" => "php",
        "pl" | "pm" => "perl",
        "key" | "pem" => "private-key",
        "ppk" => "ssh-key",
        "cer" | "crt" | "der" | "p7b" | "p7c" => "certificate",
        "pfx" | "p12" => "pfx",
        "kdbx" | "kdb" => "keepass",
        "tox" => "tox-profile",
        "zip" => "zip",
        "7z" => "7z",
        "rar" => "rar",
        "gz" | "tgz" => "gzip",
        "bz2" | "tbz2" => "bzip2",
        "xz" | "txz" => "xz",
        "zst" => "zstd",
        "tar" => "tar",
        "cab" => "cab",
        "pst" | "ost" => "pst",
        "eml" => "eml",
        "msg" => "msg",
        "mbox" | "mbx" => "mbox",
        "sqlite" | "sqlite3" | "db3" => "sqlite",
        "edb" => "ese",
        "mdb" | "accdb" => "access",
        "pcap" | "cap" => "pcap",
        "pcapng" => "pcapng",
        "pdf" => "pdf",
        "doc" | "docx" | "docm" | "dot" | "dotx" => "word",
        "xls" | "xlsx" | "xlsm" | "xlsb" => "excel",
        "ppt" | "pptx" | "pptm" => "powerpoint",
        "odt" | "ods" | "odp" => "opendocument",
        "rtf" => "rtf",
        "html" | "htm" | "mht" | "mhtml" => "html",
        "md" | "markdown" => "markdown",
        "csv" | "tsv" => "csv",
        "json" => "json",
        "xml" => "xml",
        "txt" | "text" | "nfo" => "text",
        "rdp" => "rdp",
        "ovpn" | "pcf" => "vpn",
        "reg" => "reg-export",
        "ini" | "conf" | "cfg" | "config" | "yaml" | "yml" | "toml" | "properties" | "inf" | "plist" => "config",
        "bmp" | "dib" => "bmp",
        "png" => "png",
        "jpg" | "jpeg" | "jfif" => "jpeg",
        "gif" => "gif",
        "tif" | "tiff" => "tiff",
        "webp" => "webp",
        "ico" | "cur" => "icon",
        "svg" => "svg",
        "mp4" | "mov" | "avi" | "mkv" | "wmv" | "webm" | "m4v" | "flv" => "video",
        "mp3" | "wav" | "ogg" | "flac" | "m4a" | "wma" | "aac" | "opus" => "audio",
        _ => "",
    };
    if !e.is_empty() {
        return Some(e);
    }
    // `name.E02`…`name.E99`, `name.EAA`… and `name.ad2`… are later segments.
    if ext.len() == 3 && ext.starts_with('e') && ext[1..].chars().all(|c| c.is_ascii_alphanumeric()) && ext != "e01" && (ext[1..].parse::<u32>().is_ok() || ext[1..].chars().all(|c| c.is_ascii_alphabetic())) && ext[1..].parse::<u32>().map(|n| n >= 2).unwrap_or(ext.as_bytes()[1].is_ascii_alphabetic()) {
        return Some("e01-segment");
    }
    if ext.starts_with("ad") && ext[2..].parse::<u32>().map(|n| n >= 2).unwrap_or(false) {
        return Some("ad1-segment");
    }
    if ext.len() == 3 && ext.parse::<u32>().map(|n| n >= 2).unwrap_or(false) {
        return Some("raw-segment");
    }
    None
}

/// Names whose content decides (the name alone is ambiguous or often lies).
pub fn wants_content(name: &str) -> bool {
    match by_name(name) {
        None => true,
        Some(k) => matches!(k, "crash-dump" | "raw-memory" | "raw-image" | "raw-split" | "text-log" | "text" | "pe-exe" | "pe-dll" | "pe-driver" | "rdp-cache" | "binary" | "hive" | "browser-history" | "recycle-info" | "recycle-data" | "csv" | "config" | "json" | "xml" | "html" | "hta"),
    }
}

fn u16le(b: &[u8], o: usize) -> u16 {
    b.get(o..o + 2).map(|x| u16::from_le_bytes([x[0], x[1]])).unwrap_or(0)
}
fn u32le(b: &[u8], o: usize) -> u32 {
    b.get(o..o + 4).map(|x| u32::from_le_bytes([x[0], x[1], x[2], x[3]])).unwrap_or(0)
}

/// Portable Executable details: (kind, detail).
fn pe(b: &[u8]) -> Option<(&'static str, String)> {
    let at = u32le(b, 0x3C) as usize;
    if b.get(at..at + 4) != Some(b"PE\0\0") {
        return None;
    }
    let machine = u16le(b, at + 4);
    let characteristics = u16le(b, at + 22);
    let opt = at + 24;
    let magic = u16le(b, opt);
    let subsystem = u16le(b, opt + 68);
    let dirs = if magic == 0x20B { opt + 112 } else { opt + 96 };
    let clr = u32le(b, dirs + 14 * 8) != 0;
    let bits = match machine {
        0x8664 => "64 bits",
        0x14C => "32 bits",
        0xAA64 => "ARM64",
        0x1C4 => "ARM",
        _ => "",
    };
    let kind = if subsystem == 1 && characteristics & 0x2000 == 0 { "pe-driver" } else if characteristics & 0x2000 != 0 { "pe-dll" } else { "pe-exe" };
    let ui = match subsystem {
        2 => "janela",
        3 => "console",
        _ => "",
    };
    let detail = [bits, if clr { ".NET" } else { "" }, if kind == "pe-exe" { ui } else { "" }].iter().filter(|s| !s.is_empty()).copied().collect::<Vec<_>>().join(" · ");
    Some((kind, detail))
}

fn has_partition_table(b: &[u8]) -> bool {
    if b.get(512..520) == Some(b"EFI PART") || b.get(4096..4104) == Some(b"EFI PART") {
        return true;
    }
    if u16le(b, 510) != 0xAA55 || b.get(3..11) == Some(b"NTFS    ") {
        return false;
    }
    // At least one sane primary partition entry.
    (0..4).any(|i| {
        let e = &b[446 + i * 16..462 + i * 16];
        (e[0] == 0 || e[0] == 0x80) && e[4] != 0 && u32le(e, 8) > 0 && u32le(e, 12) > 0
    })
}

fn is_volume(b: &[u8]) -> bool {
    b.get(3..11) == Some(b"NTFS    ") || b.get(3..11) == Some(b"EXFAT   ") || (u16le(b, 510) == 0xAA55 && (b.get(82..87) == Some(b"FAT32") || b.get(54..58) == Some(b"FAT1"))) || u16le(b, 1080) == 0xEF53
}

fn text_ratio(b: &[u8]) -> (bool, String) {
    let utf16 = b.len() >= 4 && (b.starts_with(&[0xff, 0xfe]) || (b[1] == 0 && b[3] == 0 && b[0] != 0));
    let text = if utf16 {
        let body = b.strip_prefix(&[0xff, 0xfe]).unwrap_or(b);
        let units: Vec<u16> = body.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
        String::from_utf16_lossy(&units)
    } else {
        String::from_utf8_lossy(b.strip_prefix(b"\xef\xbb\xbf").unwrap_or(b)).into_owned()
    };
    let total = text.chars().count().max(1);
    let good = text.chars().filter(|c| (!c.is_control() || matches!(c, '\n' | '\r' | '\t')) && *c != '\u{fffd}').count();
    (good * 100 >= total * 95, text)
}

fn entropy(b: &[u8]) -> f64 {
    let mut counts = [0u32; 256];
    for &x in b {
        counts[x as usize] += 1;
    }
    let n = b.len() as f64;
    counts.iter().filter(|&&c| c > 0).map(|&c| { let p = c as f64 / n; -p * p.log2() }).sum()
}

/// Lines that start like log records (a date or time near the start).
fn looks_like_log(text: &str) -> bool {
    let lines: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty()).take(12).collect();
    if lines.len() < 3 {
        return false;
    }
    let dated = lines.iter().filter(|l| {
        let head: String = l.chars().take(40).collect();
        let b = head.as_bytes();
        let digits_at = |i: usize, n: usize| b.get(i..i + n).map(|s| s.iter().all(|c| c.is_ascii_digit())).unwrap_or(false);
        (0..b.len().saturating_sub(10)).any(|i| (digits_at(i, 4) && matches!(b.get(i + 4), Some(b'-' | b'/' | b'.')) && digits_at(i + 5, 2)) || (digits_at(i, 2) && b.get(i + 2) == Some(&b':') && digits_at(i + 3, 2) && b.get(i + 5) == Some(&b':')))
            || ["Jan ", "Feb ", "Mar ", "Apr ", "May ", "Jun ", "Jul ", "Aug ", "Sep ", "Oct ", "Nov ", "Dec "].iter().any(|m| head.starts_with(m))
    }).count();
    dated * 3 >= lines.len() * 2
}

const RANSOM_WORDS: &[&str] = &["encrypted", "decrypt", "bitcoin", "ransom", "recover your", "your files", "private key", "tor browser", ".onion", "tox id", "criptografad", "descriptograf", "resgate", "seus arquivos", "monero", "unique id", "do not rename", "do not modify"];

/// Identifies a file. `head` is the start of its content (≥ 4 KiB when available).
pub fn identify(name: &str, size: u64, head: Option<&[u8]>) -> Identified {
    let named = by_name(name);
    let ext = ext_of(name);
    let out = |id: &'static str, by_content: bool, detail: Option<String>| Identified { kind: kind(id), by_content, detail, alerts: Vec::new() };
    let Some(b) = head else {
        return out(named.unwrap_or("unknown"), false, None);
    };
    if size == 0 || b.is_empty() {
        return out("empty", true, None);
    }
    let at = |o: usize, sig: &[u8]| b.get(o..o + sig.len()) == Some(sig);
    let content: Option<(&'static str, Option<String>)> = (|| {
        if at(0, b"PAGEDU64") || at(0, b"PAGEDUMP") {
            let detail = format!("{}{}", if at(0, b"PAGEDU64") { "64 bits" } else { "32 bits" }, match u32le(b, 0xF98) { 1 => " · completo", 2 | 6 => " · kernel", 5 => " · completo (mapa)", 4 => " · triagem", _ => "" });
            return Some(("crash-dump", Some(detail)));
        }
        if at(0, b"MDMP") {
            return Some(("minidump", None));
        }
        if u32le(b, 0) == 0x4C69_4D45 {
            return Some(("lime", None));
        }
        if at(0, b"\x7fELF") {
            let t = u16le(b, 16);
            return Some(match t {
                4 => ("elf-core", None),
                3 => ("elf", Some("biblioteca ou PIE".into())),
                _ => ("elf", Some(if b.get(4) == Some(&2) { "64 bits".into() } else { "32 bits".into() })),
            });
        }
        if at(0, b"hibr") || at(0, b"HIBR") || at(0, b"wake") || at(0, b"WAKE") || (at(0, b"RSTR") && named == Some("hiberfil")) {
            return Some(("hiberfil", None));
        }
        if at(0, b"EVF\x09\x0d\x0a\xff\x00") {
            return Some((if named == Some("e01-segment") { "e01-segment" } else { "e01" }, None));
        }
        if at(0, b"LVF\x09\x0d\x0a\xff\x00") {
            return Some(("l01", None));
        }
        if at(0, b"EVF2") || at(0, b"LEF2") {
            return Some(("ex01", None));
        }
        if at(0, b"ADSEGMENTEDFILE") {
            return Some((if u32le(b, 0x18) > 1 { "ad1-segment" } else { "ad1" }, None));
        }
        if at(0, b"ADCRYPT") {
            return Some(("ad1-encrypted", None));
        }
        if at(0, b"vhdxfile") {
            return Some(("vhdx", None));
        }
        if at(0, b"conectix") {
            return Some(("vhd", Some("dinâmico".into())));
        }
        if at(0, b"KDMV") || at(0, b"# Disk DescriptorFile") {
            return Some(("vmdk", None));
        }
        if at(0, b"QFI\xfb") {
            return Some(("qcow2", None));
        }
        if at(0x40, b"\x7f\x10\xda\xbe") || at(0, b"<<< ") && b.windows(10).any(|w| w == b"VirtualBox") {
            return Some(("vdi", None));
        }
        if at(0, b"AFF10\r\n\0") {
            return Some(("aff", None));
        }
        if at(0, b"ElfFile\0") {
            return Some(("evtx", None));
        }
        if at(4, b"LfLe") {
            return Some(("evt", None));
        }
        if at(0, b"MAM\x04") || at(4, b"SCCA") {
            return Some(("prefetch", Some(if at(0, b"MAM\x04") { "compactado (Windows 10+)".into() } else { format!("versão {}", u32le(b, 0)) })));
        }
        if at(0, b"L\0\0\0\x01\x14\x02\0") {
            return Some(("lnk", None));
        }
        if at(0, b"FILE0") || at(0, b"FILE*") || at(0, b"BAAD") && named == Some("mft") {
            return Some(("mft", None));
        }
        if at(0, b"INDX(") {
            return Some(("i30", None));
        }
        if at(0, b"RSTR") || at(0, b"RCRD") {
            return Some(("ntfs-logfile", None));
        }
        if at(0, b"regf") {
            return Some(("hive", None));
        }
        if (at(0, b"DIRT") || at(0, b"HvLE")) && named.map(|n| n == "hive-log").unwrap_or(true) {
            return Some(("hive-log", None));
        }
        if at(0, b"CMMM") {
            return Some(("thumbcache", None));
        }
        if at(0, b"LPKSHHRH") {
            return Some(("journal", None));
        }
        if at(0, b"SQLite format 3\0") {
            return Some((if named == Some("browser-history") { "browser-history" } else { "sqlite" }, None));
        }
        if at(4, b"\xef\xcd\xab\x89") {
            return Some((if named == Some("srum") { "srum" } else if named == Some("browser-history") { "browser-history" } else { "ese" }, None));
        }
        if at(4, b"Standard Jet DB") || at(4, b"Standard ACE DB") {
            return Some(("access", None));
        }
        if at(0, b"!BDN") {
            return Some(("pst", None));
        }
        if at(0, b"\xd4\xc3\xb2\xa1") || at(0, b"\xa1\xb2\xc3\xd4") || at(0, b"\x4d\x3c\xb2\xa1") || at(0, b"\xa1\xb2\x3c\x4d") {
            return Some(("pcap", None));
        }
        if at(0, b"\x0a\x0d\x0d\x0a") {
            return Some(("pcapng", None));
        }
        if at(0, b"\x03\xd9\xa2\x9a") {
            return Some(("keepass", None));
        }
        if at(0, b"MZ") {
            if let Some((k, d)) = pe(b) {
                return Some((k, Some(d).filter(|d| !d.is_empty())));
            }
        }
        if at(0, b"\xcf\xfa\xed\xfe") || at(0, b"\xce\xfa\xed\xfe") || at(0, b"\xfe\xed\xfa\xcf") || at(0, b"\xca\xfe\xba\xbe") && ext != "class" {
            return Some(("macho", None));
        }
        if at(0, b"\xca\xfe\xba\xbe") {
            return Some(("jar", Some("classe Java".into())));
        }
        if at(0, b"PK\x03\x04") || at(0, b"PK\x05\x06") || at(0, b"PK\x07\x08") {
            let k = match ext.as_str() {
                "docx" | "docm" | "dotx" => "word",
                "xlsx" | "xlsm" | "xlsb" => "excel",
                "pptx" | "pptm" => "powerpoint",
                "odt" | "ods" | "odp" => "opendocument",
                "jar" => "jar",
                "apk" => "apk",
                _ if b.windows(19).any(|w| w == b"[Content_Types].xml") => match () {
                    _ if b.windows(5).any(|w| w == b"word/") => "word",
                    _ if b.windows(3).any(|w| w == b"xl/") => "excel",
                    _ if b.windows(4).any(|w| w == b"ppt/") => "powerpoint",
                    _ => "zip",
                },
                _ => "zip",
            };
            return Some((k, None));
        }
        if at(0, b"7z\xbc\xaf\x27\x1c") {
            return Some(("7z", None));
        }
        if at(0, b"Rar!\x1a\x07") {
            return Some(("rar", None));
        }
        if at(0, b"\x1f\x8b") {
            return Some(("gzip", None));
        }
        if at(0, b"BZh") && b.get(3).map(|c| (b'1'..=b'9').contains(c)).unwrap_or(false) {
            return Some(("bzip2", None));
        }
        if at(0, b"\xfd7zXZ\0") {
            return Some(("xz", None));
        }
        if at(0, b"\x28\xb5\x2f\xfd") {
            return Some(("zstd", None));
        }
        if at(257, b"ustar") {
            return Some(("tar", None));
        }
        if at(0, b"MSCF") {
            return Some(("cab", None));
        }
        if at(0, b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1") {
            let k = match ext.as_str() {
                "doc" | "dot" => "word",
                "xls" => "excel",
                "ppt" => "powerpoint",
                "msi" | "msp" => "msi",
                "msg" => "msg",
                _ => "ole",
            };
            return Some((k, None));
        }
        if at(0, b"%PDF") {
            return Some(("pdf", None));
        }
        if at(0, b"{\\rtf") {
            return Some(("rtf", None));
        }
        if at(0, b"BM") && u32le(b, 2) as u64 <= size.max(1) && u32le(b, 14) >= 12 && u32le(b, 14) <= 124 {
            return Some(("bmp", None));
        }
        if at(0, b"\x89PNG\r\n\x1a\n") {
            return Some(("png", None));
        }
        if at(0, b"\xff\xd8\xff") {
            return Some(("jpeg", None));
        }
        if at(0, b"GIF87a") || at(0, b"GIF89a") {
            return Some(("gif", None));
        }
        if at(0, b"II*\0") || at(0, b"MM\0*") {
            return Some(("tiff", None));
        }
        if at(0, b"RIFF") && at(8, b"WEBP") {
            return Some(("webp", None));
        }
        if at(0, b"RIFF") && (at(8, b"WAVE")) || at(0, b"ID3") || at(0, b"OggS") || at(0, b"fLaC") {
            return Some(("audio", None));
        }
        if at(0, b"RIFF") && at(8, b"AVI ") || at(4, b"ftyp") || at(0, b"\x1a\x45\xdf\xa3") || at(0, b"\x30\x26\xb2\x75\x8e\x66\xcf\x11") {
            return Some(("video", None));
        }
        if at(0, b"\0\0\x01\0") && ext == "ico" {
            return Some(("icon", None));
        }
        if at(0, b"-----BEGIN") {
            let head = String::from_utf8_lossy(&b[..b.len().min(64)]).into_owned();
            return Some(if head.contains("OPENSSH PRIVATE KEY") { ("ssh-key", None) } else if head.contains("PRIVATE KEY") { ("private-key", None) } else { ("certificate", None) });
        }
        if at(0, b"PuTTY-User-Key-File") {
            return Some(("ssh-key", Some("PuTTY".into())));
        }
        if at(0, b"Windows Registry Editor") || at(0, b"\xff\xfeW\0i\0n\0d\0o\0w\0s\0 \0R\0e\0g\0") || at(0, b"REGEDIT4") {
            return Some(("reg-export", None));
        }
        if has_partition_table(b) && size >= 1 << 20 {
            return Some(("raw-disk", None));
        }
        if is_volume(b) && size >= 1 << 20 {
            return Some(("raw-volume", None));
        }
        None
    })();
    if let Some((id, detail)) = content {
        // A known container under its usual name keeps the more specific name.
        let id = match (id, named) {
            ("raw-disk", Some(n @ ("vhd" | "raw-split" | "vmdk"))) | ("raw-volume", Some(n @ ("vhd" | "raw-split"))) => n,
            ("raw-disk" | "raw-volume", Some("raw-segment")) => "raw-segment",
            ("hive", Some("hive-log")) => "hive-log",
            _ => id,
        };
        let mut found = out(id, true, detail);
        if matches!(found.kind.group, "executable") && !matches!(id, "jar" | "apk" | "msi") && !ext.is_empty() && !EXECUTABLE_EXT.contains(&ext.as_str()) && !matches!(ext.as_str(), "tmp" | "dat" | "bak" | "old" | "x86" | "x64" | "000") {
            found.alerts.push(format!("Extensão .{ext}, mas o conteúdo é: {}", found.kind.label));
        } else if matches!(found.kind.group, "executable") && matches!(ext.as_str(), "tmp" | "dat" | "bak" | "old") {
            found.alerts.push(format!("Executável com extensão .{ext}"));
        }
        if found.kind.group == "executable" && ext.is_empty() && found.kind.id != "elf" {
            found.alerts.push("Executável sem extensão".into());
        }
        return found;
    }
    // Text: by name when the name says what it is; logs recognised by their lines.
    let (texty, text) = text_ratio(&b[..b.len().min(16 << 10)]);
    if texty {
        let lower = text.to_lowercase();
        let ransom = RANSOM_WORDS.iter().filter(|w| lower.contains(*w)).count();
        let mut id = named.unwrap_or("");
        if id.is_empty() || matches!(id, "text" | "config" | "binary" | "crash-dump" | "raw-memory" | "raw-image" | "raw-split" | "rdp-cache" | "hive" | "recycle-info" | "recycle-data") {
            let t = text.trim_start();
            id = if t.starts_with("<?xml") && lower.contains("schemas.microsoft.com/windows/2004/02/mit/task") {
                "task"
            } else if t.starts_with("<Event ") || t.starts_with("<Events") {
                "text-log"
            } else if t.starts_with("<?xml") || t.starts_with('<') && lower.contains("</") && !lower.contains("<html") {
                if lower.contains("<html") { "html" } else { "xml" }
            } else if lower.contains("<html") || lower.contains("<!doctype html") {
                if lower.contains("<hta:application") { "hta" } else { "html" }
            } else if t.starts_with("#!") {
                if lower.lines().next().map(|l| l.contains("python")).unwrap_or(false) { "python" } else if lower.lines().next().map(|l| l.contains("perl")).unwrap_or(false) { "perl" } else { "shell" }
            } else if t.starts_with('{') && t.lines().take(3).filter(|l| l.trim_start().starts_with('{') && l.trim_end().ends_with('}')).count() >= 2 {
                "json-log"
            } else if t.starts_with('{') || t.starts_with('[') {
                "json"
            } else if lower.starts_with("received:") || lower.starts_with("return-path:") || (lower.contains("\nfrom:") && lower.contains("\nsubject:")) {
                "eml"
            } else if t.starts_with("From ") && lower.contains("\nsubject:") {
                "mbox"
            } else if looks_like_log(&text) {
                "text-log"
            } else if lower.contains("full address:s:") || lower.contains("screen mode id:i:") {
                "rdp"
            } else {
                match id {
                    "" | "binary" | "crash-dump" | "raw-memory" | "raw-image" | "raw-split" | "rdp-cache" | "hive" | "recycle-info" | "recycle-data" => "text",
                    other => other,
                }
            };
        } else if id == "csv" && looks_like_log(&text) {
            id = "csv-log";
        }
        let mut found = out(id, true, None);
        // Ransom notes: short texts or pages whose name and words ask for payment to decrypt.
        let lname = name.to_ascii_lowercase();
        let note_name = ["readme", "read_me", "read-me", "decrypt", "recover", "restore", "how_to", "how-to", "howto", "help", "instruction", "info", "!!!", "unlock", "ransom", "attention"].iter().any(|w| lname.contains(w));
        if size <= 64 << 10 && matches!(found.kind.id, "text" | "hta" | "html" | "rtf") && (ransom >= 4 || (note_name && ransom >= 2)) {
            found.alerts.push("Possível nota de resgate (texto fala em arquivos cifrados e pagamento)".into());
        }
        return found;
    }
    // Binary without a known signature.
    let mut id = named.unwrap_or("binary");
    if matches!(id, "text" | "text-log" | "csv" | "json" | "xml" | "html" | "markdown" | "config" | "powershell" | "batch" | "vbscript" | "javascript" | "python" | "shell") {
        id = "binary";
    }
    // Only the name: memory and disk names stay as they are when large enough.
    if matches!(id, "crash-dump" | "raw-memory" | "raw-image" | "raw-split" | "raw-segment") && size < 1 << 20 {
        id = "binary";
    }
    if id == "crash-dump" {
        id = "binary";
    }
    let sample = &b[..b.len().min(64 << 10)];
    if id == "binary" && sample.len() >= 2048 && entropy(sample) > 7.6 {
        id = "encrypted";
    }
    out(id, named != Some(id), None)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(name: &str, head: &[u8]) -> &'static str {
        identify(name, head.len().max(1) as u64 * 4096, Some(head)).kind.id
    }

    #[test]
    fn every_kind_has_a_group_and_icon() {
        for k in KINDS {
            assert!(GROUPS.iter().any(|g| g.0 == k.group), "{} sem grupo", k.id);
            assert!(k.icon.starts_with("fas fa-") || k.icon.starts_with("fab fa-") || k.icon.starts_with("far fa-"), "{}", k.id);
        }
        let mut ids: Vec<&str> = KINDS.iter().map(|k| k.id).collect();
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), KINDS.len());
    }

    #[test]
    fn names_alone() {
        assert_eq!(by_name("Security.evtx"), Some("evtx"));
        assert_eq!(by_name("CMD.EXE-2EB3E6E2.pf"), Some("prefetch"));
        assert_eq!(by_name("NTUSER.DAT"), Some("hive"));
        assert_eq!(by_name("ntuser.dat.LOG1"), Some("hive-log"));
        assert_eq!(by_name("SYSTEM.LOG2"), Some("hive-log"));
        assert_eq!(by_name("u_ex240101.log"), Some("iis-log"));
        assert_eq!(by_name("httperr22.log"), Some("httperr-log"));
        assert_eq!(by_name("setupapi.dev.log"), Some("setupapi-log"));
        assert_eq!(by_name("bcache22.bmc"), Some("rdp-cache"));
        assert_eq!(by_name("Cache0001.bin"), Some("rdp-cache"));
        assert_eq!(by_name("disk.E02"), Some("e01-segment"));
        assert_eq!(by_name("disk.E01"), Some("e01"));
        assert_eq!(by_name("x.ad3"), Some("ad1-segment"));
        assert_eq!(by_name("$IABC123.txt"), Some("recycle-info"));
        assert_eq!(by_name("$I30"), Some("i30"));
        assert_eq!(by_name("hiberfil.sys"), Some("hiberfil"));
        assert_eq!(by_name("libwasys.sys"), Some("pe-driver"));
        assert_eq!(by_name("sem-extensao"), None);
        assert!(wants_content("payload.bin"));
        assert!(!wants_content("foto.bmp"));
    }

    #[test]
    fn contents_decide() {
        let mut dump = vec![0u8; 0x2000];
        dump[..8].copy_from_slice(b"PAGEDU64");
        dump[0xF98..0xF9C].copy_from_slice(&6u32.to_le_bytes());
        let found = identify("ResourceTimeout.dmp", 1 << 30, Some(&dump));
        assert_eq!((found.kind.id, found.kind.open, found.detail.as_deref()), ("crash-dump", Some("memory"), Some("64 bits · kernel")));
        assert_eq!(id("x.bin", b"ElfFile\0aaaa"), "evtx");
        assert_eq!(id("x", b"MAM\x04....."), "prefetch");
        assert_eq!(id("x.dat", b"regf...."), "hive");
        assert_eq!(id("evid.ad1", b"ADSEGMENTEDFILE\0"), "ad1");
        assert_eq!(id("a.zip", b"PK\x03\x04"), "zip");
        assert_eq!(id("relatorio.docx", b"PK\x03\x04"), "word");
        let mut pe_bytes = vec![0u8; 512];
        pe_bytes[..2].copy_from_slice(b"MZ");
        pe_bytes[0x3C] = 0x80;
        pe_bytes[0x80..0x84].copy_from_slice(b"PE\0\0");
        pe_bytes[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes());
        pe_bytes[0x80 + 24..0x80 + 26].copy_from_slice(&0x20Bu16.to_le_bytes());
        pe_bytes[0x80 + 24 + 68] = 1;
        let driver = identify("libwasys.sys", 43144, Some(&pe_bytes));
        assert_eq!((driver.kind.id, driver.detail.as_deref()), ("pe-driver", Some("64 bits")));
        pe_bytes[0x80 + 24 + 68] = 2;
        let fake = identify("foto.jpg", 50_000, Some(&pe_bytes));
        assert_eq!(fake.kind.id, "pe-exe");
        assert!(fake.alerts[0].contains(".jpg"));
        let note = identify("Help.hta", 2285, Some(b"<html><head><title>RECOVERY TOOL</title><HTA:APPLICATION></head><body>FILES ARE ENCRYPTED. All your files were encrypted. To decrypt contact us by Tox ID"));
        assert_eq!(note.kind.id, "hta");
        assert!(note.alerts.iter().any(|a| a.contains("resgate")));
        let log = b"2026-10-27 03:51:53, Info  CBS  Starting\n2026-10-27 03:51:54, Info  CBS  Loaded\n2026-10-27 03:51:55, Info CBS Done\n";
        assert_eq!(id("semnome", log), "text-log");
        assert_eq!(id("setupact.log", log), "text-log");
        assert_eq!(id("notas.txt", b"apenas um texto comum\ncom linhas\nsem datas\n"), "text");
        assert_eq!(id("Default.rdp", "\u{feff}screen mode id:i:1\r\nfull address:s:10.0.0.1\r\n".as_bytes()), "rdp");
        let random: Vec<u8> = (0..8192u32).map(|i| (i.wrapping_mul(2654435761) >> 13) as u8).collect();
        assert_eq!(id("arquivo.locked", &random), "encrypted");
        assert_eq!(identify("vazio.txt", 0, Some(b"")).kind.id, "empty");
        assert_eq!(identify("x.bmp", 10, None).kind.id, "bmp");
        let mut mbr = vec![0u8; 4096];
        mbr[510] = 0x55;
        mbr[511] = 0xAA;
        mbr[446 + 4] = 7;
        mbr[446 + 8] = 0x80;
        mbr[446 + 12] = 0x10;
        assert_eq!(identify("disco.img", 64 << 20, Some(&mbr)).kind.id, "raw-disk");
        assert_eq!(identify("disco.001", 64 << 20, Some(&mbr)).kind.id, "raw-split");
        assert_eq!(identify("disco.002", 64 << 20, Some(&mbr)).kind.id, "raw-segment");
        let report = identify("relatorio.md", 9000, Some(b"# Relatorio
O ransomware deixou arquivos encrypted; a nota pede bitcoin para decrypt your files via tox id.
"));
        assert!(report.alerts.is_empty());
        assert_eq!(identify("disco.bin", 64 << 20, Some(&mbr)).kind.id, "raw-disk");
    }
}
