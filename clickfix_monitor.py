import re
import csv
import time
from datetime import datetime
import win32evtlog
import win32evtlogutil

# Ajuste: padrões defensivos para flaggar execuções comuns em "ClickFix"/comando colado
SUSPICIOUS_PATTERNS = [
    r"\bpowershell(\.exe)?\b",
    r"\bcmd(\.exe)?\b",
    r"\bmshta(\.exe)?\b",
    r"\bwscript(\.exe)?\b|\bcscript(\.exe)?\b",
    r"\brundll32(\.exe)?\b",
    r"\bcertutil(\.exe)?\b.*\b-urlcache\b|\bcertutil(\.exe)?\b.*\b-decode\b",
    r"\b(iex|invoke-expression)\b",
    r"\b(invoke-webrequest|iwr|wget|curl)\b",
    r"\b(downloadstring|downloadfile)\b",
    r"\b-frombase64string\b|\b-enc\b|\b-encodedcommand\b",
    r"\bhttp(s)?://\S+",
]

REGEX = re.compile("|".join(SUSPICIOUS_PATTERNS), re.IGNORECASE)

ALERT_CSV = "alerts_clickfix.csv"

def write_alert(row: dict):
    header = ["timestamp", "computer", "event_id", "account", "process", "commandline", "raw_excerpt"]
    file_exists = False
    try:
        with open(ALERT_CSV, "r", encoding="utf-8"):
            file_exists = True
    except FileNotFoundError:
        file_exists = False

    with open(ALERT_CSV, "a", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=header)
        if not file_exists:
            w.writeheader()
        w.writerow({k: row.get(k, "") for k in header})

def safe_str(x):
    return "" if x is None else str(x)

def extract_strings(evt):
    # Strings do evento (varia por SO/políticas). Mantém defensivo e resiliente.
    try:
        return [safe_str(s) for s in evt.StringInserts] if evt.StringInserts else []
    except Exception:
        return []

def find_best_fields(strings):
    """
    Para o 4688 (Process Creation), o formato pode variar.
    Aqui tentamos inferir:
      - account (Subject)
      - process (New Process Name)
      - commandline (Process Command Line) quando disponível
    Se não achar certinho, ainda alertamos com trecho cru.
    """
    joined = " | ".join(strings)

    # Heurísticas: procura por caminhos típicos e por "Command Line"
    process = ""
    commandline = ""

    # Tenta pegar primeiro executável com .exe
    m = re.search(r"([A-Z]:\\[^|]*?\.(exe|EXE))", joined)
    if m:
        process = m.group(1)

    # Command line costuma aparecer como campo; se não, usa o joined
    # Procura por indicadores comuns na string
    m2 = re.search(r"(?:Command Line|Linha de comando)\s*:\s*(.+)", joined, re.IGNORECASE)
    if m2:
        commandline = m2.group(1).strip()

    # Conta: tenta achar algo que pareça usuário domínio\usuário
    account = ""
    m3 = re.search(r"([A-Za-z0-9._-]+\\[A-Za-z0-9._-]+)", joined)
    if m3:
        account = m3.group(1)

    return account, process, commandline, joined

def monitor_security_log(poll_seconds=5, lookback_events=200):
    server = "localhost"
    logtype = "Security"
    hand = win32evtlog.OpenEventLog(server, logtype)

    flags = win32evtlog.EVENTLOG_BACKWARDS_READ | win32evtlog.EVENTLOG_SEQUENTIAL_READ

    print("Monitorando log Security (4688) e procurando padrões suspeitos...")
    print(f"Salvando alertas em: {ALERT_CSV}")

    while True:
        try:
            events = win32evtlog.ReadEventLog(hand, flags, 0)
            if not events:
                time.sleep(poll_seconds)
                continue

            # Olha um lote pequeno para não ficar pesado
            for evt in events[:lookback_events]:
                event_id = evt.EventID & 0xFFFF
                if event_id != 4688:
                    continue

                strings = extract_strings(evt)
                account, process, commandline, raw = find_best_fields(strings)

                
                haystack = f"{process} {commandline} {raw}"
                if REGEX.search(haystack):
                    ts = datetime.fromtimestamp(int(evt.TimeGenerated)).isoformat()
                    computer = safe_str(evt.ComputerName)

                    alert = {
                        "timestamp": ts,
                        "computer": computer,
                        "event_id": str(event_id),
                        "account": account,
                        "process": process,
                        "commandline": commandline,
                        "raw_excerpt": raw[:500],
                    }

                    print("\nALERTA: possível execução suspeita (padrão ClickFix/OCRFix)")
                    print(f"- Data/Hora: {ts}")
                    print(f"- Máquina: {computer}")
                    print(f"- Conta: {account}")
                    print(f"- Processo: {process}")
                    if commandline:
                        print(f"- Linha de comando: {commandline}")

                    write_alert(alert)

            time.sleep(poll_seconds)

        except Exception as e:
            print(f"Erro ao ler log: {e}")
            time.sleep(poll_seconds)

if __name__ == "__main__":
    monitor_security_log()