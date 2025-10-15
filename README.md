# 🛡️ logcli — Intelligent Log Analysis & Attack Detection Toolkit

**logcli** is a modular command-line tool written in **Python 3** for automated cybersecurity log analysis.  
It’s designed for **security analysts**, **students**, and **SOC engineers** who need to detect brute-force attacks, suspicious login patterns, and web-based intrusions such as **SQL injection (sqlmap)** activity.

The tool supports both **CLI mode** and an **interactive shell** (powered by [`entysec/badges`](https://github.com/EntySec/badges)) for an analyst-friendly experience.

---

## 🚀 Features

### 🔍 Core Analysis
- Parse system and web server log files line by line.
- Detect and **count failed logins** grouped by source IP.
- Identify **possible brute-force attacks** (≥ 5 failed logins within 10 minutes from one IP).
- Generate a **structured report** summarizing all activity.

### 🌐 Web Attack Detection
- Detect **SQL injection probes** (esp. `sqlmap` automated scans) in web access logs.
- Support both strict detection (based on User-Agent) and heuristic detection (`' or 1=1`, `UNION SELECT`, etc.).
- Track IPs, paths, methods, time ranges, and reasons for flagging.

### 🗺️ Geolocation Integration
- Enrich attacker IPs with **country, city, latitude, longitude** via:
  - Local CSV (`ip_geo.csv`)
  - Public API (`ip-api.com`) using `geo-fetch` command
- Render an **ASCII world map** of attacker origins in your terminal.

### 📊 Reporting & Visualization
- Summarize total events, unique IPs, and attack counts.
- View **bar charts** of top attacker IPs.
- Display colored, formatted tables using the Badges library.

### 💻 Interactive Shell
- Run as an interactive terminal with command categories, colored prompts, and shortcuts.
- Includes built-in help, examples, and one-line shortcuts.

---

## 🧩 Installation

```bash
git clone https://github.com/enty8080/logcli.git
cd logcli
pip install -r requirements.txt
````

---

## ⚙️ Usage

### CLI Mode

The tool has multiple subcommands. Use `--help` on any command for options.

#### Parse logs & generate report

```bash
python logcli.py sample.log brute
```

#### Detect brute-force attacks

```bash
python logcli.py sample.log brute
```

#### Detect SQL injection / sqlmap probes

```bash
# Strict (requires UA=sqlmap)
python logcli.py sample.log sqlmap

# Broad: allow heuristics and suspect queries
python logcli.py sample.log sqlmap --no-require-ua --include-suspect
```

#### Geolocate attacker IPs (offline CSV)

```bash
python logcli.py sample.log geo --geo-csv ip_geo.csv --map
```

#### Fetch geolocation automatically from ip-api.com

```bash
python logcli.py sample.log geo-fetch --map
```

---

### Interactive Shell Mode

Launch the full-screen shell:

```bash
python logcli.py shell
```

Example session:

```
LogAnalyzer shell
Type "help" for commands.
logcli> load data/dump.log
[*] Parsing logs...
[+] Parsed 1580 events.
logcli> failed

Failed by IP:

    IP               Count    First                  Last
    198.51.100.99    104      2025-03-10 13:50:42    2025-03-10 17:13:03
    203.0.113.45     99       2025-03-10 13:46:12    2025-03-10 17:12:44
    192.0.2.55       91       2025-03-10 13:48:11    2025-03-10 17:10:47
    198.51.100.33    90       2025-03-10 13:46:34    2025-03-10 17:11:15
    198.51.100.66    89       2025-03-10 13:45:10    2025-03-10 17:10:01
    198.51.100.88    87       2025-03-10 13:47:34    2025-03-10 17:12:12
    198.51.100.77    85       2025-03-10 13:45:16    2025-03-10 17:09:46
    192.0.2.13       84       2025-03-10 13:48:24    2025-03-10 17:11:56
    192.0.2.77       78       2025-03-10 13:45:32    2025-03-10 17:10:23
    203.0.113.46     77       2025-03-10 13:45:56    2025-03-10 17:12:34
    192.0.2.99       77       2025-03-10 13:46:02    2025-03-10 17:12:23
    203.0.113.200    76       2025-03-10 13:46:57    2025-03-10 17:12:56
    198.51.100.22    76       2025-03-10 13:49:25    2025-03-10 17:11:27
    198.51.100.55    71       2025-03-10 13:45:24    2025-03-10 17:09:59
    203.0.113.150    70       2025-03-10 13:45:45    2025-03-10 17:11:19
    203.0.113.100    58       2025-03-10 13:48:09    2025-03-10 17:11:38

logcli> geo-fetch --map
[*] Fetching geodata for 16 IPs (batch size 100)...
[+] Saved geodata CSV to ip_geo.csv

Fetched IP Geodata:

    IP               Country          Lat        Lon         City         ASN    Org
    192.0.2.13
    192.0.2.55
    192.0.2.77
    192.0.2.99
    198.51.100.22    Romania          44.4267    26.1025     Bucharest           TEST-NET-2 RFC5737
    198.51.100.33    Romania          44.4267    26.1025     Bucharest           TEST-NET-2 RFC5737
    198.51.100.55    Romania          44.4267    26.1025     Bucharest           TEST-NET-2 RFC5737
    198.51.100.66    Romania          44.4267    26.1025     Bucharest           TEST-NET-2 RFC5737
    198.51.100.77    Romania          44.4267    26.1025     Bucharest           TEST-NET-2 RFC5737
    198.51.100.88    Romania          44.4267    26.1025     Bucharest           TEST-NET-2 RFC5737
    198.51.100.99    Romania          44.4267    26.1025     Bucharest           TEST-NET-2 RFC5737
    203.0.113.100    United States    40.7127    -74.0059    New York            TEST-NET-3 RFC5737
    203.0.113.150    United States    40.7127    -74.0059    New York            TEST-NET-3 RFC5737
    203.0.113.200    United States    40.7127    -74.0059    New York            TEST-NET-3 RFC5737
    203.0.113.45     United States    40.7127    -74.0059    New York            TEST-NET-3 RFC5737
    203.0.113.46     United States    40.7127    -74.0059    New York            TEST-NET-3 RFC5737

[i]                        . _..::__:  ,-"-"._       |7       ,     _,.__     
       _.___ _ _<_>`!(._`.`-.    /        _._     `_ ,_/  '  '-._.---.-.__
     .{     " " `-==,',._\{  \  / {)     / _ ">_,-' `                .--?_
      \_.:--.       `._ )`^-. "'      , [_/(                       __,/-' 
     '"'     \         "    _L       oD_,--'                )     /. (|   
              |         * ,'         _)_.\\*_<> 6              _,' /  '   
              `.         /          [_/_'` `"(                <'}  )      
               \\    .-. )          /   `-'"..' `:._          _)  '       
        `        \  (  `(          /         `:\  > \  ,-^.  /' '         
                  `._,   ""        |           \`'   \|   ?_)  {\         
                     `=.---.       `._._       ,'     "`  |' ,- '.        
                       |    `-._        |     /          `:`<_|h--._      
                       (        >       .     | ,          `=.__.`-'\     
                        `.     /        |     |{|              ,-.,\     .
                         |   ,'          \   / `'            ,"     \     
                         |  /             |_'                |  __  /     
                         | |                                 '-'  `-'   \.
                         |/                                        "    / 
                         \.                                            '  
logcli> 
```

---

## 🧠 Command Summary

| Command     | Purpose                                             |
| ----------- | --------------------------------------------------- |
| `report`    | Generate a summary of parsed log data               |
| `brute`     | Detect brute-force login attempts                   |
| `geo`       | Enrich IPs with location data from CSV              |
| `geo-fetch` | Fetch IP geolocation from public API (`ip-api.com`) |
| `sqlmap`    | Detect SQLi / sqlmap probes                         |
| `shell`     | Launch interactive TUI shell                        |
| `clear`     | Reset loaded logs                                   |
| `exit`      | Quit the shell                                      |

---

## 📁 Example Files

### Example Log (`sample.log`)

Contains mixed system and web logs:

```
Mar 10 13:45:10 host1 sshd[1933]: Failed password for invalid user ftpuser from 198.51.100.66 port 7722 ssh2
203.0.113.45 - - [10/Mar/2025:13:45:37 +0000] "GET /api/data HTTP/1.1" 200 546 "-" "sqlmap/1.5"
```

### Example Geo CSV (`ip_geo.csv`)

```
ip,country,lat,lon,city,asn,org
198.51.100.66,US,37.751,-97.822,Unknown,AS15169,Google LLC
203.0.113.150,IE,53.3498,-6.2603,Dublin,AS16509,Amazon.com
```

---

## 🌍 Public API Integration

**Geo-Fetch** uses [ip-api.com](https://ip-api.com/docs/api:batch) free endpoint (no API key) for batch IP geolocation.
It automatically throttles requests to respect rate limits.

```bash
python logcli.py sample.log geo-fetch --out-csv ip_geo.csv --map
```

---

## 🧪 Example Output

```
[*] Parsing logs...
[+] Parsed 1580 events.
[*] Fetching geodata for 16 IPs via ip-api batch...
[+] Saved geodata CSV to ip_geo.csv

Fetched IP Geodata:

    IP               Country          Lat        Lon         City         ASN    Org
    192.0.2.13
    192.0.2.55
    192.0.2.77
    192.0.2.99
    198.51.100.22    Romania          44.4267    26.1025     Bucharest           TEST-NET-2 RFC5737
    198.51.100.33    Romania          44.4267    26.1025     Bucharest           TEST-NET-2 RFC5737
    198.51.100.55    Romania          44.4267    26.1025     Bucharest           TEST-NET-2 RFC5737
    198.51.100.66    Romania          44.4267    26.1025     Bucharest           TEST-NET-2 RFC5737
    198.51.100.77    Romania          44.4267    26.1025     Bucharest           TEST-NET-2 RFC5737
    198.51.100.88    Romania          44.4267    26.1025     Bucharest           TEST-NET-2 RFC5737
    198.51.100.99    Romania          44.4267    26.1025     Bucharest           TEST-NET-2 RFC5737
    203.0.113.100    United States    40.7127    -74.0059    New York            TEST-NET-3 RFC5737
    203.0.113.150    United States    40.7127    -74.0059    New York            TEST-NET-3 RFC5737
    203.0.113.200    United States    40.7127    -74.0059    New York            TEST-NET-3 RFC5737
    203.0.113.45     United States    40.7127    -74.0059    New York            TEST-NET-3 RFC5737
    203.0.113.46     United States    40.7127    -74.0059    New York            TEST-NET-3 RFC5737

[i]                        . _..::__:  ,-"-"._       |7       ,     _,.__     
       _.___ _ _<_>`!(._`.`-.    /        _._     `_ ,_/  '  '-._.---.-.__
     .{     " " `-==,',._\{  \  / {)     / _ ">_,-' `                .--?_
      \_.:--.       `._ )`^-. "'      , [_/(                       __,/-' 
     '"'     \         "    _L       oD_,--'                )     /. (|   
              |         * ,'         _)_.\\*_<> 6              _,' /  '   
              `.         /          [_/_'` `"(                <'}  )      
               \\    .-. )          /   `-'"..' `:._          _)  '       
        `        \  (  `(          /         `:\  > \  ,-^.  /' '         
                  `._,   ""        |           \`'   \|   ?_)  {\         
                     `=.---.       `._._       ,'     "`  |' ,- '.        
                       |    `-._        |     /          `:`<_|h--._      
                       (        >       .     | ,          `=.__.`-'\     
                        `.     /        |     |{|              ,-.,\     .
                         |   ,'          \   / `'            ,"     \     
                         |  /             |_'                |  __  /     
                         | |                                 '-'  `-'   \.
                         |/                                        "    / 
                         \.                                            '  
```

---

## 📘 Project Structure

```
logcli/
│
├── logashka/log_analyzer.py     # Core LogAnalyzer class (no I/O)
├── logcli.py                    # Command-line interface
├── README.md
└── requirements.txt
```