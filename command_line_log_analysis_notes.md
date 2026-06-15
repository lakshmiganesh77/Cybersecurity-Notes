# Command Line Log Analysis (Linux / Kali Linux)

---

## 1. Topic Overview

**Command Line Log Analysis** is the practice of using terminal tools on Linux (Ubuntu, Kali Linux, etc.) to read, filter, search, and summarize log files in order to understand what happened on a system or web server.

**Why it is important:**
Logs are one of the most important sources of evidence in cybersecurity. Every request to a website, every login attempt, and every action on a server is usually recorded somewhere. If you know how to read and filter these logs quickly from the command line, you can detect attacks, investigate incidents, and confirm whether a system has been compromised — often before any expensive security tool even raises an alert.

**Where it is used:**
- Security Operations Centers (SOC) for monitoring and triage
- Incident Response (IR) when investigating a breach
- Penetration testing labs to confirm whether an attack (e.g., brute force, scanning) actually succeeded
- System administration to debug issues or check for unusual activity

**Why security professionals care:**
Command line tools (`cat`, `grep`, `awk`, `cut`, `sort`, `uniq`, `wc`, etc.) are available on almost every Linux system by default — no extra software needed. They are fast, scriptable, and can process huge log files (millions of lines) in seconds. Knowing these tools is a core "blue team" / log analysis skill tested in real jobs, CTFs, and certifications (Security+, CySA+, eJPT, etc.).

---

## 2. Core Concepts

**What is a log file?**
A log file is a plain text file where a system or application automatically writes a record of events as they happen — for example, every time someone visits a web page, logs in, or triggers an error. Each line in the file usually represents one event.

**What is `access.log`?**
`access.log` is a log file created by web servers (like Apache or Nginx). It records every HTTP request made to the server: who made the request (IP address), what they asked for (URL/page), when they asked for it (timestamp), how the server responded (status code), and what tool/browser they used (User-Agent).

**Apache/Nginx "Combined Log Format" — field breakdown:**
A typical access log line looks like this:

```
91.201.44.77 - - [15/Jun/2026:09:00:17 +0530] "POST /login HTTP/1.1" 401 512 "-" "Mozilla/5.0 (Hydra)"
```

| Part | Example | Meaning |
|---|---|---|
| Client IP | `91.201.44.77` | The IP address of whoever made the request |
| Identity (`%l`) | `-` | Identd info, almost always `-` (unused) |
| Authenticated user (`%u`) | `-` | Username if HTTP authentication was used, else `-` |
| Timestamp | `[15/Jun/2026:09:00:17 +0530]` | Date, time, and timezone offset of the request |
| Request line | `"POST /login HTTP/1.1"` | HTTP method, requested path, and protocol version |
| Status code | `401` | The HTTP response code returned by the server |
| Response size | `512` | Size of the response in bytes |
| Referrer | `"-"` | The page the visitor came from (if any) |
| User-Agent | `"Mozilla/5.0 (Hydra)"` | The browser/tool that made the request |

**What is an HTTP status code?**
A status code is a 3-digit number the server sends back to tell the client what happened to their request. Important ones for security analysis:

- `200` – OK (request succeeded)
- `302` – Redirect (e.g., after logout, redirected to another page)
- `401` – Unauthorized (login/authentication failed)
- `403` – Forbidden (server understood the request but refused — often "access denied")
- `404` – Not Found (the requested resource does not exist)

**What is a User-Agent?**
The User-Agent is a text string sent by the client that identifies what software made the request — e.g., a browser like Chrome/Firefox, an API tool like Postman, or an attack tool like Hydra or Nmap. Attackers often forget to hide or change this, which makes it a useful clue.

**What is "authenticated access" vs "unauthenticated access" in logs?**
- **Unauthenticated/failed access** → status code `401` (login attempt failed, wrong credentials).
- **Authenticated/successful access** → status code `200` on a login-related request (e.g., `POST /login` returning `200` means the credentials were accepted).

**What is a brute-force attack (in log terms)?**
A brute-force attack appears in logs as **many repeated `POST` requests to a login page from the same IP**, almost always returning `401` (failed), until eventually one request returns `200` (success) — meaning the attacker guessed the correct password.

**What is reconnaissance/scanning (in log terms)?**
Reconnaissance appears as many requests to **different, often sensitive, paths** (e.g., `/admin`, `/.git`, `/.env`, `/phpmyadmin`, `/backup.zip`, `/config.php`) in quick succession, usually returning `403` or `404`, often from automated tools like `Nmap Scripting Engine` or `curl`.

---

## 3. Tools Used

### Linux Terminal (Bash Shell)

- **Tool Purpose:** The command-line interface used to run all the commands below on Ubuntu/Kali Linux.
- **Where It Is Used:** Directly on the operating system, via a terminal application.
- **Why It Is Used:** It allows fast, repeatable, scriptable analysis of text-based log files without needing a GUI tool.
- **Important Features:** Pipes (`|`) let you chain multiple commands together so the output of one becomes the input of the next.
- **Security Relevance:** Almost every Linux server has a terminal available — this makes these skills usable in real incident response, even when no SIEM or GUI tool is installed.

### Core Linux Text-Processing Utilities

These are small, single-purpose programs (`cat`, `head`, `tail`, `wc`, `cut`, `sort`, `uniq`, `grep`, `awk`) that each do one job well, and are combined using pipes to build powerful analysis "one-liners." They are explained individually in the Commands Section below.

---

## 4. Commands Section

### `ls -lh access.log`
- **Purpose:** Check the file's size, permissions, owner, and last modified date.
- **Syntax Breakdown:** `ls` lists file information; `-l` = long listing format; `-h` = human-readable sizes (e.g., KB/MB instead of raw bytes).
- **Important Flags:** `-l` (long format), `-h` (human-readable).
- **Example Usage:** `ls -lh access.log`
- **Example Output:** `-rw-r--r-- 1 user user 4.2K Jun 15 09:05 access.log`
- **Analysis:** Knowing the file size helps you decide whether `cat` (safe for small files) or `less`/filtering commands (better for large files) should be used.
- **Security Relevance:** A sudden, unexpected increase in log file size can itself be a sign of unusual activity (e.g., a scan generating thousands of requests).
- **Analyst Notes:** Always check file size before opening a log directly — opening a multi-GB log with `cat` can flood your terminal.

---

### `wc`, `wc -l`, `wc -w`, `wc -c`
- **Purpose:** Count lines, words, and characters/bytes in a file.
- **Syntax Breakdown:** `wc` (word count) by default prints lines, words, and bytes.
- **Important Flags:**
  - `-l` → count lines only (= number of log entries)
  - `-w` → count words only
  - `-c` → count bytes/characters
- **Example Usage:** `wc -l access.log`
- **Example Output:** `30 access.log` (30 total log entries in the sample file)
- **Analysis:** `wc -l` is the fastest way to know how many requests/events are in the log — a sudden spike in line count over time can indicate an attack in progress.
- **Security Relevance:** Useful as a baseline metric — e.g., "this server normally logs ~500 requests/hour; today it logged 50,000."
- **Analyst Notes:** Combine with `grep` (e.g., `grep "401" access.log | wc -l`) to count specific types of events.

---

### `head`, `head -n 1`
- **Purpose:** View the first lines of a file.
- **Syntax Breakdown:** `head` shows the first 10 lines by default; `-n 1` shows only 1 line.
- **Important Flags:** `-n <number>` → specify how many lines to show.
- **Example Usage:** `head -n 1 access.log`
- **Example Output:** `45.88.12.100 - - [15/Jun/2026:09:00:01 +0530] "GET / HTTP/1.1" 200 4521 "-" "Mozilla/5.0 Chrome/137.0"`
- **Analysis:** Shows the **earliest** logged event — useful for finding the start time of the log/incident window.
- **Security Relevance:** Helps establish the start of a timeline during an investigation.
- **Analyst Notes:** Useful for quickly checking the log format before writing more complex commands.

---

### `tail`, `tail -n 1`
- **Purpose:** View the last lines of a file.
- **Syntax Breakdown:** `tail` shows the last 10 lines by default; `-n 1` shows only the last 1 line.
- **Important Flags:** `-n <number>`, and `-f` (not in your notes, but commonly used to "follow"/live-watch a growing log file).
- **Example Usage:** `tail -n 1 access.log`
- **Example Output:** `103.21.244.15 - - [15/Jun/2026:09:01:45 +0530] "GET /cart HTTP/1.1" 200 2300 "-" "Mozilla/5.0 Chrome/137.0"`
- **Analysis:** Shows the **most recent** logged event — useful for finding the end time of the log window, or checking if an attack is still ongoing.
- **Security Relevance:** Establishes the end of an investigation timeline.
- **Analyst Notes:** `tail -f access.log` (live-follow mode) is commonly used to monitor logs in real time during an active incident.

---

### `cat access.log`
- **Purpose:** Print the entire contents of the file to the screen.
- **Syntax Breakdown:** `cat` (short for "concatenate") simply outputs file contents.
- **Example Usage:** `cat access.log`
- **Analysis:** Good for small files only; for large files this floods the terminal and is hard to read.
- **Security Relevance:** Often the first command run to get a quick "first look" at a log file.
- **Analyst Notes:** Avoid using `cat` on large production logs — use `less` or filtering commands instead.

---

### `more access.log` and `less access.log`
- **Purpose:** View file contents one screen at a time (pagination), instead of dumping everything at once.
- **Syntax Breakdown:** Both are "pagers." `more` only allows scrolling forward; `less` allows scrolling both forward and backward, and supports searching with `/`.
- **Example Usage:** `less access.log`
- **Analysis:** `less` is generally preferred over `more` because it's more flexible (can search, scroll up/down, jump to end with `G`).
- **Security Relevance:** Lets you manually read through large logs without overwhelming the terminal — useful for manual review during an investigation.
- **Analyst Notes:** Inside `less`, press `/keyword` to search for a term (e.g., `/401`), and `q` to quit.

---

### `cut -d " " -f 1` (and `-f 7`, `-f 1,7,9`)
- **Purpose:** Extract specific "columns" (fields) from each line of the log, based on a delimiter.
- **Syntax Breakdown:** `cut` splits each line using a delimiter and prints only the chosen field(s).
- **Important Flags:**
  - `-d " "` → use a space as the delimiter (since log fields are space-separated)
  - `-f <number>` → which field(s) to print. Multiple fields use commas, e.g., `-f 1,7,9` (your notes wrote `-f 1 7 9` — the correct syntax requires commas: `-f 1,7,9`)
- **Example Usage:** `cut -d " " -f 1 access.log`
- **Example Output:** `91.201.44.77`
- **Actual Observation:** Counting fields by spaces for a sample line shows: field 1 = client IP, field 7 = the requested path (e.g., `/login`), field 9 = HTTP status code.
- **Analysis:** This lets you pull out just the IP addresses, just the URLs requested, or just the status codes, for further analysis.
- **Security Relevance:** Extracting IPs is the first step toward identifying which clients are making the most (or most suspicious) requests.
- **Analyst Notes:** **Correction:** the correct syntax is `cut -d " " -f 1,7,9` (comma-separated, no spaces between numbers).

---

### `cut ... | sort` and `cut ... | sort | uniq`
- **Purpose:** Get a sorted list of unique IP addresses (or any other field) from the log.
- **Syntax Breakdown:** `sort` arranges lines alphabetically/numerically; `uniq` removes consecutive duplicate lines (which is why `sort` must come *before* `uniq`).
- **Example Usage:** `cut -d " " -f 1 access.log | sort | uniq`
- **Example Output:** A list of every distinct IP that appears in the log (e.g., `45.88.12.100`, `91.201.44.77`, `103.21.244.15`, `172.64.120.33`, `198.51.100.42`).
- **Analysis:** Gives you a clean list of "who talked to this server" — your starting point for investigating each IP individually.
- **Security Relevance:** The first step in identifying all distinct clients/visitors for further IP reputation checks (WHOIS, Talos, AbuseIPDB).
- **Analyst Notes:** `uniq` only removes *adjacent* duplicates — always `sort` first.

---

### `cut ... | sort | uniq -c` and `... | sort -nr`
- **Purpose:** Count how many times each unique value (e.g., each IP) appears, then sort by that count from highest to lowest.
- **Syntax Breakdown:** `uniq -c` prefixes each unique line with a count of how many times it occurred; `sort -nr` sorts numerically (`-n`) in reverse/descending order (`-r`).
- **Important Flags:** `-c` (count), `-n` (numeric sort), `-r` (reverse/descending).
- **Example Usage:** `cut -d " " -f 1 access.log | sort | uniq -c | sort -nr`
- **Example Output (based on sample data):**
  ```
  17 91.201.44.77
   5 198.51.100.42
   4 172.64.120.33
   2 103.21.244.15
   2 45.88.12.100
  ```
- **Analysis:** Instantly shows which IP made the most requests — `91.201.44.77` stands out with by far the most activity (more than half of all 30 requests), which is a strong indicator it's worth investigating.
- **Security Relevance:** A single IP generating an unusually high number of requests in a short time window is one of the most common indicators of brute-force attacks or scanning.
- **Analyst Notes:** This is one of the most useful one-liners in log analysis — memorize it.

---

### `... | grep -v " 1 "` (filter out one-time visitors)
- **Purpose:** Remove entries that occurred only once, to focus on IPs/values that appear repeatedly.
- **Syntax Breakdown:** `grep -v` prints lines that **do NOT** match the given pattern.
- **Important Flags:** `-v` → invert match (exclude instead of include).
- **Example Usage:** `cut -d " " -f 1 access.log | sort | uniq -c | grep -v " 1 " | sort -nr`
- **Analysis:** Filters out "noise" — IPs that visited only once are usually normal/legitimate traffic; IPs that show up many times deserve closer attention.
- **Security Relevance:** Helps an analyst quickly cut down a long list of IPs to just the ones worth investigating.
- **Analyst Notes:** Be careful — the pattern `" 1 "` only matches if the count is exactly the single digit `1` surrounded by spaces (e.g., from `uniq -c` output like `   1 1.2.3.4`). It would not correctly exclude counts like `11` because `"11"` does not contain `" 1 "` as a substring in the same way — but in this case it works because `uniq -c` output is right-aligned with spaces, so double check results manually for accuracy.

---

### Checking an IP address using WHOIS / Threat Intelligence
- **Purpose:** Once a suspicious IP is identified (e.g., `91.201.44.77`), look it up using external intelligence sources to learn who owns it, where it's located, and whether it has a bad reputation.
- **Procedure:** Copy the IP address and either run a `whois` lookup in the terminal, or paste it into an online tool such as Cisco Talos Intelligence, AbuseIPDB, or VirusTotal.
- **Analysis:** This step turns a "raw IP" into useful context — e.g., "this IP belongs to a known hosting provider commonly abused for attacks" or "this IP has been reported for brute-force attempts before."
- **Security Relevance:** Confirms whether the suspicious activity seen in the logs matches a known pattern of malicious behavior elsewhere on the internet.
- **Analyst Notes:** This is covered in detail in **Section 8 (External Intelligence Section)**.

---

### `cut -d " " -f 6` — ⚠️ Corrected: Extracting the User-Agent
- **Purpose:** Your notes attempted to extract the User-Agent string using `cut -d " " -f 6`.
- **Correction needed:** Field 6 (when splitting by spaces) is actually the start of the HTTP request line (e.g., `"GET`), **not** the User-Agent. User-Agent strings contain spaces (e.g., `Mozilla/5.0 Chrome/137.0`), so simple space-based `cut` cannot reliably extract them.
- **Correct Command:** Use double-quote (`"`) as the delimiter instead of space:
  ```
  awk -F'"' '{print $6}' access.log
  ```
- **Syntax Breakdown:** `-F'"'` tells `awk` to split each line by the `"` character. The User-Agent is always the text inside the **last pair of quotes**, which becomes field 6 after splitting by `"`.
- **Example Output:** `Mozilla/5.0 Chrome/137.0`, `Mozilla/5.0 (Hydra)`, `Nmap Scripting Engine`, `curl/8.8.0`, `PostmanRuntime/7.43.0`
- **Then count them:** `awk -F'"' '{print $6}' access.log | sort | uniq -c | sort -nr`
- **Example Output (counts based on full 30-line log):**
  ```
   9 Mozilla/5.0 (Hydra)
   5 Nmap Scripting Engine
   5 PostmanRuntime/7.43.0
   4 Mozilla/5.0 Firefox/140.0
   4 Mozilla/5.0 Chrome/137.0
   3 curl/8.8.0
  ```
- **Analysis:** Shows every distinct "client type" that accessed the server — real browsers (Chrome, Firefox) vs. tools (curl, Postman) vs. attack tools (Hydra, Nmap Scripting Engine).
- **Security Relevance:** Attack tools often leave their default User-Agent unchanged, making this one of the easiest ways to spot automated attacks.
- **Analyst Notes:** This is the corrected version of the command in your notes — the original `cut -d " " -f 6` would not work as intended.

---

### `grep "Hydra" access.log`
- **Purpose:** Find all log lines containing the word "Hydra" (a popular brute-force tool).
- **Syntax Breakdown:** `grep "pattern" file` searches for lines containing the pattern.
- **Example Usage:** `grep "Hydra" access.log`
- **Example Output:** All lines from IP `91.201.44.77` with User-Agent `Mozilla/5.0 (Hydra)`.
- **Analysis:** Confirms that the THC-Hydra brute-forcing tool was used against this server.
- **Security Relevance:** Directly identifies the tool and source of a brute-force attack.
- **Analyst Notes:** Real attackers may spoof the User-Agent to hide tool usage — don't rely on this alone, but it's a strong first clue.

---

### `grep "/admin" access.log`
- **Purpose:** Find all requests to the `/admin` path.
- **Example Usage:** `grep "/admin" access.log`
- **Example Output:** Two `403 Forbidden` requests to `/admin` from `91.201.44.77` using `curl/8.8.0`.
- **Analysis:** Shows the attacker attempted to access an admin panel after logging in — likely trying to escalate privileges or find a management interface.
- **Security Relevance:** Repeated `/admin` access attempts, especially after a successful login, indicate post-compromise privilege escalation attempts.
- **Analyst Notes:** The `403` status confirms the request was blocked — the admin path likely exists but access was denied at this point.

---

### `grep " 401 " access.log`
- **Purpose:** Find all requests that resulted in `401 Unauthorized` (failed login/authentication).
- **Example Usage:** `grep " 401 " access.log`
- **Example Output:** Multiple `POST /login` and `POST /api/login` requests returning `401`.
- **Analysis:** Each `401` represents one failed login attempt — counting these per IP reveals brute-force activity.
- **Security Relevance:** A high count of `401`s from a single IP in a short time = classic brute-force signature.
- **Analyst Notes:** Combine with `wc -l` to get a quick count: `grep " 401 " access.log | wc -l`.

---

### `grep " 200 " access.log`
- **Purpose:** Find all successful requests (`200 OK`).
- **Example Usage:** `grep " 200 " access.log`
- **Analysis:** Useful to identify which requests succeeded — especially important to spot a `200` on a login endpoint right after a series of `401`s, which indicates a **successful brute-force compromise**.
- **Security Relevance:** A `200` on `POST /login` or `POST /api/login` following repeated `401`s is the single most important "smoking gun" line in this entire log.
- **Analyst Notes:** Always check the line immediately *after* a series of `401`s.

---

### `awk '{print $1}' access.log | sort | uniq -c`
- **Purpose:** Print the first field (IP address) of every line, then count how many times each IP appears.
- **Syntax Breakdown:** `awk '{print $1}'` prints the first whitespace-separated field of each line — functionally similar to `cut -d " " -f 1` here.
- **Example Usage:** `awk '{print $1}' access.log | sort | uniq -c`
- **Analysis:** Same result as the `cut`-based command earlier — `awk` is a more powerful alternative to `cut` for this kind of field extraction.
- **Security Relevance:** Reinforces IP frequency analysis using a different (and often more flexible) tool.
- **Analyst Notes:** `awk` becomes essential when fields contain spaces (like User-Agent), where `cut` falls short.

---

### `grep "Nmap" access.log` / `grep "Nmap Scripting Engine" access.log`
- **Purpose:** Find all requests made by the Nmap Scripting Engine (NSE), a tool used for network/vulnerability scanning.
- **Example Usage:** `grep "Nmap Scripting Engine" access.log`
- **Example Output:** Multiple `404 Not Found` requests to `/phpmyadmin`, `/.git`, `/.env`, `/backup.zip`, `/config.php`.
- **Analysis:** This shows automated scanning for commonly sensitive/leaky files and paths — a classic reconnaissance technique.
- **Security Relevance:** Even though all these returned `404` (not found), the *attempt* itself shows the attacker is actively probing for sensitive files that, if present, could leak credentials or source code.
- **Analyst Notes:** `404` here is "good news" (the files don't exist), but the scanning pattern itself should be logged as reconnaissance activity in your investigation notes.

---

### `grep "Mozilla/5.0 (Hydra)" access.log | awk '{print $1}'` and `| sort | uniq -c`
- **Purpose:** Identify which IP address(es) used the Hydra tool.
- **Example Usage:** `grep "Mozilla/5.0 (Hydra)" access.log | awk '{print $1}' | sort | uniq -c`
- **Example Output:** `9 91.201.44.77`
- **Analysis:** Confirms a single IP (`91.201.44.77`) was responsible for all 9 Hydra-tagged requests (note: the later `/admin`/`/server-status` requests from this same IP used `curl`, not Hydra, and the Nmap requests used a different User-Agent again — see note below).
- **Security Relevance:** Pinpoints the exact source of the brute-force attack for blocking/reporting.
- **Analyst Notes:** Single-IP attribution makes this easy to block via firewall rules.

---

### `grep "Mozilla/5.0 (Hydra)" access.log | awk '{print $9}'` — Response codes for Hydra requests
- **Purpose:** Show the HTTP status code for every request made using the Hydra User-Agent.
- **Example Usage:** `grep "Mozilla/5.0 (Hydra)" access.log | awk '{print $9}'`
- **Example Output:** `200, 401, 401, 401, 401, 401, 200, 200, 200`
- **Analysis:** Reading this sequence in order: the **first `200`** is simply loading the `/login` page (`GET /login`). Then come **five `401`s** (failed `POST /login` attempts), followed by a **`200`** (the 6th `POST /login` succeeds — brute-force compromise). The final two `200`s are the attacker browsing `/dashboard` and `/profile` as the now-authenticated user. So out of 9 Hydra-tagged requests: 1 page load, 5 failed logins, 1 successful login, 2 authenticated page views.
- **Security Relevance:** This is direct evidence of a **successful brute-force compromise**.
- **Analyst Notes:** This single command line is arguably the most important finding in the entire investigation.

---

### `grep "Mozilla/5.0 (Hydra)" access.log | awk '$9>200'` — ⚠️ Corrected
- **Purpose:** Your notes attempted to find Hydra-related requests where the status code is greater than 200.
- **Correction needed:** Your notes had a stray/duplicate quote (`grep ""Mozilla/5.0 (Hydra)"...`) — the correct command removes the extra quote:
  ```
  grep "Mozilla/5.0 (Hydra)" access.log | awk '$9>200'
  ```
- **Syntax Breakdown:** `awk '$9>200'` prints only lines where field 9 (the status code) is numerically greater than 200 — this would match `302`, `401`, `403`, `404`, etc., but exclude `200` itself.
- **Analysis:** For the Hydra IP, this would return all the `401` (failed login) and `403` (forbidden admin access) lines — i.e., everything *except* the successful login.
- **Security Relevance:** A quick way to separate "successful" vs "failed/blocked" requests from a suspicious source.
- **Analyst Notes:** Corrected syntax shown above — the original command had a duplicated `"` character before `Mozilla`.

---

### `grep "(time-stamp)" access.log` and `| grep -v "login.php"`
- **Purpose:** Search for log entries around a specific timestamp, and exclude entries related to `login.php`.
- **Syntax Breakdown:** `(time-stamp)` is a placeholder — you would replace it with an actual timestamp pattern from the log, e.g., `grep "09:00:1" access.log` to find all events between 09:00:10–09:00:19.
- **Example Usage:** `grep "09:00:" access.log | grep -v "login.php"`
- **Analysis:** Useful for narrowing down activity to a specific time window (e.g., "what else happened in the same minute as the brute-force attack?") while filtering out expected/known traffic.
- **Security Relevance:** Time-based filtering is essential for building an attack timeline and correlating multiple events.
- **Analyst Notes:** **Correction:** your note has an unclosed quote (`grep -v "login.php`) — make sure to close the quote: `grep -v "login.php"`.

---

## 5. Hands-On Lab

### Lab Title
**Investigating a Brute-Force Login and Reconnaissance Attack via Apache `access.log` Analysis**

### Lab Objective
To analyze a sample Apache `access.log` file using only command-line tools (Kali Linux/Ubuntu) in order to: identify the busiest/most suspicious IP addresses, detect a successful brute-force login attack, identify post-login reconnaissance/privilege-escalation attempts, and identify automated scanning activity.

### Lab Environment
- **Operating System:** Kali Linux (or Ubuntu)
- **Tools Used:** Bash terminal — `ls`, `wc`, `head`, `tail`, `cat`, `more`, `less`, `cut`, `sort`, `uniq`, `grep`, `awk`
- **Files Used:** `access.log` (sample Apache combined-format log, 30 entries)
- **Target System (if applicable):** A sample web application logging requests for paths such as `/`, `/login`, `/dashboard`, `/profile`, `/admin`, `/api/login`, `/api/users`, etc.

### Lab Scenario
This is a **log analysis investigation**. A web server's `access.log` file is provided. The goal is to determine, using only the command line, whether the server has been attacked — and if so, by whom, how, and what they did after gaining access.

### Lab Procedure

1. **Step Number:** 1
   **Action Performed:** Check the log file's size before analysis.
   **Command Used:** `ls -lh access.log`
   **Observation:** File is small (a few KB), safe to view directly.
   **Analysis:** Confirms it's safe to use `cat`/`wc` on this file without flooding the terminal.
   **Why This Step Was Performed:** To decide which viewing tools are appropriate for the file size.

2. **Step Number:** 2
   **Action Performed:** Count the total number of log entries.
   **Command Used:** `wc -l access.log`
   **Observation:** 30 lines total.
   **Analysis:** Establishes the total scope of the investigation — 30 events to review.
   **Why This Step Was Performed:** To know how much data needs to be analyzed.

3. **Step Number:** 3
   **Action Performed:** View the first and last entries to establish a time window.
   **Command Used:** `head -n 1 access.log` and `tail -n 1 access.log`
   **Observation:** Logs span from `09:00:01` to `09:01:45` on `15/Jun/2026`.
   **Analysis:** The entire incident takes place within roughly **1 minute 45 seconds** — a very fast, automated attack.
   **Why This Step Was Performed:** To establish the timeline boundaries for the investigation.

4. **Step Number:** 4
   **Action Performed:** Identify the most active IP addresses.
   **Command Used:** `cut -d " " -f 1 access.log | sort | uniq -c | sort -nr`
   **Observation:**
   ```
   17 91.201.44.77
    5 198.51.100.42
    4 172.64.120.33
    2 103.21.244.15
    2 45.88.12.100
   ```
   **Analysis:** `91.201.44.77` is responsible for more than half (17 of 30) of all traffic in under 2 minutes — immediately stands out as the primary suspect.
   **Why This Step Was Performed:** To prioritize which IP to investigate first.

5. **Step Number:** 5
   **Action Performed:** Identify the User-Agent strings used by each client.
   **Command Used:** `awk -F'"' '{print $6}' access.log | sort | uniq -c | sort -nr`
   **Observation:**
   ```
    9 Mozilla/5.0 (Hydra)
    5 Nmap Scripting Engine
    5 PostmanRuntime/7.43.0
    4 Mozilla/5.0 Firefox/140.0
    4 Mozilla/5.0 Chrome/137.0
    3 curl/8.8.0
   ```
   **Analysis:** Three distinct attack-tool/scanner signatures appear: **"Hydra"** (brute-force tool), **"curl"** (used for manual admin-path probing), and **"Nmap Scripting Engine"** (scanner) — all used by the same IP (`91.201.44.77`), one after another.
   **Why This Step Was Performed:** To confirm whether automated attack tools were used, not just a human user.

6. **Step Number:** 6
   **Action Performed:** Investigate the Hydra activity in detail.
   **Command Used:**
   ```
   grep "Mozilla/5.0 (Hydra)" access.log | awk '{print $1, $7, $9}'
   ```
   **Observation:** All 9 requests come from `91.201.44.77`: `GET /login` (`200` — loading the login page), then `POST /login` ×5 (`401` — failed attempts), then `POST /login` (`200` — successful login on the 6th try), then `GET /dashboard` (`200`) and `GET /profile` (`200`).
   **Analysis:** A clear **brute-force-then-access** pattern: load login page → 5 failed login attempts → 1 successful login → access to dashboard and profile pages as the now-authenticated user.
   **Why This Step Was Performed:** To confirm the brute-force attack succeeded and to see what the attacker did immediately afterward.

6b. **Step Number:** 6b
   **Action Performed:** Investigate the follow-up `curl` activity from the same IP.
   **Command Used:**
   ```
   grep "curl/8.8.0" access.log | awk '{print $1, $7, $9}'
   ```
   **Observation:** Still `91.201.44.77`, now switching to `curl/8.8.0`: `GET /admin` (`403`) ×2, then `GET /server-status` (`403`).
   **Analysis:** After successfully logging in via the browser/session (Hydra session), the attacker switches tools to `curl` to probe for an admin panel and the server status page — both blocked (`403`), meaning they exist but the attacker's account lacks permission.
   **Why This Step Was Performed:** To see what the attacker tried immediately after gaining access but before scanning began.

7. **Step Number:** 7
   **Action Performed:** Investigate the Nmap scanning activity.
   **Command Used:** `grep "Nmap Scripting Engine" access.log`
   **Observation:** Same IP (`91.201.44.77`) sends requests to `/phpmyadmin`, `/.git`, `/.env`, `/backup.zip`, `/config.php` — all returning `404`.
   **Analysis:** After the `curl`-based admin probing was blocked (`403`), the attacker switches to an Nmap-based scan for sensitive files/paths — none of which exist on this server (all `404`).
   **Why This Step Was Performed:** To determine whether the attacker attempted further reconnaissance after the initial compromise.

8. **Step Number:** 8
   **Action Performed:** Investigate the second suspicious IP (`198.51.100.42`).
   **Command Used:** `grep "198.51.100.42" access.log`
   **Observation:** This IP uses `PostmanRuntime/7.43.0` and sends `POST /api/login` (2x `401`, then 1x `200`), followed by `GET /api/users` (`200`) and `GET /api/profile` (`200`).
   **Analysis:** A **separate, smaller brute-force attack** against the API login endpoint, which also succeeds, followed by access to user data and profile endpoints via the API.
   **Why This Step Was Performed:** To check whether other IPs besides the main suspect also showed malicious behavior.

9. **Step Number:** 9
   **Action Performed:** Confirm normal/benign traffic for comparison.
   **Command Used:** `grep -E "45.88.12.100|172.64.120.33|103.21.244.15" access.log`
   **Observation:** These IPs use normal browser User-Agents (Chrome/Firefox), request typical pages (`/`, `/contact`, `/about`, `/products`, `/cart`, `/logout`), and all return `200` or `302` (normal redirect on logout).
   **Analysis:** This traffic looks like normal user browsing — no repeated failed logins, no sensitive-path scanning.
   **Why This Step Was Performed:** Establishes a baseline of "normal" activity to contrast against the suspicious IPs.

### Lab Findings
- `91.201.44.77` performed a **successful brute-force attack** against `/login` using the Hydra tool (page load → 5 failed attempts → success), then accessed `/dashboard` and `/profile` as the now-authenticated user, then switched to `curl` to probe `/admin` (×2) and `/server-status` (all `403` — blocked), and finally ran an **Nmap-based scan** for sensitive files/paths (`/phpmyadmin`, `/.git`, `/.env`, `/backup.zip`, `/config.php`) — all of which returned `404` (not found on this server).
- `198.51.100.42` performed a **smaller successful brute-force attack** against `/api/login` using Postman (2 failed attempts, then success), followed by access to `/api/users` and `/api/profile`.
- All other IPs (`45.88.12.100`, `172.64.120.33`, `103.21.244.15`) show normal browsing behavior with standard browser User-Agents and no failed logins.

### Attack Flow (If Applicable)
1. Attacker (`91.201.44.77`) loads the `/login` page (`200`), then sends repeated `POST /login` requests using Hydra → 5x `401` (failed).
2. 6th attempt → `200` (login succeeds — credentials guessed correctly).
3. Attacker browses `/dashboard` and `/profile` (`200`) — confirms access as a logged-in user.
4. Attacker switches to `curl` and tries `/admin` (×2) and `/server-status` — all `403` (blocked, no elevated privileges).
5. Attacker switches to Nmap scanning for sensitive files (`/phpmyadmin`, `/.git`, `/.env`, `/backup.zip`, `/config.php`) — all `404`, none found.
6. Separately, attacker (`198.51.100.42`) brute-forces `/api/login` via Postman → 2x `401`, then `200` → accesses `/api/users` and `/api/profile`.

### Lab Conclusion
This lab demonstrated that even a small (30-line) log file can reveal a complete attack story using only basic Linux command-line tools. By combining `cut`, `sort`, `uniq -c`, `grep`, and `awk`, it's possible to quickly identify the most active IPs, detect brute-force patterns (sequences of `401`s followed by a `200`), spot automated scanning tools via User-Agent strings, and reconstruct a full attack timeline — all without any dedicated SIEM software.

### Skills Practiced
- Reading and interpreting Apache combined log format
- Filtering and counting data with `grep`, `cut`, `sort`, `uniq`, `awk`
- Identifying brute-force attack patterns from status code sequences
- Identifying reconnaissance/scanning activity via User-Agent analysis
- Building a basic incident timeline from raw logs

### What I Learned
I learned that web server logs contain a complete record of an attacker's actions if you know how to read them. The combination of `401` followed by `200` on a login endpoint is a strong, simple indicator of a successful brute-force attack. I also learned that `cut -d " " -f` is unreliable for fields containing spaces (like User-Agent), and that `awk -F'"'` is the correct tool for extracting quoted fields such as the User-Agent string.

---

## 6. Evidence Analysis

**What Is Visible:**
The provided `access.log` contains 30 HTTP request entries spanning about 1 minute 45 seconds, showing IP addresses, timestamps, requested paths, HTTP methods, status codes, response sizes, and User-Agent strings.

**What It Means:**
The data shows a mix of normal browsing traffic and two distinct automated attacks happening in a very short time window — one against a standard login form (`/login`) and one against an API login endpoint (`/api/login`).

**What Should Be Noticed:**
- The repeated `POST /login ... 401` lines followed by a single `POST /login ... 200` from the same IP.
- The User-Agent suddenly changing from `Mozilla/5.0 (Hydra)` to `curl/8.8.0` and then `Nmap Scripting Engine` — all from the same IP within seconds, suggesting a scripted, multi-tool attack chain rather than a human user.
- The `403` on `/admin` and `/server-status`, indicating these paths exist but access is restricted.
- The `404`s on `/.git`, `/.env`, `/backup.zip`, `/config.php`, `/phpmyadmin`, indicating these sensitive files do **not** exist on this server (a good sign for this particular server's security posture).

**Security Implications:**
A real attacker with these results would now know: (1) the `/login` credentials they brute-forced are valid, (2) the account they compromised does **not** have admin access, and (3) this particular server does not expose common sensitive files. They might pivot to other attack methods (e.g., password reuse on `/api/login`, which they also successfully brute-forced).

**Potential Findings:**
- Confirmed account compromise via brute force on two separate endpoints (`/login` and `/api/login`).
- No evidence (in this log) of successful privilege escalation or sensitive file disclosure.
- Strong recommendation: the compromised account's password must be reset, and rate-limiting/lockout should be added to both `/login` and `/api/login`.

---

## 7. Investigation Section

**Indicators:**
- IP `91.201.44.77` — User-Agents: `Mozilla/5.0 (Hydra)`, `curl/8.8.0`, `Nmap Scripting Engine`
- IP `198.51.100.42` — User-Agent: `PostmanRuntime/7.43.0`

**Evidence:**
- 5 consecutive `401` responses on `POST /login` from `91.201.44.77`, followed by `200`.
- 2 consecutive `401` responses on `POST /api/login` from `198.51.100.42`, followed by `200`.
- Multiple `404`/`403` responses to sensitive paths from `91.201.44.77`.

**Suspicious Activity:**
Rapid, repeated authentication attempts; use of known penetration-testing/attack tool User-Agents (Hydra, Nmap Scripting Engine); probing of administrative and configuration paths.

**Attack Patterns:**
Classic **credential brute-force → successful login → privilege/access exploration → reconnaissance for further weaknesses**.

**Timeline:**
- `09:00:15` – `09:00:27`: Brute-force on `/login` by `91.201.44.77` (5x `401`, then `200`).
- `09:00:30` – `09:00:35`: Authenticated browsing of `/dashboard` and `/profile`.
- `09:00:45` – `09:01:03`: Attempted `/admin` access (`403`) and Nmap-based sensitive-file scanning (all `404`).
- `09:01:20` – `09:01:28`: Separate brute-force on `/api/login` by `198.51.100.42` (2x `401`, then `200`), followed by `/api/users` and `/api/profile` access.

**Findings:**
Two successful brute-force compromises occurred within the logged time window, on two different authentication endpoints, by two different IP addresses, within about 90 seconds of each other.

**Conclusions:**
This log represents either a real attack (or a deliberate lab scenario simulating one) demonstrating successful brute-force login compromise followed by reconnaissance. The lack of sensitive-file disclosure (`404`s) and blocked admin access (`403`) suggests the server's secondary defenses held, even though the primary authentication was breached.

---

## 8. External Intelligence Section

For the suspicious IPs identified (`91.201.44.77` and `198.51.100.42`), the following intelligence sources can be used:

**WHOIS**
- **Why it is used:** To find out who owns/registered the IP address (organization, country, ISP/hosting provider).
- **What information it provides:** Registrant organization name, country, IP range/block, abuse contact email.
- **How it supports investigations:** Helps determine if the IP belongs to a known hosting provider commonly used for attacks (e.g., a cheap VPS provider), or to a residential ISP (which might suggest a compromised home device).

**Cisco Talos Intelligence**
- **Why it is used:** To check the reputation of an IP address based on Cisco's global threat data.
- **What information it provides:** A reputation score (Good/Neutral/Poor), and details on whether the IP has been associated with spam, malware, or attack traffic.
- **How it supports investigations:** Quickly confirms whether other organizations have also seen malicious activity from this IP — if so, it strengthens the case that this is a known bad actor, not a false positive.

**VirusTotal**
- **Why it is used:** To check an IP (or domain/file hash) against dozens of security vendors' detection databases.
- **What information it provides:** Whether multiple security vendors flag this IP as malicious, and any associated malware samples or domains.
- **How it supports investigations:** Provides a broad, multi-vendor view of an IP's history — useful for confirming whether an IP is part of a known botnet or attack infrastructure.

**AbuseIPDB**
- **Why it is used:** A community-driven database where users report abusive IP addresses.
- **What information it provides:** Number of abuse reports, categories of abuse (e.g., "Brute-Force", "Web App Attack"), and recent report dates.
- **How it supports investigations:** If `91.201.44.77` already has reports specifically for "Brute-Force" or "Web App Attack," this strongly corroborates the findings from this log analysis.

**Shodan**
- **Why it is used:** To see what services/ports are exposed on an IP address, from an outside (internet-wide scanning) perspective.
- **What information it provides:** Open ports, running services/banners, and sometimes geolocation.
- **How it supports investigations:** Helps determine if the attacking IP itself is a compromised/exposed server being used as a launch point for attacks.

**SecurityTrails**
- **Why it is used:** To research historical DNS records and domain/IP relationships.
- **What information it provides:** Past domains hosted on an IP, historical WHOIS records, subdomains.
- **How it supports investigations:** Useful for finding other domains/infrastructure linked to an attacker's IP, which can reveal a wider campaign.

---

## 9. Attack Analysis

### Attack 1: Brute Force (Login Page)
- **Attack Type:** Brute-Force Authentication Attack
- **Attack Workflow:** Attacker sends repeated `POST` requests to a login endpoint with different password guesses (here using the Hydra tool) until one succeeds.
- **Indicators:** Multiple consecutive `401` responses from the same IP on the same endpoint, followed by a `200`; User-Agent identifying a brute-force tool (e.g., "Hydra").
- **Impact:** Full account takeover — attacker gains a valid authenticated session and can perform any action the compromised account is permitted to do.
- **Risk Level:** **High** — directly leads to unauthorized access.
- **Mitigation:** Implement account lockout / rate-limiting after a small number of failed attempts (e.g., 5), enforce strong password policies, add CAPTCHA, enable multi-factor authentication (MFA), and monitor/alert on repeated `401` responses from a single IP.

### Attack 2: Reconnaissance / Directory & File Enumeration
- **Attack Type:** Web Reconnaissance / Sensitive File Discovery
- **Attack Workflow:** Attacker (often via automated tools like Nmap Scripting Engine) sends requests to a list of commonly sensitive paths (`/admin`, `/.git`, `/.env`, `/backup.zip`, `/phpmyadmin`, `/config.php`, `/server-status`) to discover exposed configuration files, source code, or admin panels.
- **Indicators:** Many requests in quick succession to unrelated, sensitive-sounding paths, often resulting in `403`/`404`, from a User-Agent like "Nmap Scripting Engine."
- **Impact:** If any of these files/paths exist and are accessible, the attacker could obtain credentials, source code, database backups, or admin access — a potentially **critical** follow-on impact.
- **Risk Level:** **Medium** on its own (since all returned `404`/`403` in this case), but **High** if any such resource were actually exposed.
- **Mitigation:** Ensure sensitive files (`.git`, `.env`, backups) are never placed in web-accessible directories; disable directory listing; restrict `/server-status` to internal IPs only; monitor for repeated `403`/`404` patterns from a single IP as a sign of active reconnaissance.

### Attack 3: Brute Force (API Login Endpoint)
- **Attack Type:** Credential Brute-Forcing / Credential Stuffing against an API
- **Attack Workflow:** Attacker sends repeated `POST /api/login` requests (here via Postman) with different credentials until one succeeds, then uses the resulting access to call other API endpoints (`/api/users`, `/api/profile`).
- **Indicators:** Repeated `401` responses on an API authentication endpoint from the same IP, followed by `200`, then subsequent successful calls to other API endpoints.
- **Impact:** Unauthorized access to API data — potentially exposing user lists (`/api/users`) and profile information (`/api/profile`).
- **Risk Level:** **High** — APIs often expose more sensitive data than standard web pages.
- **Mitigation:** Apply the same protections as the web login (rate-limiting, lockout, MFA) to API endpoints; ensure API tokens/sessions have limited scope; log and alert on failed API authentication attempts separately from web login attempts.

---

## 10. Key Commands Cheat Sheet

| Command | Purpose | Common Usage |
|---|---|---|
| `ls -lh file` | Show file size/permissions in readable format | Check log file size before opening |
| `wc -l file` | Count number of lines (log entries) | Get total event count |
| `wc -w` / `wc -c` | Count words / bytes | Quick file size/content stats |
| `head -n N file` | View first N lines | Find start of log/timeline |
| `tail -n N file` | View last N lines | Find end of log/timeline |
| `cat file` | Print whole file | Quick view of small files |
| `less file` | Page through file, searchable | Manually review large logs |
| `cut -d " " -f N` | Extract field N (space-delimited) | Extract IP, path, status code |
| `awk -F'"' '{print $6}'` | Extract User-Agent (quote-delimited) | Identify client/tool used |
| `sort` | Sort lines | Prepare for `uniq` |
| `uniq -c` | Count duplicate lines | Frequency analysis |
| `sort -nr` | Sort numerically, descending | Rank most frequent items |
| `grep "pattern"` | Find matching lines | Search for IP, status code, tool name |
| `grep -v "pattern"` | Exclude matching lines | Remove noise/known-good entries |
| `awk '{print $1}'` | Print first field | Alternative to `cut` for simple fields |
| `awk '$9>200'` | Filter rows where field 9 > 200 | Find non-`200` (error/redirect) responses |

---

## 11. Learning Outcomes

**What Was Learned:**
How to use a chain of basic Linux command-line tools to fully analyze a web server access log, from initial overview to detailed attack reconstruction, without any external tools or GUI software.

**Skills Practiced:**
Field extraction (`cut`, `awk`), frequency analysis (`sort | uniq -c`), pattern searching (`grep`, `grep -v`), and timeline construction from timestamps.

**Security Concepts Learned:**
- How brute-force attacks appear in logs (`401` × N → `200`)
- How reconnaissance/scanning appears in logs (many `403`/`404` to sensitive paths from one User-Agent)
- The role of User-Agent strings in identifying automated tools
- How to use external threat intelligence (WHOIS, Talos, AbuseIPDB, VirusTotal, Shodan, SecurityTrails) to add context to an IP found in logs

**Practical Knowledge Gained:**
A reusable set of one-liner commands that can be applied to any Apache/Nginx access log to quickly triage suspicious activity — useful for SOC analyst work, CTFs, and personal lab investigations.

---

## 12. Final Notes

**Important Takeaways:**
- The pattern **"multiple `401`s followed by a `200`" on a login endpoint = successful brute-force**. This is one of the single most important patterns to recognize in any log analysis task.
- User-Agent strings are a quick (but not 100% reliable) way to spot automated tools — attackers can spoof them.
- `sort | uniq -c | sort -nr` is the standard "frequency ranking" pattern — useful far beyond just IP addresses (status codes, paths, User-Agents, etc.).

**Common Mistakes (corrected in this note):**
- Using `cut -d " " -f N` to extract fields that contain spaces (like User-Agent) — use `awk -F'"'` instead.
- Writing `-f 1 7 9` instead of the correct comma-separated `-f 1,7,9`.
- Leaving stray/unmatched quotes in `grep`/`awk` commands (e.g., `grep ""Mozilla...`, `grep -v "login.php`).

**Best Practices:**
- Always establish the timeline first (`head`/`tail`) before diving into details.
- Always rank by frequency first (`sort | uniq -c | sort -nr`) to prioritize which IPs/paths deserve attention.
- Cross-reference any suspicious IP with external threat intelligence before concluding it is malicious.

**Exam/Interview Points:**
Be ready to explain, in your own words, what a `401` followed by a `200` on a login endpoint means, and which single Linux command-line pipeline you would run first when handed an unfamiliar access log.

**Real-World Relevance:**
This exact workflow — `cut`/`awk` field extraction, `sort | uniq -c` frequency analysis, and `grep` pattern matching — is used daily by SOC analysts and incident responders, especially when SIEM tools are slow, unavailable, or when analyzing logs pulled directly from a compromised server.
