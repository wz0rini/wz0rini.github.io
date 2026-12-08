---
title: "Web Application Security: Attacks, Detection & WAF Defense"
date: 2026-12-08T13:45:02+02:00
draft: false
tags:
  - web-security
  - blue-team
  - log-analysis
  - wireshark
  - waf
  - secops
categories:
  - Blue Team
  - Web Security
description: An overview of client-side and server-side web attacks, basic detection techniques using access logs and Wireshark, and Layer 7 defense concepts with Web Application Firewalls.
ShowToc: true
TocOpen: false
---
## Context & Objectives

These notes capture my key takeaways from a TryHackMe module on web application security. Rather than diving straight into heavy exploitation, the goal here is to map out the bigger picture: how attackers target both end-user browsers and backend servers, what traces those attacks leave behind, and how defensive layers fit together. We walk through common client-side and server-side threats, inspect a multi-stage intrusion across access logs and Wireshark captures, and wrap up with how Web Application Firewalls (WAFs) filter malicious traffic at Layer 7.
## Client-Side Attacks

Client-side attacks rely solely on exploiting users behavior or end-user devices without directly attacking web servers. Often, targeting users is much easier than trying to compromise heavily secured company servers. These types of attacks can result in stealing valuable customer data or session cookies. 
### SOC Limitations
Typically a SOC does not have much visibility onto what is happening on customers' devices. Therefore, it is important to implement a Zero-Trust architecture, because even authorized users can become victims, allowing attackers to use compromised accounts to break into the system. 
### Common Client-Side Attacks
- Cross-Site Scripting (XSS): This is the most common client-side attacks. In this scenario, an attacker leverages the implicit trust a browser places in a legitimate website. If a website has an input field that fails to filter user input, an attacker can inject a malicious script into that field, which the victim's browser will then execute. The two primary types of XSS are Reflected and Stored: 
	- Reflected XSS: The malicious script is embedded in a crafted link or request and immediately reflected back by the web server in its response (for example, in a search result or error message), executing only when the victim clicks the link.
	- Stored XSS: The malicious payload is permanently saved on the target server (such as in a database, comment section, or user profile) and executes automatically in the browser of every user who loads the affected page.
- Cross-Site Request Forgery (CSRF): An attack that tricks an authenticated user's browser into sending an unintended, forged HTTP request (such as changing a password or transferring funds) to a web application where the user is currently logged in.
- Clickjacking: A deceptive technique where an attacker overlays a transparent or disguised malicious frame on top of a legitimate webpage, tricking the user into clicking hidden buttons or links without their knowledge.
### Mitigating Client-Side Attacks
Because client-side attacks target the user's browser rather than the server directly, defending against them requires proper input handling and secure HTTP response headers:
- **Preventing Cross-Site Scripting (XSS):**
    - **Output Encoding & Sanitization:** Encode special characters (such as `<` and `>`) before rendering user input in the browser so it is treated as plain text rather than executable code, and sanitize rich-text inputs using trusted libraries.
    - **Content Security Policy (CSP):** Configure the `Content-Security-Policy` HTTP header to restrict which domains are allowed to load and execute scripts, blocking unauthorized inline JavaScript.
    - **`HttpOnly` Cookie Flag:** Set the `HttpOnly` flag on session cookies so they cannot be accessed via JavaScript (`document.cookie`), limiting the impact of an XSS flaw.
- **Preventing Cross-Site Request Forgery (CSRF):**
    - **Anti-CSRF Tokens:** Include a unique, unpredictable, secret token with every sensitive state-changing request and validate it on the server side.
    - **`SameSite` Cookie Attribute:** Configure cookies with `SameSite=Strict` or `SameSite=Lax` to prevent browsers from automatically sending session cookies along with cross-site requests.
- **Preventing Clickjacking:**
	- **Framing Restrictions:** Use the `X-Frame-Options` header (set to `DENY` or `SAMEORIGIN`) or the modern CSP `frame-ancestors` directive to stop malicious websites from embedding your pages inside an invisible `iframe`.
## Server-Side Attacks

Server-side attacks rely on exploiting security flaws directly on the server. These attacks can allow an attacker to gain access to an enterprise environment, steal sensitive information, and cause damage to running services. 

### Catching Server-Side Attacks
One major disadvantage for attackers is that these attacks generate significantly more noise in internal logs. Every web request sent to an application is processed by the server and recorded in access logs or monitoring systems. Because these requests also travel across the network, they can be detected by network security appliances such as IDS/IPS solutions or WAFs. 

### Common Server-Side Attacks
- Brute-force attacks: Automated attempts to guess valid user credentials, API keys, or hidden directories by systematically trying large combinations of values until a match is found.
- SQL Injection: An attack where malicious SQL queries are inserted into user input fields to manipulate the backend database, allowing attackers to read, modify, or delete sensitive data.
- Command Injection: A critical vulnerability that allows an attacker to execute arbitrary operating system commands directly on the host server through an inadequately validated application input.
### Mitigating Server-Side Attacks
Defending against server-side attacks requires hardening authentication mechanisms, securing database interactions, and strictly validating all data processed on the backend:

- **Preventing Brute-Force Attacks:**
    - **Rate Limiting & Account Lockout:** Restrict the number of failed login attempts allowed from a single IP address or account within a given timeframe, and introduce progressive delays or CAPTCHAs.
    - **Multi-Factor Authentication (MFA):** Require an additional verification factor beyond passwords so compromised or guessed credentials alone are insufficient to gain access.
- **Preventing SQL Injection (SQLi):**
    - **Parameterized Queries (Prepared Statements):** Separate SQL code from user-supplied data so the database treats input strictly as literal values rather than executable commands.
    - **Principle of Least Privilege (Database Accounts):** Restrict the web application's database user permissions so it only has access to the specific tables and operations it actually needs.
- **Preventing Command Injection:**
    - **Avoid Direct System Calls:** Use built-in language APIs or safe libraries instead of passing user input directly to operating system shell commands (such as `exec()` or `system()`).
    - **Strict Input Allowlisting:** Validate all incoming parameters against a strict allowlist of expected characters and formats before processing them on the server.
## Attacks detection using Logs

Nowadays logs are crucial tool for detecting and investigating attacks. In this section, we will review some basic log entries and identify common attack patterns. 

### Access Log Format

```text
216.10.10.10 - - [05/Jan/2018:05:08:26 +0100] "GET /index.html HTTP/1.1" 200 1420 "-" "Mozilla/5.0"
```

- `216.10.10.10` - Client IP Address: The IP address of the client making the request to the web server.
- `- -` - Client Identity & User ID: Placeholders indicating that neither RFC 1413 client identification nor HTTP basic authentication was used for this request.
- `[05/Jan/2018:05:08:26 +0100]` - Timestamp: The exact date, time, and time zone offset when the server finished processing the request.
- `GET` – HTTP Method: The action requested by the client (e.g., `GET` to retrieve data, `POST` to submit data).
- `/index.html` – Requested Resource (URI): The specific file, endpoint, or path on the server being requested.
- `HTTP/1.1` - Protocol Version: The version of the HTTP protocol used by the client.
- `200` - HTTP Status Code: The server's response status indicating whether the request succeeded (`200 OK`), was redirected (`3xx`), failed due to client error (`4xx`), or encountered a server error (`5xx`).
- `1420` - Response Size: The size of the object returned to the client in bytes (excluding HTTP response headers).
- `"-"` - Referrer: The URL of the page that linked to the requested resource (`"-"` means the user navigated directly or did not send a `Referer` header).
- `Mozilla/5.0` - User-Agent: The string identifying the client's browser, operating system, or automated tool making the request.

### Detecting Multi-Stage Attacks in Access Logs
Next, let's examine a condensed attack sequence captured in web server access logs. While real-world logs contain thousands of legitimate requests that obscure malicious activity, isolating an attacker's footprint reveals a clear progression across three stages: reconnaissance, credential brute-forcing, and exploitation. (Note that in this example, URL query parameters are logged in full, making the SQL injection payloads directly visible.)

**Stage 1: Directory Enumeration (Reconnaissance)**

```text
10.10.10.100 [12/Aug/2025:05:45:26] "GET /testdir HTTP/1.1" 404 273 "gobuster/1.9"  
10.10.10.100 [12/Aug/2025:05:45:26] "GET /backup HTTP/1.1" 404 273 "gobuster/1.9"  
10.10.10.100 [12/Aug/2025:05:45:26] "GET /private HTTP/1.1" 404 273 "gobuster/1.9"  
10.10.10.100 [12/Aug/2025:05:45:26] "GET /catalog HTTP/1.1" 200 8573 "gobuster/1.9"  
10.10.10.100 [12/Aug/2025:05:45:26] "GET /wordpress HTTP/1.1" 200 10972 "gobuster/1.9"  
10.10.10.100 [12/Aug/2025:05:45:28] "GET /wp-console HTTP/1.1" 404 273 "gobuster/1.9"  
10.10.10.100 [12/Aug/2025:05:45:28] "GET /wp-admin HTTP/1.1" 404 273 "gobuster/1.9"  
10.10.10.100 [12/Aug/2025:05:45:28] "GET /login.php HTTP/1.1" 200 1807 "gobuster/1.9"
```

- **What to look for:** Multiple `GET` requests sent within milliseconds from the same IP (`10.10.10.100`), combined with the default `gobuster/1.9` User-Agent string. While   
non-existent paths return `404 Not Found`, the `200 OK` responses confirm valid endpoints - most notably `/login.php`.

**Stage 2: Credential Brute-Force Attack**

```text
10.10.10.100 [12/Aug/2025:05:47:30] "POST /login.php HTTP/1.1" 401 4937 "Hydra"  
10.10.10.100 [12/Aug/2025:05:47:30] "POST /login.php HTTP/1.1" 401 4937 "Hydra"  
10.10.10.100 [12/Aug/2025:05:47:30] "POST /login.php HTTP/1.1" 401 4937 "Hydra"  
10.10.10.100 [12/Aug/2025:05:47:30] "POST /login.php HTTP/1.1" 401 4937 "Hydra"  
10.10.10.100 [12/Aug/2025:05:47:30] "POST /login.php HTTP/1.1" 302 5036 "Hydra"  
10.10.10.100 [12/Aug/2025:05:47:30] "GET /account HTTP/1.1" 200 12345 "Hydra"
```

- **What to look for:** Rapid `POST` requests targeting `/login.php` with the `Hydra`  
User-Agent. The initial `401 Unauthorized` responses indicate failed login attempts, followed by a `302 Found` redirect and a subsequent `GET /account` returning `200 OK` - confirming that the attacker successfully compromised valid credentials.

**Stage 3: SQL Injection (SQLi) Exploitation**

```text
10.10.10.100 [12/Aug/2025:05:48:13] "GET /search?q=' OR '1'='1&Submit=Submit HTTP/1.1" 200 1861 "sqlmap/1.7.2"  
10.10.10.100 [12/Aug/2025:05:49:24] "GET /search?q=1' OR 'a'='a&Submit=Submit HTTP/1.1" 200 1861 "sqlmap/1.7.2"
```

- **What to look for:** After gaining access, the attacker targets the `/search` endpoint using `sqlmap/1.7.2`. Classic boolean-based SQLi payloads (`' OR '1'='1` and `1' OR 'a'='a`) are clearly visible in the query string, probing whether the backend constructs database queries dynamically instead of using parameterized statements.

### Log Investigation
To put log analysis into practice, let's walk through a short investigation scenario provided by TryHackMe involving a simulated breach. After opening `access.log` from the desktop using `less -NSMR access.log`, we can trace the attacker's activity from a single source IP address (`192.168.1.10`) across three distinct phases: 

 1. **Directory Fuzzing (Lines 1–13):** Look at the burst of rapid `GET` requests around `07:37:38 +0000`. HTTP status codes (`404` vs. `200`) reveal which paths existed on the server-including the authentication page. From these logs we can spot what tool the attacker used. 
2. **Brute-Force Attack (Lines 14–37):** Around `07:38:09 +0000`, repeated `GET` and `POST` requests target the login endpoint over `HTTP/1.0` with a brute-force tool signature in the User-Agent field. Watch for the status code change (including a `302` redirect on line 33) followed by requests to `/account`.
3. **SQL Injection Attempt (Line 38):** At `07:38:20 +0000`, a `GET` request hits `/account/changeusername.php` with an automated SQLi scanner User-Agent.

![](Attacks-Detection-Using-Logs-Practical-Scenario.png)

### Network-Based Detection

Network traffic analysis can give us much more visibility into what is happening in our environment. By capturing and inspecting packets, analysts can observe attack behavior at a deeper level, including the underlying transport protocols and application payloads. Network captures provide richer telemetry than server logs, revealing details behind requests and responses - though encrypted traffic (such as HTTPS) still requires decryption to inspect full payload contents. 

### Network Investigation
In this section, we will take a closer look at the attack indicators previously spotted in the logs. This will give us more insight into which user account was breached and what information, if any, the attacker retrieved after the SQLi attempt. To determine which account an attacker successfully logged into, I used the following filter in wireshark:
```text
http.request.method == "POST" or http.response.code == 302
```
**How to read the filtered traffic:** Filtering for `POST` requests isolates form submissions (such as `/login.php`), while `302 Found` responses highlight redirects. In frame 327, the server (`192.168.1.9`) responds with `302 Found` and `Location: /account` to request frame 316 from `192.168.1.10`- a strong indicator of a successful login that should still be verified by inspecting the full HTTP stream and response context. Additionally, inspecting frame 316 lets us extract the credentials used to log in. 
![](Network-Based-Detection-Wireshark-Login.png)

Following the successful login, the attacker pivoted to `/account/changeusername.php` and tested the input parameter using automated SQL injection payloads. Inspecting the subsequent traffic and responses shows evidence of successful database dumping. To verify this, I used the following filter in Wireshark:
```text
http.user_agent contains "sqlmap"
```
After isolating the `sqlmap` requests, following the HTTP stream (`Follow -> HTTP Stream`) reveals the server's responses containing the extracted database records.

## Web Application Firewall

Web Application Firewalls (WAFs) are often the first line of defense for websites and web applications. A WAF acts as a Layer 7 gatekeeper, inspecting full HTTP/HTTPS requests - similar to Wireshark, but with the ability to terminate and decrypt TLS traffic and block malicious payloads before they ever reach the backend server.

### Rules

WAFs typically operate on sets of predefined and custom rules, leveraging them to decide whether to allow, log, challenge, or block an incoming web request. Below are the core categories of WAF rules:

| Rule Type | Description | Example Use Case |
| --- | --- | --- |
| **Block common attack patterns** | Signature-based rules (such as OWASP Core Rule Set) that inspect headers, URIs, and request bodies for known exploit payloads. | Blocking `UNION SELECT` or `' OR '1'='1` SQLi strings and `<script>` XSS payloads before they hit `/search` or `/login.php`. |
| **Deny known malicious sources** | Blocks or flags traffic originating from IP addresses, ASNs, or geographic regions associated with prior abuse. | Dropping requests from known botnet IPs, automated vulnerability scanners, or high-risk regions outside the company's user base. |
| **Custom-built rules** | Tailored logic written for a specific application's endpoints, headers, or business workflows (often used for virtual patching). | Blocking requests to `/admin` unless they originate from the corporate VPN IP range, or filtering a newly discovered zero-day parameter. |
| **Rate-limiting & abuse prevention** | Throttles or blocks clients that exceed a defined threshold of requests within a specific time window. | Limiting `POST /login.php` to 5 attempts per minute per IP to neutralize Hydra brute-force attacks and credential stuffing. |

### Challenge-Response Mechanism

Rather than immediately hard-blocking borderline traffic - which risks false positives against legitimate users - modern WAFs use challenge-response mechanisms to verify whether a request comes from a real human or an automated script. Common techniques include:

- **JavaScript Challenges:** The WAF returns a lightweight computational or browser-fingerprinting script that standard web browsers solve transparently in milliseconds, while basic CLI tools (like `curl`, `gobuster`, or `sqlmap`) fail to execute it.
- **CAPTCHA Challenges:** When anomalous behavior persists, the WAF presents an interactive verification prompt to stop automated credential stuffing, scraping, or spam.

### Integrating Known Indicators and Threat Intelligence

Static signatures alone struggle against evolving infrastructure. By integrating external Threat Intelligence (TI) feeds and internal Indicators of Compromise (IoCs), a WAF can proactively block emerging threats in real time. Typical integrations include:

- **IP Reputation Lists:** Automatically denying traffic from known C2 servers, compromised hosts, or active brute-force sources.
- **Anonymizer & Proxy Feeds:** Flagging or challenging traffic coming from Tor exit nodes, residential proxy networks, or anonymous VPNs when accessing sensitive endpoints like authentication or payment portals.
- **Custom IoC Feedback Loops:** Feeding malicious IP addresses, User-Agent strings, or payload patterns discovered during SOC log and Wireshark investigations directly back into WAF blocklists to prevent repeat exploitation.

## Summary

Securing web applications requires a defense-in-depth approach that combines prevention with visibility. Hardening client-side headers (`CSP`, `HttpOnly`, `SameSite`) and backend code (parameterized queries, MFA, strict input validation) shrinks the attack surface, while a properly tuned WAF stops automated reconnaissance, brute-forcing, and common exploits at the edge. When attacks do slip through, correlating web server access logs with deep packet inspection in Wireshark gives SOC analysts the exact context needed to trace the intrusion, assess the impact, and feed new indicators back into their defenses.