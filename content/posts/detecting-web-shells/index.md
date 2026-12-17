---
title: "Web Shells Explained: Anatomy, Log Analysis & Blue Team Detection"
date: 2026-12-08T15:26:27+02:00
draft: false
tags:
  - web-shell
  - web-security
  - log-analysis
  - apache
  - php
  - mitre-attack
  - blue-team
categories:
  - Blue Team
  - Web Security
description: A practical breakdown of how web shells work under the hood, how to hunt for them in Apache access logs and the filesystem, and how to harden web servers against them.
ShowToc: true
TocOpen: false
---
## Context & Objectives 
Web shells are one of the most common post-exploitation tools used by both ransomware groups and state-sponsored actors to keep remote access to compromised web servers. In this post, I cover how web shells work, walk through a practical example, and look at what SOC analysts can check in logs, on the host, and on the network to detect and prevent them. 

***Disclaimer:** To respect TryHackMe's guidelines and avoid spoiling the lab for others, specific answers, filenames, and sensitive indicators from the practical exercises have been redacted in the screenshots and obfuscated with asterisks (`***`) throughout this post. The focus here is strictly on the methodology and Blue Team detection concepts. This scenario comes from a [TryHackMe lab](https://tryhackme.com/room/detectingwebshells)* 
## Web Shell Overview 
A web shell is a malicious script uploaded to a web server by an attacker to run commands remotely on the target machine. In MITRE ATT&CK, web shells fall under the Persistence tactic as T1505.003 (Server Software Component: Web Shell), and they are usually uploaded right after Initial Access is gained through an application vulnerability or an insecure file upload. Once in place, a web shell acts as a foothold for the rest of the attack - reconnaissance, privilege escalation, lateral movement, and data exfiltration. 
### Web Shell Deployment 
Web shells are typically deployed by exploiting vulnerabilities where an application fails to properly validate file type, extension, content, or upload path. Imagine a simple website that lets users upload pet photos. It is meant only for images, but if upload checks are weak or missing, an attacker can upload a web shell like `shell.php` or `mydog.aspx` and run commands on the server. 
### Examples in the Wild 
**Hafnium & ProxyLogon** Hafnium, a China-based APT, uploaded `.aspx` web shells to Microsoft Exchange servers in directories such as `\inetpub\wwwroot\aspnet_client\`. They were also seen modifying existing `.aspx` files in directories like `\install_path\FrontEnd\HttpProxy\owa\auth\`. Once the web shell was in place, Hafnium used it to run commands, perform reconnaissance, dump credentials, create new user accounts for persistence, move laterally, exfiltrate data, and cover their tracks.  

**Conti Ransomware Attackers** Conti ransomware operators abused a similar Microsoft Exchange vulnerability, which allowed them to upload `aspnetclient_log.aspx` to the same `\aspnet_client\` directory used by Hafnium. Within minutes of uploading the first web shell, they uploaded a backup web shell and mapped out the network's computers, domain controllers, and domain administrators. 
## Anatomy of a Web Shell 
Web shells abuse legitimate built-in functions of server-side languages. In PHP, system execution functions like `shell_exec()`, `exec()`, `system()`, and `passthru()` can be used to run OS commands. Web shells run with the privileges of the web server process (such as `www-data` on Linux or the IIS worker process account in the `IIS_IUSRS` group on Windows). They range in complexity from simple one-liners that execute commands through a URL to full-featured scripts with a graphical interface (GUI), password protection, and built-in file managers. 
### A Web Shell in Action 
This practical scenario is based on a compromised web server from TryHackMe. As you can see, a web shell has already been uploaded to the server. ![Directory listing showing uploaded web shell](Uploaded-Web-Shell.png) 
We can access it by clicking the file link or going directly to `http://<web_server_ip>:8080/files/awebshell.php`. Once connected, we can run commands either through the URL or via the GUI. ![Simple Web Shell GUI](Web-Shell-GUI.png) From here, an attacker could try to escalate privileges, deploy additional backdoors, or exfiltrate data. Let's test it with a basic command: ![Running whoami via the web shell](Web-Shell-Whoami-Command.png)
As you can see, running `whoami` returns `***-****` - the account that actually runs the web server. From here, we can also browse directories and read files:
![](Web-Shell-Ls-Command.png)
### Looking Inside `awebshell.php`
Opening the file on the server shows how little code is needed for a working web shell:
![](Web-Shell-Code.png)
Here is what the script actually does:
- **Detects `curl` requests:** It checks the `User-Agent` header (`$_SERVER['HTTP_USER_AGENT']`) using `stripos()`. If the header contains `curl`, it sets `$is_curl` to `true`.
- **Runs the command:** Whenever a `cmd` parameter is present in the URL (`$_GET['cmd']`), its value goes straight into `shell_exec()` with no filtering, and the result is saved in `$output`.
- **Switches output format (CLI vs. Browser):** If the request came from `curl`, the script prints only the raw output and stops (`exit;`). That keeps terminal output clean without HTML tags. If opened in a browser, it skips `exit;` and renders the page below.
- **Renders a basic GUI:** The HTML form uses `method="GET"` with an input named `cmd`. Submitting it reloads the page with `?cmd=<command>` in the URL and prints the output inside `<pre>` tags so spacing and line breaks stay intact.

It is also worth noting what is missing: there is no authentication and no obfuscation. Anyone who finds this URL can run commands, and because everything goes through `GET` parameters, each command will show up in the web server's access logs.

## Log-Based Detection
### Web Indicators
1. Numerous GET requests in a short period of time, which may indicate a threat actor scanning or looking for a place to upload a shell. 
2. POST requests to valid upload locations with suspicious file extensions. 
3. Repeated GET or POST requests to the same file, which can point to interaction with a web shell.
4. Suspicious User-Agents and IP addresses, such as outdated User-Agents or known malicious IP addresses. 
5. Abnormally long or suspicious query strings, especially those containing parameters or keywords like `cmd=` or `exec=`. 
6. POST requests with suspicious parameters or query strings targeting an unexpected or malicious file.
### Auditd 
`auditd` is the userspace daemon on Linux that records security events from the Linux kernel and writes them to disk. It relies on configured rules to decide which events to log. In this scenario, it can help spot suspicious activity involving `creat` or `execve` syscalls, showing that a script created a file or executed commands.

## File System Analysis 
From a system administrator's perspective, protecting and auditing the web server's file system is critical, as most web shells must be written to disk to execute. However, it is also worth noting that frameworks and CMS platforms like WordPress or Django store content in a database rather than solely on the file system - meaning malicious code can sometimes be injected into posts, themes, or settings and won't always show up in basic file searches. Common web server root directories where web shells are frequently placed include: 
* **Apache:** `/var/www/html/` (default on most Linux distributions) 
* **Nginx:** `/usr/share/nginx/html/` (default on many Linux setups) 
When hunting for suspicious or randomly named scripts, standard Linux utilities like `find` and `grep` are very effective:
```bash
find /var/www -type f -name "*.php" -newerct "2025-07-01" ! -newerct "2025-08-01"
```
or 
```bash
grep -r "eval(" wp-content
```
The first command searches for `.php` files created or modified within a specific date range, while the second recursively scans the `wp-content` directory for the `eval()` function - a common indicator of obfuscated or malicious PHP code.
## Network Traffic Analysis
Once a web shell is uploaded, the attacker must communicate with it, typically blending in with standard HTTP/HTTPS traffic. SOC analysts should monitor for the network-level IoCs listed in the *Web Indicators* section above. In practice, network telemetry is most effective when correlated in a SIEM alongside endpoint and web server logs.
## Practical Scenario
This scenario comes from a TryHackMe lab focused on analyzing web server logs to identify web shell activity.
I started by inspecting the Apache `access.log` file. Right away, a burst of `GET` requests returning `404` responses stood out—the attacker was enumerating directories outside the `/wordpress` path using a suspicious `User-Agent` (`ashadyagent/1.1`).
![](Web-Shell-Directory-Enumeration.png)
Next, I filtered for successful (`200 OK`) requests associated with that `User-Agent` to see which resources the attacker actually reached:
```bash
grep "200" access.log | grep "ashadyagent" | less -NSMR
```

![](Web-Shell-Succesfull-Requests.png)
The output shows that the attacker successfully accessed `/wordpress/wp-content/uploads/***********.php`, which likely provided the file upload vector. To check whether a web shell was uploaded, I filtered for `POST` requests excluding standard browser `User-Agent` strings (`Mozilla`):
```bash
grep "POST" access.log | grep -v "Mozilla"
```

![](Web-Shell-Upload.png)
The log confirms that the attacker used `curl` to upload a file named `shadyshell.php` via `***********.php`. Finally, I searched the access log for all requests interacting with `shadyshell.php` to reconstruct the attacker's post-exploitation commands:
```bash
grep "shadyshell.php" access.log
```
![](Executed-Commands.png)
The timeline clearly shows the attacker performing initial host reconnaissance (`******`, `id`, `uname -a`, `ls -la /home`, `cat /etc/passwd`) and then downloading `*******.sh` - a well-known Linux privilege escalation enumeration script - from their own server.
## Prevention & Hardening
- **Disable Script Execution in Upload Directories:** Configure Apache or Nginx so that directories meant for user uploads (such as `/uploads` or `/files`) serve files strictly as static content and cannot execute `.php` or other server-side scripts.
- **Enforce Strict Upload Validation:** Validate file content (magic bytes), enforce an allowlist of safe extensions, rename uploaded files randomly, and store them outside the webroot whenever possible.
- **Disable Directory Listing:** Turn off directory indexing (`Options -Indexes` in Apache) so attackers cannot easily browse uploaded files.
- **Apply Least Privilege & FIM:** Keep the web server account (`www-data`, `IIS_IUSRS`) tightly restricted and deploy File Integrity Monitoring (FIM) to alert on unexpected script creation in web-accessible directories.
## Summary
Web shells remain a favorite persistence mechanism for attackers because they are lightweight, easy to deploy through insecure upload forms, and blend into legitimate HTTP/HTTPS traffic. As demonstrated in the practical scenario, catching them doesn't always require complex tooling - careful inspection of web server `access.log` files for directory enumeration, unusual `User-Agent` strings, unexpected `POST` requests, and suspicious `GET` parameters like `cmd=` can quickly expose the entire attack chain. Combining log analysis and `auditd` monitoring with strict upload validation and disabled script execution in upload directories gives Blue Teams a solid defense against web shell compromises.