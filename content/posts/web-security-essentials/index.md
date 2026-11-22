---
title: "Web Security Fundamentals: Defense-in-Depth Across Applications, Servers, and Hosts"
date: 2026-11-17T13:31:01+01:00
draft: false
tags:
  - web-security
  - waf
  - cdn
  - access-logs
  - defense-in-depth
  - hardening
categories:
  - Blue Team
  - Web Security
description: Foundational breakdown of web infrastructure layers, access log analysis, and defense-in-depth controls including CDNs, WAFs, and host hardening.
ShowToc: true
TocOpen: false
---
## Context & Objectives

This post serves as my documented learning notes, covering the foundational concepts of web security based on a TryHackMe module. In this article, we will explore key questions such as: Why must we defend web applications? What assets are we actually protecting? And how can we achieve effective web security? Along the way, we will examine core defensive mechanisms, including Content Delivery Networks (CDNs) and Web Application Firewalls (WAFs), concluding with a short practical scenario to apply some concepts. 

## Evolution of the Web and Emerging Security Threats

The IT industry is evolving at a rapid pace. Over the past decades, we have witnessed a major shift from traditional desktop applications (which were the standard due to bandwidth and connectivity limitations) to modern cloud-based solutions. While this transition allows us to perform almost any task directly through a web browser, it also introduces significant risk: these assets are publicly exposed and often serve as low-hanging fruit for attackers. Consequently, a vulnerable application is frequently the primary entry point for threat actors. 

### Real World Examples
In 2017, a massive security breach exposed the sensitive data of nearly 150 million people. Equifax was running an unpatched Apache Struts instance, even though an official patch had already been released and the vulnerability was publicly known. The company's former CIO later admitted that the entire incident could have been prevented had the organization updated the vulnerable system within two days of the patch release. This incident shows that patch management is a crucial component in security mitigation. 
## Web Infrastructure 

Typically, a web service requires three main elements to function:
- Application: The complete codebase including images, stylesheets, and icons, that determines how the website appears and functions on the client side, along with its underlying logic.
- Web Server: The component responsible for handling all underlying HTTP/HTTPS communication with users.
- Host Machine: The underlying operating system that runs the web server and the application. 

### Common Web Servers 
Web servers are one of the most fundamental parts of the modern Internet. Below are some of the most common web servers you are likely to encounter:
- Apache: The most popular web server to host simple websites and blogs, most commonly built with WordPress.
- Nginx: An industry standard for high-performance web apps, used by companies like Netflix, GitHub, and Airbnb.
- Internet Information Services (IIS): A proprietary web server developed by Microsoft, heavily utilized in Windows-based enterprise infrastructures and Active Directory environments.

## Protecting the Web
We previously discussed what the web is made of, but now we need to think about how we can secure it. Since web components differ from one another, we need to implement targeted countermeasures to stop attackers. Let's break these down into functional layers:

**Protecting the Application**

- Secure Coding: Avoid insecure functions, ensure proper error handling, and remove hardcoded sensitive information.
- Input Validation & Sanitization: Validate and sanitize user input to prevent injection attacks.
- Access Control: Restrict access based on user roles (RBAC).

**Protecting the Web Server**

- Logging: Keep a detailed record of all web requests using access logs.
- Web Application Firewall (WAF): Filter and block malicious traffic based on defined rules.
- Content Delivery Network (CDN): Reduce direct exposure of your origin server and leverage integrated WAF capabilities.

**Protecting the Host Machine**

- Least Privilege: Run services using dedicated, low-privilege accounts.
- System Hardening: Disable unnecessary services and close unused ports.
- Antivirus: Deploy endpoint-level protection to detect and block known malware.

**Security Tips for All Three Components**

- Strong Authentication: Enforce strong authentication mechanisms, such as MFA, across your repositories, admin panels, and host machines.
- Patch Management: Ensure your application dependencies, web server, and host operating system are kept up to date.

### Logging
From a defensive perspective, logs are the foundation of secure web applications. They allow us to track information about every interaction with the server, including the client's IP address, timestamp, requested page or data, server response status, and user agent. After all, we cannot protect ourselves from something we cannot see. The following sample access log illustrates a benign series of events:
```text
10.10.10.15 - - [17/Nov/2026:13:15:01 +0100] "GET /index.html HTTP/1.1" 200 1420 "-" "Mozilla/5.0"
10.10.10.15 - - [17/Nov/2026:13:15:08 +0100] "GET /login.html HTTP/1.1" 200 890 "https://example.com/index.html" "Mozilla/5.0"
10.10.10.15 - - [17/Nov/2026:13:15:19 +0100] "POST /login.html HTTP/1.1" 302 0 "https://example.com/login.html" "Mozilla/5.0"
10.10.10.15 - - [17/Nov/2026:13:15:20 +0100] "GET /account.html HTTP/1.1" 200 3150 "https://example.com/login.html" "Mozilla/5.0"
```
1. The user, from the client IP `10.10.10.15`, visits the website's homepage at `/index.html`.
2. Next, they navigate to the login page at `/login.html`.
3. They then enter their credentials and submit the form, signified by the `POST` request.
4. Finally, they access their account page at `/account.html`.

## Defense Systems
### Content Delivery Network (CDN)
A CDN is a network of edge servers distributed worldwide so that end users can access data faster and more securely. A CDN can help protect your origin web server in several ways. Below are some of the key security benefits:
- IP Masking: Hides the real IP address of your origin server, preventing attackers from targeting it directly.
- DDoS Protection: Absorbs and mitigates volumetric Distributed Denial-of-Service attacks across distributed edge nodes before traffic reaches your infrastructure.
- Enforced HTTPS: Encrypts data in transit using TLS certificates at the edge, protecting users against Man-in-the-Middle (MitM) attacks.
- Integrated WAF: Filters malicious web requests directly at the network edge before they hit your server.

### Web Application Firewall (WAF)
A WAF is a specialized security tool that monitors, filters, and blocks malicious HTTP/HTTPS traffic traveling to and from a web application. We can classify WAFs based on their deployment model and core functionality:

**WAF Deployment Models:**

- Cloud-based (Reverse Proxy): Hosted in the cloud by a security provider, requires a simple DNS change to route traffic through the provider's edge servers, offering easy deployment and automatic updates.
- Host-based: Installed directly as a software module or plugin on the web server itself (e.g., ModSecurity), offers deep visibility into local traffic and granular customization, though it consumes host resources.
- Network-based: Deployed as a dedicated physical or virtual appliance inside the local network perimeter, provides ultra-low latency and high throughput for on-premises infrastructure.

**Functionality**

| WAF Feature                        | Detection Method                              | Example                                                                                                 |
| ---------------------------------- | --------------------------------------------- | ------------------------------------------------------------------------------------------------------- |
| Signature-Based Detection          | Matches known attack patterns or payloads     | A request with a User-Agent that matches a known tool, `sqlmap/1.8.1`                                   |
| Heuristic-Based Detection          | Analyzes the context and behavior of requests | A long query string containing special characters, such as `search?q=%3Cscript%3Ealert(1)%3C/script%3E` |
| Anomaly & Behavioral Analysis      | Flags deviations from normal traffic behavior | A single IP address makes repeated login attempts in a short period of time                             |
| Location & IP Reputation Filtering | Uses location and threat intel to block IPs   | A request from an IP address that is outside of your normal business area                               |

## Practice Scenario

To wrap up the module, the practical exercise tests how well we can match specific security risks to the appropriate defensive controls across all three layers of web infrastructure. Below is a breakdown of the threat scenarios and their corresponding mitigations:

### Web App Security

- Code Injection in Login Forms: Mitigated through Input Validation & Sanitization, ensuring all user-supplied data is strictly verified and cleaned before processing.
- Unauthorized Access to Admin Dashboards: Prevented by enforcing proper Access Control so users can only view resources aligned with their privileges.
- Detailed Error Leaks on Application Crashes: Addressed early in the lifecycle through Secure Coding practices and proper exception handling.

### Web Server Security

- Blocking Malicious Requests Before Reaching the Server: Handled by deploying a Web Application Firewall (WAF) to filter incoming Layer 7 traffic.
- Reducing Direct Server Exposure While Improving Speed: Achieved by placing a Content Delivery Network (CDN) in front of the origin server to cache content and mask its IP.
- Investigating Unusual Traffic Patterns After an Incident: Enabled by maintaining detailed Access Logging for visibility and forensic analysis.

### Host Machine Security

- Web Server Running with Administrative Privileges: Remediated by applying the Principle of Least Privilege and running services under dedicated, low-privilege accounts.
- Open Unused Ports and Outdated Services: Mitigated through System Hardening, disabling unnecessary daemons, and closing unused network ports.
- Protecting the Endpoint from Malicious Software: Addressed by deploying Antivirus or endpoint protection solutions to detect and block known malware.

## Summary
Securing a web service requires more than relying on a single perimeter tool like a WAF or CDN. True resilience comes from layering targeted controls across the application code, web server configuration, and underlying host OS, backed by continuous patch management and comprehensive access logging to ensure visibility when an incident occurs.