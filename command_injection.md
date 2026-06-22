# Command Injection

## 3. Blind OS Command Injection with time delays

#### **Description**

The application is vulnerable to blind OS command injection in the feedback submission function. User-supplied input from the feedback form is incorporated directly into a shell command executed on the server without proper sanitization or validation.

Unlike standard OS command injection, the output of the injected command is not returned in the HTTP response. The vulnerability can only be confirmed through observable side effects — in this case, a measurable time delay caused by injecting a `ping` command that forces the server to wait before responding.

The application passes user-supplied form fields (including the `email` parameter) unsanitized into a shell command on the backend, making it possible to append arbitrary commands using shell pipe and operator syntax.

#### **Steps to Exploit**

1. Fill in the feedback form with any arbitrary values.
1. Intercept the form submission request using Burp Suite (Proxy → Intercept → Intercept is ON).
1. Forward the request to Burp Suite Repeater (Right-click → Send to Repeater).
1. In the Repeater tab, locate the `email` parameter in the request body.
1. Replace the value of the `email` parameter with the following payload:
email=x||ping+-c+10+127.0.0.1||

1. Send the modified request and observe that the server takes approximately 10 seconds to respond.
1. The time delay confirms blind OS command injection — the server executed `ping -c 10 127.0.0.1`, which sent 10 ICMP packets to localhost before returning a response.
#### **Proof of Concept**

**Payload:**

email=x||ping+-c+10+127.0.0.1||

**Injection Breakdown:**

| **Component** | **Purpose** |
| --- | --- |
| `x` | Dummy value to satisfy the email field |
| `\|\|` | Shell OR operator — executes the next command regardless of the previous command's exit code |
| `ping+-c+10+127.0.0.1` | Sends 10 ICMP pings to localhost; `+` signs are URL-encoded spaces |
| `\|\|` | Closes the injected command, preventing syntax errors from trailing input |

**Effect:** The server executes `ping -c 10 127.0.0.1`, causing a ~10 second delay before the HTTP response is returned. No output is visible in the response body, the only indicator is the response time.

![Screenshot](media/image47.png)

![Screenshot](media/image9.png)

#### **Impact**

- Remote code execution on the server with the privileges of the web application process.
- Ability to exfiltrate sensitive data (files, environment variables, credentials) via out-of-band channels in further exploitation.
- Availability impact — injected commands could be used to disrupt server operations.
- The blind nature of this vulnerability makes it harder to detect through standard output monitoring.
#### **Mitigation / Remediation**

1. Avoid passing user-supplied input to OS-level commands entirely; redesign the feature to use safer programmatic alternatives.
1. If shell execution is unavoidable, use parameterized command APIs (e.g., `subprocess` with argument arrays in Python) instead of string interpolation.
1. Implement strict allowlist-based input validation on all form fields, particularly the email field (validate against a proper email regex before processing).
1. Deploy a Web Application Firewall (WAF) with rules to detect shell metacharacter injection patterns (`|`, `;`, `&`, backticks).
#### **CVSS Score**

**CVSS v3.1 Score: 9.8 Critical** Vector : [CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H](https://www.first.org/cvss/calculator/3.1#CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H)

#### **CVSS Justification**

| **Metric** | **Value** | **Reason** |
| --- | --- | --- |
| Attack Vector | Network | Exploitable remotely via HTTP request |
| Attack Complexity | Low | No special conditions or prior knowledge required |
| Privileges Required | None | Feedback form is accessible without authentication |
| User Interaction | None | No victim action needed |
| Scope | Unchanged | Impact confined to the application server environment |
| Confidentiality Impact | High | Potential to read arbitrary server files and secrets |
| Integrity Impact | High | Potential to write or modify files on the server |
| Availability Impact | High | Injected commands can disrupt server operatio |

## 4. Blind OS Command Injection with output redirection

#### **Description**

The application is vulnerable to blind OS command injection in the feedback submission function. User-supplied input from the feedback form is passed unsanitized into a shell command executed on the server. Unlike standard blind command injection (where only time delays can confirm execution), this instance can be further exploited by redirecting command output to a writable directory that is also served as a web resource.

The web server serves product images from `/var/www/images/`, and this directory is writable by the application process. By redirecting the output of an injected command into a file at that location, the attacker can then retrieve the file contents through the image-loading URL — effectively converting a blind injection into a fully readable one.

#### **Steps to Exploit**

1. Navigate to the feedback submission page and fill in the form with arbitrary values.
1. Intercept the form submission request in Burp Suite (Proxy → Intercept → Intercept is ON).
1. Send the intercepted request to Burp Repeater (Right-click → Send to Repeater).
1. In the Repeater tab, locate the `email` parameter in the request body.
1. Replace the value of the `email` parameter with the following payload:
email=||whoami>/var/www/images/output.txt||

1. Send the modified request. The server executes `whoami` and writes its output to `/var/www/images/output.txt`.
1. In a separate Burp Repeater tab, intercept or manually craft a request to the product image endpoint (the URL that loads product catalog images, typically something like `/image?filename=<name>`).
1. Modify the `filename` parameter to:
filename=output.txt

1. Send the request and observe that the response body contains the output of the `whoami` command — revealing the OS user the application is running as (e.g., `peter-hDfk2a` or similar).
#### **Proof of Concept**

**Injection Payload (in feedback request):**

email=||whoami>/var/www/images/output.txt||

**Output Retrieval Request:**

GET /image?filename=output.txt

#### ![Screenshot](media/image27.png)

![Screenshot](media/image44.png)

#### **Impact**

- Full confirmation of remote code execution — output retrieval removes any ambiguity about whether the injection succeeded.
- An attacker can chain further commands (reading `/etc/passwd`, extracting environment variables, exfiltrating SSH keys) using the same output redirection technique.
- The feedback form being unauthenticated means this is exploitable by any external attacker with no prior access.
#### **Mitigation / Remediation**

1. Avoid passing any user-supplied input into OS-level shell commands; redesign the feature to use safe programmatic alternatives.
1. If shell execution is unavoidable, use language-level APIs that separate the command from arguments (e.g., Python's `subprocess` with a list argument, not `shell=True`).
1. Apply strict allowlist validation on all form fields — the `email` field should be validated against a proper email regex server-side before any processing occurs.
1. Enforce the principle of least privilege: the web application process should not have write access to directories that are also publicly served as static resources.
#### **CVSS Score**

**CVSS v3.1 Score: 9.8 (Critical)** Vector: `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`

#### **CVSS Justification**

| **Metric** | **Value** | **Reason** |
| --- | --- | --- |
| Attack Vector | Network | Exploitable remotely via HTTP with no special positioning required |
| Attack Complexity | Low | No race conditions or special configurations needed |
| Privileges Required | None | Feedback form is accessible without authentication |
| User Interaction | None | Fully attacker-driven, no victim action needed |
| Scope | Unchanged | Impact stays within the compromised server environment |
| Confidentiality Impact | High | Attacker can read arbitrary files and system information |
| Integrity Impact | High | Attacker can write files to web-accessible server paths |
| Availability Impact | High | Injected commands can overwrite or disrupt server resources |

