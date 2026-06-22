# SSRF

## 23. Server-Side Request Forgery (SSRF) with Whitelist-based Input Filter

### **Description**

The application features a stock checker that fetches data from an internal system. To prevent Server-Side Request Forgery (SSRF), the backend implements a whitelist-based filter that strictly verifies if the target URL's hostname matches an approved domain (e.g., `stock.weliketoshop.net`).

However, the application is vulnerable to a parser inconsistency attack. The security filter and the backend HTTP client parse URLs differently when encountering embedded credentials (`@`) and double-URL-encoded fragment identifiers (`%2523` which decodes to `%23` and then to `#`). This discrepancy allows an attacker to trick the validation filter into seeing the whitelisted domain, while the actual HTTP client connects to a completely different host (such as `localhost`), bypassing the defense entirely.

### **Steps to Exploit**

1. Navigate to a product page, click "Check stock", and intercept the request in Burp Suite.
1. In the `stockApi` parameter, test the whitelist by sending `http://127.0.0.1/`. Observe that it is blocked.
1. Test for embedded credential support by sending `http://username@stock.weliketoshop.net/`. Observe that it is accepted.
1. Introduce a URL-encoded fragment identifier to break the parsing logic. Attempt `http://username%23@stock.weliketoshop.net/` (which may be rejected).
1. Double-URL encode the hash to `%2523` and test: `http://localhost%2523@stock.weliketoshop.net/`. The resulting "Internal Server Error" indicates the backend HTTP client successfully ignored the whitelisted domain and attempted to connect to `localhost`.
1. Construct the final payload to access the internal admin panel on port 80 and delete the target user: `http://localhost:80%2523@stock.weliketoshop.net/admin/delete?username=carlos`
1. Send the modified request to bypass the filter, execute the deletion, and solve the lab.
### **Proof of Concept**

**Payload:** `http://localhost:80%2523@stock.weliketoshop.net/admin/delete?username=carlos`

**Original Request:** `POST /product/stock` `stockApi=http://stock.weliketoshop.net:8080/product/stock/check?productId=1&storeId=1`

**Modified Request:** `POST /product/stock` `stockApi=http://localhost:80%2523@stock.weliketoshop.net/admin/delete?username=carlos`

# ![Screenshot](media/image16.png)

![Screenshot](media/image14.png)

### **Impact**

- Bypass of dedicated anti-SSRF security controls and network whitelists.
- Unauthorized access to highly sensitive, internal-only administrative interfaces (e.g., `localhost`).
- Unauthorized data modification and user deletion.
- High risk of pivoting to attack other infrastructure hosted on the internal network.
### **Mitigation / Remediation**

1. **Unify URL Parsing:** Ensure that the URL parsing library used for validation is the exact same library (or acts identically to the library) used by the HTTP client to make the connection.
1. **Strict Host Validation:** Do not rely on loose regex for hostname validation. Parse the URL into components and strictly evaluate the `host` property against an exact match or rigorous allowlist.
1. **Disable Unnecessary Features:** Disable support for embedded credentials (`user:pass@host`) in the backend HTTP client if they are not explicitly required, as they are frequently used in parser confusion attacks.
### **CVSS Score**

**CVSS v3.1 Score:** 10.0 (Critical) **Vector:**[ ](https://www.first.org/cvss/calculator/3.1#CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H)[CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H](https://www.first.org/cvss/calculator/3.1#CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H)

### **CVSS Justification**

- **Attack Vector:** Network (Exploitable remotely via web requests).
- **Attack Complexity:** Low (Payload utilizes standard encoding bypass techniques).
- **Privileges Required:** None (The stock checker feature does not require authentication).
- **User Interaction:** None (Executes directly via server-side manipulation).
- **Scope:** Changed (The attacker uses the vulnerable web application to pivot and attack a separate internal system on `localhost:80`).
- **Confidentiality Impact:** High (Full visibility into internal administrative panels).
- **Integrity Impact:** High (Ability to arbitrarily delete internal users).
- **Availability Impact:** High (Ability to delete users causes service disruption).
## 24. Server-Side Request Forgery (SSRF) with Filter Bypass via Open Redirection vulnerability

### **Description**

The application contains a Server-Side Request Forgery (SSRF) vulnerability within its stock checker feature. To prevent SSRF, the backend implements a strict filter that only allows the HTTP client to fetch URLs residing on the local application domain.

However, the application also suffers from an Open Redirection vulnerability on the `/product/nextProduct` endpoint, which blindly redirects users to any URL provided in the `path` parameter. By chaining these two vulnerabilities, an attacker can supply the local Open Redirection URL to the stock checker. The backend fetches the allowed local URL, automatically follows the HTTP redirect, and successfully accesses a restricted internal IP address, entirely bypassing the domain filter.

### **Steps to Exploit**

1. Navigate to a product page and intercept the "Check stock" request using Burp Suite.
1. Note the `stockApi` parameter. Attempting to modify this directly to an external or internal IP (e.g., `http://192.168.0.12`) results in an error due to the domain filter.
1. Browse the application and locate the "next product" feature. Observe that the `/product/nextProduct` endpoint takes a `path` parameter and reflects it in an HTTP 302 Location header, confirming an Open Redirection vulnerability.
1. Construct a chained payload that uses the local Open Redirect to point to the target internal IP: `/product/nextProduct?path=http://192.168.0.12:8080/admin`
1. Inject this payload into the `stockApi` parameter of the stock check request. Forward the request to confirm the server successfully returns the internal admin interface.
1. Modify the payload to trigger the user deletion endpoint: `/product/nextProduct?path=http://192.168.0.12:8080/admin/delete?username=carlos`
1. Send the request to execute the deletion and solve the lab.
### **Proof of Concept**

**Payload:** `/product/nextProduct?path=http://192.168.0.12:8080/admin/delete?username=carlos`

**Original Request:** `POST /product/stock` `stockApi=/stock/check?productId=1&storeId=1`

**Modified Request:** `POST /product/stock` `stockApi=/product/nextProduct?path=http://192.168.0.12:8080/admin/delete?username=carlos`

![Screenshot](media/image33.png)

![Screenshot](media/image31.png)

### **Impact**

- Bypass of external firewalls and internal network perimeter controls.
- Unauthorized access to highly sensitive, internal-only administrative interfaces.
- Unauthorized data modification and user deletion.
- High risk of pivoting to attack other infrastructure hosted on the internal network.
### **Mitigation / Remediation**

1. **Disable Automatic Redirection:** Configure the backend HTTP client to drop or strictly evaluate HTTP redirects rather than following them automatically.
1. **Post-Redirect Validation:** If redirects must be followed, the application must re-validate the target URL against the strict allowlist *after* the redirect resolves.
1. **Fix Open Redirections:** Eliminate the Open Redirection vulnerability by avoiding user-controllable URLs for routing. Use mapped server-side identifiers instead of direct paths.
### **CVSS Score**

**CVSS v3.1 Score:** 10.0 (Critical)

**Vector:**[ ](https://www.first.org/cvss/calculator/3.1#CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H)[CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H](https://www.first.org/cvss/calculator/3.1#CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H)

### **CVSS Justification**

- **Attack Vector:** Network (Exploitable remotely via web requests).
- **Attack Complexity:** Low (Chaining the vulnerability is straightforward).
- **Privileges Required:** None (The stock checker and open redirect do not require authentication).
- **User Interaction:** None (Executes directly via server-side manipulation).
- **Scope:** Changed (The attacker uses the vulnerable web application to pivot and attack a separate internal system at `192.168.0.12`).
- **Confidentiality Impact:** High (Full visibility into internal administrative panels).
- **Integrity Impact:** High (Ability to arbitrarily delete internal users).
- **Availability Impact:** High (Ability to delete users causes service disruption; potential to take the internal system offline)________________________________END__________________________________
