# SQL Injection

## 1. SQL injection UNION attack, retrieving multiple values in a single column

### **Description**

The application is vulnerable to SQL Injection in the product category filter parameter. User-supplied input is incorporated directly into a backend SQL query without proper validation or parameterization. The results from the query are returned directly in the application's response, allowing for a UNION-based attack to retrieve data from other tables.

Because the original query returns two columns but only one contains text data, an attacker can use string concatenation to combine multiple fields (such as `username` and `password` from the `users` table) into the single vulnerable text column, enabling full credential exfiltration.

### **Steps to Exploit**

1. Navigate to the product listing page and select any product category.
1. Intercept the request using Burp Suite.
1. Locate the `category` parameter in the HTTP request.
1. Modify the `category` parameter value to the extraction payload: `'+UNION+SELECT+NULL,username||'~'||password+FROM+users--`
1. Forward the modified request.
1. The response now displays the contents of the `users` table, formatting the credentials as `username~password`.
1. Copy the administrator's password from the response and log in to the administrator account.
### **Proof of Concept**

**Payload:** `'+UNION+SELECT+NULL,username||'~'||password+FROM+users--`

**Original Query:** `SELECT id, product_name FROM products WHERE category = 'Gifts' AND released = 1`

**Modified Query:** `SELECT id, product_name FROM products WHERE category = '' UNION SELECT NULL, username||'~'||password FROM users--' AND released = 1`

![Screenshot](media/image10.png)

![Screenshot](media/image30.png)

### **Impact**

- Exposure of sensitive user credentials (usernames and passwords).
- Complete account takeover, including administrators.
- Full compromise of application confidentiality and integrity.
- Risk of lateral movement to underlying servers or adjacent systems via admin access.
### **Mitigation / Remediation**

1. Use parameterized queries (prepared statements) to treat user input strictly as data.
1. Enforce strict server-side input validation and allowlists for category filters.
1. Apply least privilege to database accounts, preventing the web app user from reading sensitive tables (e.g., `users`) unless strictly required.
1. Implement strong password hashing (e.g., bcrypt, Argon2) to protect exfiltrated credentials.
### **CVSS Score**

**CVSS v3.1 Score:** 7.5 (High)

**Vector:** [CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N](https://www.first.org/cvss/calculator/3.1#CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N)

### **CVSS Justification**

- **Attack Vector:** Network (Exploitable remotely via web requests)
- **Attack Complexity:** Low (Easily discoverable; no special conditions required)
- **Privileges Required:** None (No authentication needed to query the parameter)
- **User Interaction:** None (Executes without user involvement)
- **Scope:** Unchanged (Impact is contained within the application)
- **Confidentiality Impact:** High (Direct extraction of full database contents and passwords)
- **Integrity Impact:** None (SELECT statements read data without modifying it)
- **Availability Impact:** None (Causes no service disruption)
## 2. SQL Injection vulnerability allowing login bypass

### **Description**

The application contains a critical SQL injection vulnerability within its login functionality. User input supplied in the `username` parameter is directly concatenated into the backend database query without adequate sanitization or parameterization.

By injecting SQL comment syntax (`--`) after a known username, an attacker can prematurely terminate the query. This effectively comments out the remainder of the SQL statement—specifically the password verification clause—allowing the attacker to bypass authentication entirely and log in as any user, including the administrator.

### **Steps to Exploit**

1. Navigate to the application's login page and enter dummy credentials.
1. Intercept the resulting POST request using Burp Suite.
1. Locate the `username` parameter within the request body.
1. Modify the `username` parameter value to: `administrator'--`
1. Forward the modified request to the server.
1. Observe the HTTP response or follow the redirect in the browser to confirm successful authentication into the `administrator` account without requiring a valid password.
### **Proof of Concept**

**Payload:** `administrator'--`

**Original Query:** `SELECT * FROM users WHERE username = 'USER_INPUT' AND password = 'PASSWORD_INPUT'`

**Modified Query:** `SELECT * FROM users WHERE username = 'administrator'--' AND password = 'PASSWORD_INPUT'` *(The database engine ignores everything after the* `--`*, rendering the password check void).*

# ![Screenshot](media/image7.png)

![Screenshot](media/image36.png)

**Impact**

- Complete bypass of application authentication mechanisms.
- Unauthorized account takeover (in this case, the `administrator` account).
- Full compromise of application confidentiality and integrity.
- Risk of further exploitation or system modification via administrative access.
### **Mitigation / Remediation**

1. Use parameterized queries (prepared statements) for all authentication checks to ensure input is treated strictly as string data.
1. Avoid direct string concatenation when building SQL queries.
1. Implement strict server-side input validation on the username field (e.g., rejecting unexpected characters like quotes or dashes).
### **CVSS Score**

**CVSS v3.1 Score:** 9.8 (Critical)

**Vector:**[ ](https://www.first.org/cvss/calculator/3.1#CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H)[CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H](https://www.first.org/cvss/calculator/3.1#CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H)

### **CVSS Justification**

- **Attack Vector:** Network (Exploitable remotely via standard web request).
- **Attack Complexity:** Low (Payload is trivial and easily guessable).
- **Privileges Required:** None (Attacker executes this prior to authentication).
- **User Interaction:** None (Executes directly against the login form).
- **Scope:** Unchanged (Impact is contained to the vulnerable application).
- **Confidentiality Impact:** High (Admin access grants visibility into all user data and system configurations).
- **Integrity Impact:** High (Admin access allows full modification or deletion of data).
- **Availability Impact:** High (Admin access typically allows for user deletion or service disruption).
