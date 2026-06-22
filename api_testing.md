# API Testing

## 19. Exploiting an API Endpoint using documentation

### **Description**

The application exposes an undocumented API endpoint that handles user management. By fuzzing the API directory structure (removing the user-specific identifier and the `/user` segment from the path), an attacker can discover a hidden, interactive API documentation endpoint (e.g., Swagger UI or OpenAPI) hosted at the root `/api` path.

This exposed documentation reveals the entire structure of the backend API, including hidden administrative endpoints. Because the API lacks proper authorization checks on these endpoints, any authenticated standard user can utilize the interactive documentation interface to issue administrative commands, such as deleting arbitrary user accounts.

### **Steps to Exploit**

1. Log in to the application using the provided standard credentials (`wiener:peter`).
1. Navigate to your account page and update your email address to generate some API traffic.
1. In Burp Suite, go to the **Proxy > HTTP history** tab and locate the resulting `PATCH /api/user/wiener` request. Send this request to the **Repeater** tab.
1. In Repeater, test the API structure by removing `/wiener` from the path (leaving `PATCH /api/user`). Observe the error indicating a missing identifier.
1. Change the HTTP method to `GET` and remove the `/user` segment, sending a request to the root API path: `GET /api`.
1. Observe the HTTP response. It returns HTML and JavaScript for an interactive API documentation portal.
1. Right-click the response in Burp Suite and select **Show response in browser**. Copy the generated Burp URL.
1. Paste the URL into your browser to render the interactive API documentation interface.
1. Scroll through the documentation to locate the `DELETE` method for the `/api/user/{username}` endpoint.
1. Click on the `DELETE` row to expand it, type `carlos` into the `username` parameter field, and click **Send request**. The server will process the unauthenticated administrative command, deleting the user and solving the lab.
### **Proof of Concept**

**Discovery Request (Finding the Docs):**

GET /api HTTP/1.1

Host: YOUR-LAB-ID.web-security-academy.net

*(Result: 200 OK - Returns Interactive API UI)*

**Execution Request (Sent via the Interactive UI):**

DELETE /api/user/carlos HTTP/1.1

Host: YOUR-LAB-ID.web-security-academy.net

*(Result: 204 No Content - User Deleted)*

![Screenshot](media/image32.png)

![Screenshot](media/image20.png)

### **Impact**

- **Information Disclosure:** Complete exposure of the backend API structure, allowing attackers to easily map out the attack surface.
- **Broken Object Level Authorization (BOLA) / Access Control:** Low-privileged users can execute highly restricted administrative API methods.
- **Integrity & Availability Loss:** Arbitrary deletion of user accounts causes permanent data loss and service disruption for victims.
### **Mitigation / Remediation**

1. **Remove Documentation in Production:** Interactive API documentation (like Swagger UI, ReDoc, etc.) should strictly be disabled or removed in production environments. It should only be accessible in development or staging environments.
1. **Enforce Endpoint Authorization:** Never assume an endpoint is safe just because the frontend UI hides it. Implement strict, server-side Role-Based Access Control (RBAC) on every single API route to ensure that only verified administrative sessions can execute methods like `DELETE /api/user/{username}`.
1. **API Gateway Controls:** Route all API traffic through an API gateway that validates tokens, scopes, and permissions before the request ever reaches the underlying microservice.
### **CVSS Score**

**CVSS v3.1 Score:** 8.1 (High) **Vector:**[ ](https://www.first.org/cvss/calculator/3.1#CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:H)[CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:H](https://www.first.org/cvss/calculator/3.1#CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:H)

### **CVSS Justification**

- **Attack Vector:** Network (Exploitable remotely via standard HTTP requests).
- **Attack Complexity:** Low (Fuzzing the `/api` path is a standard and trivial recon technique).
- **Privileges Required:** Low (The attacker needs a standard user session to bypass the initial login, though the API itself might be entirely unauthenticated).
- **User Interaction:** None (Executes directly via server-side manipulation).
- **Scope:** Unchanged (Impact is contained to the vulnerable application).
- **Confidentiality Impact:** None (While the API docs are exposed, the primary impact of the exploit is deletion, not reading sensitive user data).
- **Integrity Impact:** High (Ability to arbitrarily delete users).
- **Availability Impact:** High (Ability to delete users causes permanent service disruption for them).
## 20. Exploiting server side parameter pollution in a query string

### **Description**

The application contains a server-side HTTP Parameter Pollution (HPP) vulnerability within its password reset functionality. The frontend web server takes user input from the password reset form and insecurely concatenates it into a backend API query string without proper URL-encoding or sanitization.

By injecting URL-encoded ampersands (`%26`) and hash characters (`%23`), an attacker can break out of the intended parameter boundary, append arbitrary parameters to the internal API request, and truncate the rest of the legitimate query string. Through systematic testing and brute-forcing, an attacker can discover that the internal API supports querying different user fields. By manipulating the backend request to ask for the `reset_token` field instead of the default behavior, the internal API leaks the administrator's password reset token directly in the HTTP response, leading to complete account takeover.

### **Steps to Exploit**

1. Trigger a password reset for the `administrator` user.
1. In Burp Suite, navigate to **Proxy > HTTP history** and send the resulting `POST /forgot-password` request to the **Repeater** tab.
1. Test for parameter injection by appending a URL-encoded `&x=y` to the username: `username=administrator%26x=y`. The server responds with "Parameter is not supported," confirming the backend API parsed the injected string as a separate parameter.
1. Test for query truncation by appending a URL-encoded `#`: `username=administrator%23`. The server responds with "Field not specified," indicating the original backend query contained a required parameter called `field` that you successfully truncated.
1. Combine the injection and truncation: `username=administrator%26field=x%23`. The "Invalid field" error confirms the backend API is now evaluating your injected `field` parameter.
1. Use Burp Suite **Intruder** to brute-force the valid values for the `field` parameter (e.g., discovering `email` works).
1. Review the frontend JavaScript file (`/static/js/forgotPassword.js`) and observe that password resets rely on a parameter named `reset_token`.
1. Inject `reset_token` as the requested field value: `username=administrator%26field=reset_token%23`.
1. Send the request. The backend API responds by leaking the administrator's password reset token in the JSON response.
1. In your browser, navigate to `/forgot-password?reset_token=YOUR_STOLEN_TOKEN` and set a new password.
1. Log in as `administrator` and delete the user `carlos` to solve the lab.
### **Proof of Concept**

**Vulnerable Request Body:**

HTTP

username=administrator%26field=reset_token%23

**Underlying Backend API Request (Hypothetical):** *Original:* `GET /internal/user?username=administrator&field=email` *Polluted:* `GET /internal/user?username=administrator&field=reset_token#&field=email` *(The backend returns the reset token, ignoring everything after the* `#`*)*

![Screenshot](media/image15.png)

![Screenshot](media/image41.png)

### **Impact**

- Complete account takeover for any targeted user, including administrators.
- Unauthorized access to highly sensitive administrative interfaces.
- Arbitrary modification or deletion of user accounts and application data.
### **Mitigation / Remediation**

1. **Use Parameterized Requests:** Never dynamically concatenate user input into server-side HTTP requests, database queries, or API calls. Use safe, parameterized client libraries that automatically handle data encoding and boundary enforcement.
1. **Strict URL Encoding:** If data must be passed in a query string, ensure that all user-supplied input is strictly URL-encoded by the frontend server *before* it is embedded into the backend request. This ensures characters like `&` and `#` are treated strictly as data values, not syntax.
1. **Input Validation:** Implement strict allowlisting for input fields like usernames, rejecting any input that contains special characters or URI delimiters.
### **CVSS Score**

**CVSS v3.1 Score:** 9.8 (Critical) **Vector:**[ ](https://www.first.org/cvss/calculator/3.1#CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H)[CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H](https://www.first.org/cvss/calculator/3.1#CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H)

### **CVSS Justification**

- **Attack Vector:** Network (Exploitable remotely via standard HTTP requests).
- **Attack Complexity:** Low (Payload utilizes standard HTTP parameter pollution techniques).
- **Privileges Required:** None (The attacker executes this against the public forgot-password endpoint).
- **User Interaction:** None (Executes directly via server-side manipulation).
- **Scope:** Unchanged (Impact is contained to the vulnerable application).
- **Confidentiality Impact:** High (Attacker gains full access to the administrator's account and tokens).
- **Integrity Impact:** High (Attacker can fully modify the administrator's account password and delete other users).
- **Availability Impact:** High (Legitimate administrator is locked out; ability to delete users causes service disruption).
