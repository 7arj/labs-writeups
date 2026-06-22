# Authorization (Access Control)

## 17. User role can be modified in user profile

### **Description**

The application's user profile update functionality is vulnerable to a Mass Assignment (also known as Auto-Binding) vulnerability. The backend endpoint responsible for processing email updates blindly binds incoming JSON parameters directly to the internal user object in the database without properly filtering or explicitly defining which fields are allowed to be modified.

By observing the application's HTTP responses, an attacker can identify the internal parameter name used for permissions (in this case, `roleid`). The attacker can then inject this hidden parameter into their update request. By changing the `roleid` from its default value to `2`, the backend framework inadvertently updates the user's privilege level, granting the attacker full administrative access to the previously restricted `/admin` panel.

### **Steps to Exploit**

1. Log in to the application using the provided low-privileged credentials (`wiener:peter`) and navigate to the "My account" page.
1. Submit a request to update the account's email address.
1. In Burp Suite, go to **Proxy > HTTP history** and locate the `POST /my-account/change-email` request.
1. Review the server's HTTP response to the email change. Observe that the JSON response echoes the user's internal attributes, including a `"roleid": 1` key.
1. Send the `POST` request to the **Repeater** tab.
1. Modify the JSON body of the request to include the leaked parameter, setting it to the administrative role: `"roleid": 2`.
1. Send the modified request and check the response to confirm the `roleid` has successfully changed to `2`.
1. In the browser (or Burp Repeater), navigate to the `/admin` endpoint. Note that it is now fully accessible.
1. Locate the deletion link for the target user and send a `GET` request to `/admin/delete?username=carlos` to solve the lab.
### **Proof of Concept**

**Original Request Body:**

`{`

`"email": "test@test.com"`

`}`

**Modified Request Body (Exploit Payload):**

`{`

`"email": "test@test.com",`

`"roleid": 2`

`}`

![Screenshot](media/image35.png)

![Screenshot](media/image37.png)

### **Impact**

- Vertical privilege escalation (standard user to administrator).
- Unauthorized access to highly sensitive administrative interfaces.
- Arbitrary modification or deletion of user accounts and application data.
### **Mitigation / Remediation**

1. **Explicit Allowlisting (DTOs):** Never bind incoming client request data directly to internal database objects or data models. Use Data Transfer Objects (DTOs) to explicitly define and allowlist exactly which fields a user is permitted to update (e.g., only `email` and `name`).
1. **Framework-Level Protections:** Configure backend web frameworks (like Spring, Rails, or Express/Mongoose) to strict modes that automatically strip or reject unrecognized or protected parameters during data binding.
1. **Endpoint Segregation:** Handle sensitive permission changes (like role assignments) on completely separate administrative endpoints that strictly require pre-existing administrative session validation.
### **CVSS Score**

**CVSS v3.1 Score:** 8.8 (High)

**Vector:**[ ](https://www.first.org/cvss/calculator/3.1#CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H)[CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H](https://www.first.org/cvss/calculator/3.1#CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H)

### **CVSS Justification**

- **Attack Vector:** Network (Exploitable remotely via standard HTTP requests).
- **Attack Complexity:** Low (Injecting a JSON parameter is trivial).
- **Privileges Required:** Low (The attacker only needs a basic low-privileged user account to access the profile update feature).
- **User Interaction:** None (Executes directly via server-side manipulation).
- **Scope:** Unchanged (Impact is contained to the vulnerable application).
- **Confidentiality Impact:** High (Full visibility into administrative panels).
- **Integrity Impact:** High (Ability to arbitrarily delete users and elevate privileges).
- **Availability Impact:** High (Ability to delete users causes service disruption).
## 18. URL-based access control can be circumvented

### **Description**

The application suffers from a critical access control vulnerability caused by a discrepancy between how the front-end proxy and the back-end application route requests.

The front-end system is configured to block external access to the `/admin` path. However, the back-end framework supports and prioritizes the `X-Original-URL` HTTP header for routing. Because the front-end does not strip this header, an attacker can bypass the path restriction by sending a request to an allowed, unauthenticated path (such as the root `/`) while specifying the restricted `/admin` path within the `X-Original-URL` header.

### **Steps to Exploit**

1. Attempt to browse to `/admin` normally. Observe that access is blocked, and the generic response indicates it was likely stopped by a front-end system.
1. In Burp Suite, send this blocked request to the **Repeater** tab.
1. Test for header support: Change the request line path to `/` (an allowed path) and add a new header: `X-Original-URL: /invalid`.
1. Send the request. Observe the "Not Found" response, which confirms the back-end is actively processing the path from your injected header instead of the request line.
1. Change the value of the `X-Original-URL` header to `/admin` and send the request. Observe the `200 OK` response confirming you have bypassed the front-end and successfully accessed the admin panel.
1. To delete the target user, modify the request to target the deletion endpoint. Keep the request path as `/`, add `?username=carlos` to the request line query string, and change the `X-Original-URL` header to `/admin/delete`.
1. Send the request to delete the user and solve the lab.
### **Proof of Concept**

**Blocked Request (Standard Routing):**

HTTP

GET /admin HTTP/1.1

Host: YOUR-LAB-ID.web-security-academy.net

*(Result: Access Denied / Blocked)*

**Bypass Request (Header Manipulation):**

HTTP

GET /?username=carlos HTTP/1.1

Host: YOUR-LAB-ID.web-security-academy.net

X-Original-URL: /admin/delete

*(Result: 200 OK / User Deleted)*

![Screenshot](media/image29.png)

![Screenshot](media/image26.png)

### **Impact**

- Complete bypass of perimeter and front-end security controls.
- Unauthorized access to highly sensitive, internal-only administrative interfaces.
- Arbitrary modification or deletion of user accounts and application data.
### **Mitigation / Remediation**

1. **Header Stripping:** Configure the front-end proxy or load balancer to explicitly strip or drop headers like `X-Original-URL`, `X-Rewrite-URL`, and `X-Forwarded-Prefix` from all incoming external requests before forwarding them to the back-end.
1. **Back-end Configuration:** Disable support for these override headers in the back-end web framework if they are not strictly required by the internal architecture.
1. **Defense in Depth:** Do not rely solely on front-end path blocking. Implement strict, code-level access controls in the back-end application to verify the user's session and permissions before serving administrative endpoints, regardless of how the endpoint was routed.
### **CVSS Score**

**CVSS v3.1 Score:** 9.8 (Critical) **Vector:**[ ](https://www.first.org/cvss/calculator/3.1#CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H)[CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H](https://www.first.org/cvss/calculator/3.1#CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H)

### **CVSS Justification**

- **Attack Vector:** Network (Exploitable remotely via standard HTTP requests).
- **Attack Complexity:** Low (Payload utilizes standard HTTP headers and is highly repeatable).
- **Privileges Required:** None (The attacker bypasses the unauthenticated front-end controls).
- **User Interaction:** None (Executes directly via server-side manipulation).
- **Scope:** Unchanged (Impact is contained to the vulnerable application).
- **Confidentiality Impact:** High (Full visibility into internal administrative panels).
- **Integrity Impact:** High (Ability to arbitrarily delete users).
- **Availability Impact:** High (Ability to delete users causes service disruption).
