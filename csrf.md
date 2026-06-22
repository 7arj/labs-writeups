# CSRF

## 11. Cross-Site Request Forgery (CSRF) Vulnerability with No Defenses

### **Description**

The application's email update functionality is vulnerable to Cross-Site Request Forgery (CSRF). The server relies solely on standard session cookies to verify the identity of the user making the request and fails to implement any unpredictable CSRF tokens.

Because web browsers automatically append session cookies to requests made to the originating domain, an attacker can host a malicious webpage containing a hidden form that targets the vulnerable application. If a logged-in victim visits the attacker's page, the hidden form automatically submits a request to change their email address. The server processes this request as legitimate because the victim's browser automatically includes their valid session cookie.

### **Steps to Exploit**

1. Log into the application using the provided credentials (`wiener:peter`).
1. Navigate to the account management page and submit the "Update email" form.
1. Review the HTTP Proxy history in Burp Suite to identify the target endpoint (`/my-account/change-email`) and note that it expects a `POST` request with an `email` parameter.
1. Construct a malicious HTML payload containing a hidden form pointing to the target endpoint, along with a JavaScript snippet to auto-submit the form upon loading.
1. Access the provided Exploit Server.
1. Paste the HTML payload into the "Body" section.
1. Click "Store" to save the malicious page, and then click "Deliver exploit to victim".
### **Proof of Concept**

**Payload:**

`<form method="POST" action="https://YOUR-LAB-ID.web-security-academy.net/my-account/change-email">`

`<input type="hidden" name="email" value="hacked@evil.com">`

`</form>`

`<script>`

`document.forms[0].submit();`

`</script`

![Screenshot](media/image34.png)

![Screenshot](media/image5.png)

### **Impact**

- Unauthorized modification of sensitive user account details.
- Complete account takeover (if the attacker subsequently triggers a password reset to the newly attached email address).
- Loss of account integrity and user trust.
### **Mitigation / Remediation**

1. **Anti-CSRF Tokens:** Implement unique, unpredictable, and securely generated tokens that must be submitted alongside any state-changing requests. The server must validate this token before processing the action.
1. **SameSite Cookies:** Configure session cookies with the `SameSite=Lax` or `SameSite=Strict` attribute to instruct the browser not to send cookies in cross-site `POST` requests.
1. **Re-authentication:** Require the user to supply their current password or a multi-factor authentication code when performing highly sensitive actions like changing an email address.
### **CVSS Score**

**CVSS v3.1 Score:** 8.1 (High)

**Vector:**[ ](https://www.first.org/cvss/calculator/3.1#CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:N)[CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:N](https://www.first.org/cvss/calculator/3.1#CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:N)

### **CVSS Justification**

- **Attack Vector:** Network (Exploitable remotely via a malicious webpage).
- **Attack Complexity:** Low (The exploit requires basic HTML and requires no special environmental conditions).
- **Privileges Required:** None (The attacker does not need to be authenticated; the vulnerability relies on the *victim's* session).
- **User Interaction:** Required (The victim must be tricked into visiting the attacker's hosted exploit page).
- **Scope:** Unchanged (The vulnerability impacts the vulnerable application itself).
- **Confidentiality Impact:** High (Through subsequent account takeover via password reset).
- **Integrity Impact:** High (The attacker can arbitrarily modify the user's account data).
- **Availability Impact:** None (The attack does not bring down the application server).
## 12. Cross-Site Request Forgery (CSRF) Where Token Validation Depends on Request Method

### **Description**

The application's email update functionality contains a flawed Cross-Site Request Forgery (CSRF) defense. While the server successfully generates and requires a valid CSRF token for `POST` requests, it fails to validate the token if the request method is switched to `GET`.Because the backend framework accepts parameters from both the body (POST) and the URL query string (GET) interchangeably, an attacker can bypass the CSRF protection entirely. By forcing the victim's browser to send a `GET` request to the endpoint, the application skips the token validation logic and processes the email change using only the victim's automatically attached session cookie.

### **Steps to Exploit**

1. Log into the application using the provided credentials (`wiener:peter`).
1. Navigate to the account management page and submit the "Update email" form.
1. Intercept the resulting `POST` request in Burp Suite and send it to the Repeater tab.
1. Right-click the request in Burp Suite and select **"Change request method"** to convert it from a `POST` to a `GET` request.
1. Remove the `csrf` parameter from the URL entirely (or leave it invalid) and send the request. Observe that the server returns a `302 Found` redirect, confirming the email was successfully changed without a valid token.
1. Construct a malicious HTML payload containing a form set to use the `GET` method, pointing to the vulnerable endpoint.
1. Access the Exploit Server, paste the HTML payload into the "Body" section, and click "Deliver exploit to victim" to solve the lab.
### **Proof of Concept**

**Payload:**

`<form action="https://YOUR-LAB-ID.web-security-academy.net/my-account/change-email">`

`<input type="hidden" name="email" value="hacked@evil.com">`

`</form>`

`<script>`

`document.forms[0].submit();`

`</script>`

![Screenshot](media/image24.png)

![Screenshot](media/image3.png)

### **Impact**

- Unauthorized modification of sensitive user account details (email addresses, passwords, etc.).
- Complete account takeover if the attacker subsequently triggers a password reset.
- Loss of account integrity and user trust.
### **Mitigation / Remediation**

1. **Strict Method Routing:** Configure the backend to explicitly reject `GET` requests for any actions that modify state. State-changing actions should only be accessible via `POST`, `PUT`, or `DELETE`.
1. **Universal Token Validation:** Ensure that the CSRF token validation middleware is applied universally to all state-changing endpoints, regardless of the HTTP method used.
1. **Use SameSite Cookies:** Configure session cookies with the `SameSite=Lax` or `Strict` attribute to prevent the browser from attaching them to cross-site requests.
### **CVSS Score**

**CVSS v3.1 Score:** 8.1 (High)

**Vector:**[ ](https://www.first.org/cvss/calculator/3.1#CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:N)[CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:N](https://www.first.org/cvss/calculator/3.1#CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:N)

### **CVSS Justification**

- **Attack Vector:** Network (Exploitable remotely via a malicious webpage).
- **Attack Complexity:** Low (The exploit relies on standard HTML and HTTP manipulation).
- **Privileges Required:** None (The attacker does not need to be authenticated; the exploit uses the victim's session).
- **User Interaction:** Required (The victim must be tricked into visiting the attacker's hosted exploit page).
- **Scope:** Unchanged (The vulnerability impacts the web application itself).
- **Confidentiality Impact:** High (Through subsequent account takeover via password reset).
- **Integrity Impact:** High (The attacker can arbitrarily modify the user's account data).
- **Availability Impact:** None (The attack does not disrupt the application server).
