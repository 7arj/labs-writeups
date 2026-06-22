# Authentication

# 13.Two-Factor Authentication (2FA) Simple Bypass

### **Description**

The application contains a critical logic flaw in its two-factor authentication (2FA) implementation. While the application successfully prompts for a 2FA verification code after primary credentials (username and password) are entered, it fails to enforce this requirement server-side before granting access to protected endpoints.

When a user submits valid primary credentials, the application prematurely sets a valid session cookie or authentication state. By manually navigating to restricted pages (such as `/my-account`) instead of submitting the 2FA code, an attacker can completely bypass the second authentication factor and gain unauthorized access to the victim's account.

### **Steps to Exploit**

1. Log in to the application using your own attacker credentials (`wiener:peter`).
1. Retrieve the 2FA code from the email client, complete the login process, and navigate to your account dashboard.
1. Make a note of the exact URL for the account page (e.g., `/my-account`).
1. Log out of the attacker account to clear the session.
1. Initiate a new login using the compromised victim credentials (`carlos:montoya`).
1. When the application pauses the login flow and prompts for the 2FA verification code, ignore the input form.
1. Manually change the browser's address bar to navigate directly to the previously noted URL: `/my-account`.
![Screenshot](media/image21.png)

### **Impact**

- Complete bypass of the application's secondary authentication layer.
- Unauthorized account takeover, leading to full exposure of sensitive user data.
- Nullification of 2FA security benefits, leaving users vulnerable to credential stuffing and phishing attacks even if they have 2FA enabled.
### **Mitigation / Remediation**

1. **Strict Session State Management:** Users must be explicitly marked with a "partially authenticated" or "pending 2FA" state upon entering correct primary credentials. A full session token must *only* be issued after the 2FA code is successfully verified.
1. **Enforce Endpoint Access Controls:** All protected endpoints must verify that the incoming request contains a *fully authenticated* session flag.
1. **Redirection Logic:** If a user in a "partially authenticated" state attempts to access any protected resource, the server should deny access and immediately redirect them back to the 2FA verification page.
### **CVSS Score**

**CVSS v3.1 Score:** 8.8 (High)

**Vector:**[ ](https://www.first.org/cvss/calculator/3.1#CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N)[CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N](https://www.first.org/cvss/calculator/3.1#CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N)

### **CVSS Justification**

- **Attack Vector:** Network (Exploitable remotely via standard web navigation).
- **Attack Complexity:** Low (The exploit requires simply changing the URL in the browser).
- **Privileges Required:** Low (The attacker must possess the victim's primary username and password to reach the 2FA stage).
- **User Interaction:** None (Executes directly via attacker manipulation).
- **Scope:** Unchanged (Impact is contained to the vulnerable application).
- **Confidentiality Impact:** High (Attacker gains full access to the victim's private account data).
- **Integrity Impact:** High (Attacker can fully modify the victim's account settings and data).
- **Availability Impact:** None (The attack does not disrupt the application server).
## 14. Password Reset Broken Logic

### **Description**

The application contains a critical logic flaw within its password reset mechanism. While the application successfully generates a reset token and emails it to the user, the final step of the process—submitting the new password—fails to validate or even require this token.

Furthermore, the backend relies on a client-controllable hidden `username` parameter within the final POST request to determine which account's password should be updated. By removing the token from the request and modifying the `username` parameter to target a victim, an attacker can arbitrarily overwrite any user's password without needing access to their email account or a valid reset token.

### **Steps to Exploit**

1. Navigate to the application's "Forgot your password?" page and request a reset for your own attacker account (`wiener`).
1. Access your email client, click the provided password reset link, and submit a new password.
1. In Burp Suite, go to **Proxy > HTTP history** and locate the final `POST /forgot-password` request where the new password was submitted. Send this request to **Repeater**.
1. Observe the request structure: it contains a `temp-forgot-password-token` parameter in the URL (and potentially the body) and a hidden `username` parameter in the body.
1. In Repeater, modify the request:
  1. Delete the value of the `temp-forgot-password-token` parameter so it is empty.
  1. Change the `username` parameter from `wiener` to the victim's username: `carlos`.
  1. Set the `new-password-1` and `new-password-2` fields to a known password of your choosing.
1. Send the modified request. The server processes the password change for Carlos instead of Wiener.
1. Return to the browser and log in using the username `carlos` and the password you just set to access the victim's account.
### **Proof of Concept**

`POST /forgot-password?temp-forgot-password-token= HTTP/2`

`Host: YOUR-LAB-ID.web-security-academy.net`

`Content-Type: application/x-www-form-urlencoded`

`temp-forgot-password-token=&username=carlos&new-password-1=hacked123&new-password-2=hacked123`

![Screenshot](media/image2.png)

![Screenshot](media/image12.png)

### **Impact**

- Complete account takeover for any registered user, including administrators.
- Unauthorized access to sensitive personal data and account functionalities.
- Total loss of account confidentiality, integrity, and availability for the legitimate owner.
### **Mitigation / Remediation**

1. **Strict Token Validation:** The backend must rigorously validate the presence, validity, and expiration of the password reset token during the *final* password submission step, not just when initially rendering the reset form.
1. **Bind State to the Token:** Never rely on client-supplied hidden fields (like `username`) to identify which account is being modified. The server must independently look up the user account securely tied to the validated reset token in the database.
1. **Invalidate Tokens:** Ensure reset tokens are strictly single-use and are immediately invalidated after a successful password change.
### **CVSS Score**

**CVSS v3.1 Score:** 9.8 (Critical) **Vector:**[ ](https://www.first.org/cvss/calculator/3.1#CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H)[CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H](https://www.first.org/cvss/calculator/3.1#CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H)

### **CVSS Justification**

- **Attack Vector:** Network (Exploitable remotely via standard HTTP requests).
- **Attack Complexity:** Low (The flaw is trivial to exploit using basic proxy manipulation).
- **Privileges Required:** None (The attacker executes this prior to authentication, interacting only with the public forgot-password endpoint).
- **User Interaction:** None (The victim is completely unaware and no interaction is required on their part).
- **Scope:** Unchanged (Impact is contained to the vulnerable application).
- **Confidentiality Impact:** High (Attacker gains full access to the victim's account data).
- **Integrity Impact:** High (Attacker can fully modify the victim's account and password).
- **Availability Impact:** High (The legitimate user is locked out of their account).
