# Business Logic Vulnerabilities

## 21. Inconsistent security controls

### **Description**

The application restricts administrative functionality to employees of a specific organization, relying on the user's email domain (`@dontwannacry.com`) as the sole indicator of privilege.

While the initial account registration process securely requires email verification, the application's "Update email" functionality contains a critical logic flaw. It allows a logged-in user to change their email address to the privileged `@dontwannacry.com` domain without enforcing a secondary verification step to prove ownership of that new inbox. By updating their email, an attacker successfully tricks the backend business logic into classifying them as an employee, granting full access to the otherwise hidden `/admin` panel.

### **Steps to Exploit**

1. Navigate to the application's account registration page. Note the informational text stating that "DontWannaCry" employees should use their company email addresses.
1. Register a standard user account using the provided temporary email client address (e.g., `test@YOUR-EMAIL-ID.web-security-academy.net`).
1. Access the email client, click the confirmation link to verify the initial address, and log in to the application.
1. Navigate to the "My account" dashboard.
1. Locate the email update form and change your email address to a spoofed corporate address: `attacker@dontwannacry.com`.
1. Submit the form. Notice that the application immediately accepts the new email address without requiring you to click a verification link sent to that `@dontwannacry.com` inbox.
1. Manually type `/admin` into the browser's address bar and press Enter.
1. Observe that the admin panel successfully loads because the backend now recognizes your account as an employee.
1. Click the link to delete the user `carlos` to solve the lab.
### **Proof of Concept**

**Vulnerable Business Logic Flow:**

1. Initial State: `user@temp-domain.com` -> Role: Standard User
1. Action: User updates email to `hacker@dontwannacry.com` (Unverified)
1. New State: `hacker@dontwannacry.com` -> Role: Administrator
![Screenshot](media/image25.png)

### **Impact**

- Vertical privilege escalation (standard user to administrator).
- Unauthorized access to highly sensitive administrative interfaces.
- Arbitrary modification or deletion of user accounts and application data.
### **Mitigation / Remediation**

1. **Mandatory Verification:** Never apply changes to a user's email address until the user explicitly clicks a secure, time-limited verification link sent to that *new* specific inbox.
1. **Decouple Privileges from Modifiable Fields:** Do not determine user roles or access controls dynamically based on user-controllable profile fields (like an email string).
1. **Explicit Role Assignment:** Administrative privileges should be explicitly assigned by an existing administrator within the database via a dedicated role-management system, rather than automatically inferred by an email regex.
### **CVSS Score**

**CVSS v3.1 Score:** 8.8 (High) **Vector:**[ ](https://www.first.org/cvss/calculator/3.1#CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H)[CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H](https://www.first.org/cvss/calculator/3.1#CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H)

### **CVSS Justification**

- **Attack Vector:** Network (Exploitable remotely via standard HTTP requests).
- **Attack Complexity:** Low (Exploitation requires only basic interaction with the web UI).
- **Privileges Required:** Low (The attacker only needs a basic standard user account to access the email update feature).
- **User Interaction:** None (Executes directly via server-side manipulation).
- **Scope:** Unchanged (Impact is contained to the vulnerable application).
- **Confidentiality Impact:** High (Full visibility into administrative panels).
- **Integrity Impact:** High (Ability to arbitrarily delete users).
- **Availability Impact:** High (Ability to delete users causes service disruption).
## 22. Inconsistent handling of exceptional input

### **Description**

The application contains a critical business logic flaw caused by inconsistent handling of exceptional input lengths between its email verification system and its core database.

The application restricts administrative functionality to users with the `@dontwannacry.com` email domain. During registration, the email verification service successfully processes and routes confirmation emails to exceptionally long addresses. However, when the account is finalized in the database, the application silently truncates the email string to a maximum of 255 characters.

By meticulously crafting an email address where the `m` in `@dontwannacry.com` is exactly the 255th character, followed by a valid attacker-controlled subdomain, the attacker receives the verification email successfully. Once verified, the database truncates the attacker's domain, leaving only the spoofed corporate address and granting the attacker immediate administrative privileges upon logging in.

### **Steps to Exploit**

1. Navigate to the application's account registration page. Note the informational text stating that "DontWannaCry" employees should use their company email addresses.
1. Access the provided email client and make a note of your unique email server domain (e.g., `exploit-0af900d4047251298169883701900099.exploit-server.net`).
1. Construct a malicious email address payload. You must pad the local part of the email address (before the `@`) with enough characters so that the end of `@dontwannacry.com` hits exactly the 255-character limit.
1. Register a new account using the crafted payload (238 `A`s + `@dontwannacry.com` + `.your-exploit-server.net`).
1. Go to the email client, locate the confirmation email sent to your actual exploit server address, and click the registration link.
1. Log in to the application with the newly verified account.
1. Navigate to the "My account" page. Observe that your email address has been truncated to exactly 255 characters, effectively stripping away your exploit server domain and leaving a valid `@dontwannacry.com` address.
1. Manually navigate to `/admin` in your browser. The backend now recognizes you as an employee and grants access.
1. Click the link to delete the user `carlos` to solve the lab.
### **Proof of Concept**

**Injected Payload (Registration):** `AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA@dontwannacry.com.exploit-0af900d4047251298169883701900099.exploit-server.net`

**Database State (Post-Truncation):** `AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA@dontwannacry.com`

![Screenshot](media/image1.png)

![Screenshot](media/image43.png)

### **Impact**

- Vertical privilege escalation (unauthenticated user to administrator).
- Complete bypass of corporate email domain restrictions.
- Unauthorized access to highly sensitive administrative interfaces and arbitrary modification or deletion of user accounts.
### **Mitigation / Remediation**

1. **Consistent Input Validation:** Enforce strict length limits at the very edge of the application (the frontend and the initial API controllers). Reject input that exceeds the 255-character database limit with a validation error rather than silently truncating it.
1. **Standardized Data Types:** Ensure that the data type and length constraints for critical fields like `email` are completely uniform across all microservices, email handling libraries, and the underlying database.
1. **Strict Domain Matching:** When checking for privileged domains, parse the email address strictly (e.g., using a dedicated email parsing library) rather than relying on simple string matching, ensuring the allowed domain is the absolute end of the validated string.
### **CVSS Score**

**CVSS v3.1 Score:** 9.8 (Critical)

**Vector:**[ ](https://www.first.org/cvss/calculator/3.1#CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H)[CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H](https://www.first.org/cvss/calculator/3.1#CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H)

### **CVSS Justification**

- **Attack Vector:** Network (Exploitable remotely via standard HTTP requests).
- **Attack Complexity:** Low (Exploitation requires only character counting and standard web interaction).
- **Privileges Required:** None (The vulnerability exists in the unauthenticated registration flow).
- **User Interaction:** None (Executes directly via server-side manipulation).
- **Scope:** Unchanged (Impact is contained to the vulnerable application).
- **Confidentiality Impact:** High (Full visibility into administrative panels).
- **Integrity Impact:** High (Ability to arbitrarily delete users).
- **Availability Impact:** High (Ability to delete users causes service disruption).
