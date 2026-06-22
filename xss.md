# XSS

## 9. DOM XSS in `document.write` sink using source `location.search` inside a select element

### **Description**

The application contains a DOM-based Cross-Site Scripting (XSS) vulnerability within its stock checker functionality. Client-side JavaScript extracts the `storeId` parameter directly from the URL (`location.search`) and unsafely passes it to the `document.write` sink to dynamically build a drop-down menu.

Because this data is rendered inside a `<select>` element, standard HTML injection (like adding a `<script>` or `<img>` tag directly) is ignored by the browser's HTML parser. However, an attacker can supply a payload that first closes the `<select>` element before injecting malicious HTML, successfully escaping the restricted context and executing arbitrary JavaScript.

### **Steps to Exploit**

1. Navigate to any product details page on the application.
1. Check stock of that product.
1. Observe the URL structure (`/product?productId=1`).
1. Modify the URL, replacing the dummy value with the breakout XSS payload: `/product?productId=1&storeId="></select><img%20src=1%20onerror=alert(1)>`
1. Press Enter to load the modified URL. The browser parses the injected closing `</select>` tag, attempts to render the broken image, and triggers the `onerror` event handler, executing the `alert(1)` pop-up.
### **Proof of Concept**

**Payload:** `"></select><img src=1 onerror=alert(1)>`

**Vulnerable JavaScript Context:** `document.write('<option selected value="' + storeId + '">' + storeId + '</option>');`

**Resulting DOM:** `<select><option selected value=""></select><img src=1 onerror=alert(1)>">...</option></select>`

![Screenshot](media/image4.png)

![Screenshot](media/image42.png)

### **Impact**

- Execution of arbitrary JavaScript in the victim's browser context.
- Theft of sensitive user data, active session tokens, or credentials.
- Unauthorized actions performed on behalf of the victim (e.g., account modifications).
- Potential redirection to malicious sites or delivery of malware.
### **Mitigation / Remediation**

1. Avoid using dangerous DOM sinks like `document.write()`. Use safer alternatives like `textContent` or `innerText` which do not interpret input as HTML.
1. If dynamic HTML generation is required, utilize secure libraries or template engines that perform automatic context-aware encoding.
1. Strictly sanitize and URL-encode all user-controllable data retrieved from sources like `location.search` before rendering it anywhere in the DOM.
### **CVSS Score**

**CVSS v3.1 Score:** 6.1 (Medium) **Vector:**[ ](https://www.first.org/cvss/calculator/3.1#CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N)[CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N](https://www.first.org/cvss/calculator/3.1#CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N)

### **CVSS Justification**

- **Attack Vector:** Network (Exploitable remotely via a malicious crafted link).
- **Attack Complexity:** Low (Payload is standard and requires no special conditions).
- **Privileges Required:** None (Attacker does not need to be authenticated).
- **User Interaction:** Required (The victim must be tricked into clicking the crafted URL).
- **Scope:** Changed (The vulnerability is in the web app, but impacts the user's browser context).
- **Confidentiality Impact:** Low (Attacker can read DOM data and potentially hijack sessions).
- **Integrity Impact:** Low (Attacker can modify the webpage layout or perform actions as the user).
- **Availability Impact:** None (The attack does not disrupt the application server)
## 10. Reflected XSS into a JavaScript string with angle brackets HTML encoded

### **Description**

The application contains a reflected Cross-Site Scripting (XSS) vulnerability within its search query tracking functionality. User input from the search bar is reflected directly into a JavaScript string variable within a `<script>` block.

While the application attempts to mitigate XSS by HTML-encoding angle brackets (`<` and `>`) to prevent standard HTML tag injection, it fails to escape single quotes (`'`). This oversight allows an attacker to break out of the string context and chain arbitrary JavaScript execution using arithmetic operators, entirely bypassing the HTML-encoding defense.

### **Steps to Exploit**

1. Navigate to the application's search bar and submit a random alphanumeric string (e.g., `test`).
1. Intercept the search request using Burp Suite and send it to the Repeater tab.
1. Review the HTTP response and observe that the search term is reflected inside a JavaScript string assignment (e.g., `var searchTerms = 'test';`).
1. Modify the search query parameter in the request to the injection payload: `'-alert(1)-'`
1. Send the request and observe the response. The payload successfully closes the string and uses the subtraction operator to execute the `alert()` function before subtracting another empty string.
1. To verify execution, right-click the request in Burp, select "Copy URL", and paste it into your browser. The `alert(1)` pop-up will trigger immediately upon loading.
### **Proof of Concept**

**Payload:** `'-alert(1)-'`

**Original Output:** `var searchTerms = 'USER_INPUT';`

**Modified Output:** `var searchTerms = ''-alert(1)-'';` *(The JavaScript engine interprets this as:* `[empty string] MINUS [execute alert(1)] MINUS [empty string]`*, successfully firing the payload).*

# ![Screenshot](media/image23.png)

![Screenshot](media/image46.png)

### **Impact**

- Execution of arbitrary malicious JavaScript in the victim's browser context.
- Potential for session hijacking via theft of sensitive cookies or tokens.
- Unauthorized actions performed within the application on behalf of the user.
### **Mitigation / Remediation**

1. **Context-Aware Encoding:** When reflecting user input inside a JavaScript string, strictly use Unicode-escaping (e.g., converting `'` to `\u0027` and `"` to `\u0022`) instead of just HTML-encoding.
1. **Avoid Direct Script Reflection:** Instead of reflecting data directly into `<script>` blocks, safely pass data to the frontend by embedding it in HTML `data-*` attributes, and then retrieve it securely using JavaScript's DOM APIs.
### **CVSS Score**

**CVSS v3.1 Score:** 6.1 (Medium) **Vector:**[ ](https://www.first.org/cvss/calculator/3.1#CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N)[CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N](https://www.first.org/cvss/calculator/3.1#CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N)

### **CVSS Justification**

- **Attack Vector:** Network (Exploitable remotely via a malicious crafted link).
- **Attack Complexity:** Low (Payload is standard and requires no special conditions).
- **Privileges Required:** None (Attacker does not need to be authenticated).
- **User Interaction:** Required (The victim must be tricked into clicking the crafted URL).
- **Scope:** Changed (The vulnerability is in the web app, but impacts the user's browser context).
- **Confidentiality Impact:** Low (Attacker can read DOM data and potentially hijack sessions).
- **Integrity Impact:** Low (Attacker can modify the webpage layout or perform actions as the user).
- **Availability Impact:** None (The attack does not disrupt the application server).
