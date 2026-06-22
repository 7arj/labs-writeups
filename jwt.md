# JWT

## 15. JWT Authentication Bypass via Algorithm Confusion with No Exposed Key

### **Description**

The application uses JWTs signed with an RSA key pair, but its verification logic is vulnerable to an algorithm confusion attack because it trusts the `alg` header. By obtaining two valid JWTs, an attacker can use tools like **sig2n** to derive the server's RSA public key. The attacker can then forge a token by changing the algorithm from **RS256** to **HS256** and signing it with the derived public key as the HMAC secret. Since the server incorrectly uses its public key as a symmetric key during verification, the forged token is accepted, leading to authentication bypass. .

### **Steps to Exploit**

1. Log in to the application using standard credentials (`wiener:peter`) and save the JWT session cookie. Log out and log back in to capture a second valid JWT.
1. Open a terminal and use the `portswigger/sig2n` Docker image, passing the two captured JWTs as arguments to brute-force the public key modulus (`n`).
1. Test each tampered JWT in Burp Suite against the `/my-account` endpoint until you receive a `200 OK` response, which identifies the correct `X.509` Base64-encoded public key.
1. Copy the verified Base64-encoded `X.509` key from the terminal.
1. In Burp Suite, open the **JWT Editor Keys** tab, generate a **New Symmetric Key**, and replace the `k` property value with the copied `X.509` public key. Save the key.
1. Intercept a request to the `/admin` endpoint and view it in the JSON Web Token tab.
1. Modify the header `alg` parameter to `HS256` and change the payload `sub` claim to `administrator`.
1. Click **Sign**, select your generated symmetric key, and click OK.
1. Send a request to `/admin/delete?username=carlos` to solve the lab.
### **Proof of Concept**

**Original JWT (Decoded Structure):** Header: `{"alg": "RS256", "typ": "JWT"}` Payload: `{"iss": "portswigger", "sub": "wiener", "exp": 1625412300}`

**Forged JWT (Modified Structure):** Header: `{"alg": "HS256", "typ": "JWT"}` Payload: `{"iss": "portswigger", "sub": "administrator", "exp": 1625412300}` Signature: *[Signed symmetrically using the server's own RSA Public Key as the secret string]*

![Screenshot](media/image17.png)

![Screenshot](media/image18.png)

![Screenshot](media/image6.png)

### **Impact**

- Complete authentication bypass and horizontal/vertical privilege escalation.
- Unauthorized access to highly sensitive administrative interfaces.
- Arbitrary modification or deletion of user accounts and application data.
- Total compromise of the JWT trust model.
### **Mitigation / Remediation**

1. **Hardcode the Verification Algorithm:** The backend application must never dynamically determine the verification algorithm based on the client-controlled `alg` header in the JWT. It should be hardcoded to strictly require and verify using `RS256`.
1. **Use Robust JWT Libraries:** Ensure the underlying JWT parsing library protects against algorithm confusion by strictly separating symmetric (`verify(token, secret)`) and asymmetric (`verify(token, publicKey)`) validation functions.
1. **Key Type Validation:** If dynamic algorithms must be supported, enforce strict type checking to ensure that asymmetric public keys cannot be mathematically coerced into symmetric validation routines.
### **CVSS Score**

**CVSS v3.1 Score:** 8.8 (High)

**Vector:**[ ](https://www.first.org/cvss/calculator/3.1#CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H)[CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H](https://www.first.org/cvss/calculator/3.1#CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H)

### **CVSS Justification**

- **Attack Vector:** Network (Exploitable remotely via standard HTTP requests).
- **Attack Complexity:** Low (While the math is complex, the exploitation process is highly repeatable using standard automated tooling).
- **Privileges Required:** Low (The attacker only needs a basic low-privileged user account to extract the initial valid JWTs required for brute-forcing).
- **User Interaction:** None (Executes directly via server-side manipulation).
- **Scope:** Unchanged (Impact is contained to the vulnerable application).
- **Confidentiality Impact:** High (Full visibility into administrative panels).
- **Integrity Impact:** High (Ability to arbitrarily delete users and forge identity).
- **Availability Impact:** High (Ability to delete users causes service disruption).
## 16. JWT Authentication Bypass via Flawed Signature Verification

### **Description**

The application utilizes JSON Web Tokens (JWT) for session management but suffers from a critical configuration flaw: it supports the `none` algorithm.

The `alg` parameter in a JWT header tells the server which algorithm was used to sign the token. If a server is insecurely configured to accept the `none` algorithm, it bypasses cryptographic verification entirely. An attacker can decode their session token, change the `alg` header to `none`, alter the `sub` (subject) claim to `administrator`, and simply delete the cryptographic signature from the token. The backend processes this forged, unsigned token as valid, granting immediate administrative privileges.

### **Steps to Exploit**

1. Log in to the application using the provided low-privileged credentials (`wiener:peter`).
1. In Burp Suite, navigate to **Proxy > HTTP history**, locate the `GET /my-account` request, and send it to the **Repeater** tab.
1. Change the URL path in the request to `/admin` to verify that access is currently restricted.
1. Using the Burp Suite **Inspector** panel, highlight the JWT payload and change the `sub` claim from `"wiener"` to `"administrator"`. Click **Apply changes**.
1. Highlight the JWT header in the Inspector panel and change the `alg` parameter to `"none"`. Click **Apply changes**.
1. In the raw message editor, carefully delete the cryptographic signature (the final string of characters after the second period), ensuring you **leave the trailing dot intact**. The final token structure must look like `Base64Header.Base64Payload.`
1. Send the modified request to `/admin`. Observe the `200 OK` response confirming access to the admin panel.
1. Locate the user deletion endpoint in the HTML response and change the request path to `/admin/delete?username=carlos`.
1. Send the request with the forged token still in the cookie to execute the deletion and solve the lab.
### **Proof of Concept**

**Original JWT (Decoded Structure):** Header: `{"alg": "RS256", "typ": "JWT"}` Payload: `{"iss": "portswigger", "sub": "wiener", "exp": 1625412300}` Signature: `[Valid Cryptographic Signature]`

**Modified JWT (Forged Structure):** Header: `{"alg": "none", "typ": "JWT"}` Payload: `{"iss": "portswigger", "sub": "administrator", "exp": 1625412300}` Signature: *[Deleted, leaving only the trailing period]*

![Screenshot](media/image8.png)

![Screenshot](media/image11.png)

### **Impact**

- Complete authentication bypass and horizontal/vertical privilege escalation.
- Unauthorized access to highly sensitive administrative interfaces.
- Arbitrary modification or deletion of user accounts and application data.
### **Mitigation / Remediation**

1. **Reject 'none' Algorithm:** Explicitly configure the JWT verification library to reject tokens specifying the `none` algorithm.
1. **Hardcode Expected Algorithms:** Do not implicitly trust the `alg` header provided by the client. Hardcode the expected signing algorithm (e.g., `RS256` or `HS256`) in the backend verification logic.
1. **Enforce Signature Validation:** Ensure the backend requires a valid cryptographic signature for all incoming JWTs before processing payload claims.
### **CVSS Score**

**CVSS v3.1 Score:** 8.8 (High)

**Vector:**[ ](https://www.first.org/cvss/calculator/3.1#CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H)[CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H](https://www.first.org/cvss/calculator/3.1#CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H)

### **CVSS Justification**

- **Attack Vector:** Network (Exploitable remotely via standard HTTP requests).
- **Attack Complexity:** Low (Payload manipulation requires only basic Base64 decoding/encoding and deleting text).
- **Privileges Required:** Low (The attacker needs a basic user account to obtain the initial valid JWT structure).
- **User Interaction:** None (Executes directly via server-side manipulation).
- **Scope:** Unchanged (Impact is contained to the vulnerable application).
- **Confidentiality Impact:** High (Full visibility into administrative panels).
- **Integrity Impact:** High (Ability to arbitrarily delete users and forge identity).
- **Availability Impact:** High (Ability to delete users causes service disruption).
