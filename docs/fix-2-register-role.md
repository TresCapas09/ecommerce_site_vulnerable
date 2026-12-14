# Fix 2 — Privilege escalation at registration

| | |
|---|---|
| **Vulnerability** | Mass assignment: client-chosen role at registration, leading to privilege escalation |
| **CWE** | CWE-915: Improperly Controlled Modification of Dynamically-Determined Object Attributes |
| **File** | `ecommerce_vul/src/main/java/com/example/ecommercewebapp/controller/AuthController.java` (`register` method) |
| **Branch** | `fix/register-role` |

## Problem
`POST /register` accepted an optional `role` parameter and saved it as the new account's role. Anyone could self-register with `role=admin` and get an admin account.

## Before
```java
@RequestParam(required = false) String role, // mass assignment
...
String effectiveRole = (role == null || role.isBlank()) ? "user" : role;
```

## After
```java
// Ignore any client-supplied role; new accounts are always normal users.
String effectiveRole = "user";
```
The `role` request parameter was also removed from the method signature, so the server no longer reads it at all. (The hidden `role` field in `register.html` is now ignored.)

## Re-test
```bash
curl -s -X POST http://localhost:8080/register --data-urlencode "username=hacker2" --data-urlencode "password=Passw0rd1" --data-urlencode "name=H" --data-urlencode "lastname=K" --data-urlencode "role=admin"
curl -s -i -X POST http://localhost:8080/login --data-urlencode "username=hacker2" --data-urlencode "password=Passw0rd1" | grep -i "set-cookie"
```

| | Result |
|---|---|
| Before fix | `Set-Cookie: role=admin; Path=/` |
| After fix | `Set-Cookie: role=user; Path=/` |

**Result: PASS**
