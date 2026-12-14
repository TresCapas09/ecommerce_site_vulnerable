# Fix 4 — Open redirect after login

| | |
|---|---|
| **Vulnerability** | Open redirect via the `next` parameter on login and register |
| **CWE** | CWE-601: URL Redirection to Untrusted Site ('Open Redirect') |
| **File** | `ecommerce_vul/src/main/java/com/example/ecommercewebapp/controller/AuthController.java` (`login` and `register` methods) |
| **Branch** | `fix/open-redirect` |

## Problem
After a successful login, the app redirected to whatever was in `next`, including `https://evil.example`. That lets an attacker send a real-looking `/login?next=...` phishing link that sends the victim to an attacker's site after login. `register` passed `next` through the same way.

## Before
```java
// login
if (next != null && !next.isBlank()) {
    return "redirect:" + next;
}
// register
if (next != null && !next.isBlank()) {
    return "redirect:/login?next=" + next;
}
```

## After
```java
// login
if (isLocalPath(next)) {
    return "redirect:" + next;
}
// register
if (isLocalPath(next)) {
    return "redirect:/login?next=" + next;
}

// Only redirect to a local path; reject absolute or protocol-relative URLs
// ("//host" and "/\host" are both treated as another host by browsers).
private static boolean isLocalPath(String next) {
    return next != null && next.startsWith("/") && !next.startsWith("//") && !next.startsWith("/\\");
}
```
This is the check from the fix guide (`startsWith("/")` and not `//`), put in one helper used by both methods. It also rejects `/\host`, which browsers treat the same as `//host`.

## Re-test
```bash
curl -s -i -X POST http://localhost:8080/login --data-urlencode "username=testuser" --data-urlencode "password=password1" --data-urlencode "next=https://example.com" | grep -i location
```

| `next` value | Before fix | After fix |
|---|---|---|
| `https://example.com` (re-test) | `Location: https://example.com` | `Location: http://localhost:8080/catalog;jsessionid=...` |
| `//evil.com` | — | `Location: .../catalog` |
| `/\evil.com` | — | `Location: .../catalog` |
| `/checkout` (legit local path) | — | `Location: .../checkout` (still works) |

**Result: PASS**
