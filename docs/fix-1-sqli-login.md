# Fix 1 — SQL injection on login

| | |
|---|---|
| **Vulnerability** | SQL injection (authentication bypass) |
| **CWE** | CWE-89: Improper Neutralization of Special Elements used in an SQL Command |
| **File** | `ecommerce_vul/src/main/java/com/example/ecommercewebapp/controller/AuthController.java` (`login` method) |
| **Branch** | `fix/sqli-login` |

## Problem
The login query was built by concatenating `username` and `password` into the SQL string. A username such as `admin'-- ` comments out the password check and logs the attacker in as `admin`. The "does this username exist" query had the same flaw.

## Before
```java
String sql = "SELECT id, username, role, name, lastname FROM users " +
        "WHERE username = '" + username + "' AND password = '" + password + "'";
rows = jdbcTemplate.queryForList(sql);
...
Long exists = jdbcTemplate.queryForObject(
        "SELECT count(*) FROM users WHERE username = '" + username + "'", Long.class);
```

## After
```java
String sql = "SELECT id, username, role, name, lastname FROM users " +
        "WHERE username = ? AND password = ?";
rows = jdbcTemplate.queryForList(sql, username, password);
...
Long exists = jdbcTemplate.queryForObject(
        "SELECT count(*) FROM users WHERE username = ?", Long.class, username);
```
Both queries now use bound parameters (a JDBC `PreparedStatement` under the hood), so user input is always treated as data and never as SQL.

## Re-test
```bash
curl -s -i -X POST http://localhost:8080/login --data-urlencode "username=admin'-- " --data-urlencode "password=x" | grep -i location
```

| | Result |
|---|---|
| Before fix | `Location: http://localhost:8080/catalog;jsessionid=...` (logged in as admin, bypass works) |
| After fix | *(no output)*: no redirect, login rejected |

Normal login (`testuser` / `password1`) still redirects to `/catalog`.

**Result: PASS**
