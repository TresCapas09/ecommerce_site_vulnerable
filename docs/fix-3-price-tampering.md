# Fix 3 — Checkout price / status / user tampering

| | |
|---|---|
| **Vulnerability** | Business-logic price tampering, order-status mass assignment, and ordering as another user (IDOR) at checkout |
| **CWE** | CWE-840: Business Logic Errors · CWE-915: Improperly Controlled Modification of Dynamically-Determined Object Attributes |
| **File** | `ecommerce_vul/src/main/java/com/example/ecommercewebapp/controller/CheckoutController.java` (`placeOrder` method) |
| **Branch** | `fix/price-tampering` |

This one change closes three findings:
1. **Price tampering:** the order total came from the client-sent cart `price`/`discount` or a raw `overrideTotal` parameter.
2. **Status mass assignment:** `orderStatus` came from the request, so an order could be placed already marked `Delivered`.
3. **User override:** an optional `userId` request parameter let a caller place orders as any user.

## Before
```java
public String placeOrder(@RequestParam(required = false) String userId,
                         ...
                         @RequestParam(required = false) String orderStatus,   // mass assignment
                         @RequestParam(required = false) String overrideTotal, // price tampering
                         ...)
String effectiveUserId = (userId != null && !userId.isBlank())
        ? userId : (String) session.getAttribute("userId");
...
BigDecimal price = (BigDecimal) item.get("price");        // from client
BigDecimal discount = (BigDecimal) item.get("discount");  // from client
...
if (overrideTotal != null && !overrideTotal.isBlank()) {
    finalTotal = new BigDecimal(overrideTotal.trim());
}
String status = (orderStatus != null && !orderStatus.isBlank()) ? orderStatus : "Pending";
```

## After
```java
public String placeOrder(@RequestParam String shippingName,
                         @RequestParam(required = false) String shippingNotes, ...)

String effectiveUserId = (String) session.getAttribute("userId");

for (Map<String, Object> item : items) {
    int qty = (Integer) item.get("quantity");
    if (qty < 1) continue; // zero/negative quantities would make a negative total
    String productId = String.valueOf(item.get("productId"));

    Map<String, Object> product = jdbcTemplate.queryForMap(
        "SELECT product_name, product_price, voucher_discount FROM products WHERE id = ?::uuid", productId);
    BigDecimal price = (BigDecimal) product.get("product_price");
    BigDecimal discount = (BigDecimal) product.get("voucher_discount");
    String productName = (String) product.get("product_name");

    BigDecimal lineTotal = price.multiply(BigDecimal.valueOf(qty));
    BigDecimal finalTotal = lineTotal.subtract(
        lineTotal.multiply(discount).divide(BigDecimal.valueOf(100)));

    String status = "Pending"; // server-controlled
    // existing INSERT INTO orders (...) unchanged; binds productId, productName, price, finalTotal, status
}
```
The `userId`, `orderStatus` and `overrideTotal` parameters were removed. Price, discount and product name are read from the `products` table, the user always comes from the session, and status is always `Pending`. Zero or negative quantities are skipped.

## Re-test
```bash
curl -s -c jar.txt -X POST http://localhost:8080/login --data-urlencode "username=testuser" --data-urlencode "password=password1"
PID=$(curl -s "http://localhost:8080/api/products?size=1" | grep -o '"id":"[^"]*"' | head -1 | cut -d'"' -f4)
curl -s -b jar.txt -X POST http://localhost:8080/cart/add --data-urlencode "productId=$PID" --data-urlencode "productName=Item" --data-urlencode "price=0.01" --data-urlencode "quantity=1" --data-urlencode "discount=99"
NID=$(curl -s -b jar.txt -X POST http://localhost:8080/checkout --data-urlencode "shippingName=RETEST" --data-urlencode "overrideTotal=0.01" --data-urlencode "orderStatus=Delivered" | grep -ioE "[0-9a-f-]{36}" | head -1)
curl -s "http://localhost:8080/order/$NID" | grep -iE "Total|Status"
```

Product under test: *Action Camera*, DB price **$168.23**, DB voucher discount **39.14%**, so the expected total is 168.23 × (1 − 0.3914) = **$102.38**.

| | Result |
|---|---|
| Before fix | `Total: $0.01` · `Status: Delivered` |
| After fix | `Total: $102.38` · `Status: Pending` |

**Result: PASS**
