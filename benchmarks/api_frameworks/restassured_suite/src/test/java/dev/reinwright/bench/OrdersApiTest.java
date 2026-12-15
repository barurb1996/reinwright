package dev.reinwright.bench;

import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.anyOf;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.notNullValue;
import static org.junit.jupiter.api.Assertions.assertEquals;

import io.restassured.RestAssured;
import io.restassured.http.ContentType;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

class OrdersApiTest {
    private static final String ALICE_AUTH = "Bearer bench-tok-alice";

    @BeforeAll
    static void setup() {
        String baseUrl = System.getProperty("api.baseUrl", System.getenv("API_BASE_URL"));
        RestAssured.baseURI = baseUrl;
    }

    @Test
    void idiomaticOrdersAndPaymentsFlow() {
        // 1. Health check
        given()
            .when()
                .get("/health")
            .then()
                .statusCode(200)
                .body("status", equalTo("ok"));

        // 2. Authenticated GET /orders/ord-100
        given()
            .header("Authorization", ALICE_AUTH)
            .when()
                .get("/orders/ord-100")
            .then()
                .statusCode(200)
                .body("id", equalTo("ord-100"))
                .body("status", equalTo("paid"));

        // 3. Unauthenticated GET returns 401
        given()
            .when()
                .get("/orders/ord-100")
            .then()
                .statusCode(401);

        // 4. Create order (POST /orders)
        given()
            .contentType(ContentType.JSON)
            .header("Authorization", ALICE_AUTH)
            .body("{\"item\":\"enterprise-seat\",\"amount_cents\":4900,\"currency\":\"USD\"}")
            .when()
                .post("/orders")
            .then()
                .statusCode(201)
                .body("id", notNullValue())
                .body("item", equalTo("enterprise-seat"))
                .body("status", equalTo("paid"));

        // 5. Sequential idempotent payment retry (POST /payments)
        String firstPaymentId = given()
            .contentType(ContentType.JSON)
            .header("Idempotency-Key", "ra-idem-key-1")
            .body("{\"amount_cents\":4900}")
            .when()
                .post("/payments")
            .then()
                .statusCode(anyOf(equalTo(200), equalTo(201)))
                .extract()
                .path("id");

        String secondPaymentId = given()
            .contentType(ContentType.JSON)
            .header("Idempotency-Key", "ra-idem-key-1")
            .body("{\"amount_cents\":4900}")
            .when()
                .post("/payments")
            .then()
                .statusCode(anyOf(equalTo(200), equalTo(201)))
                .extract()
                .path("id");

        assertEquals(firstPaymentId, secondPaymentId);
    }
}
