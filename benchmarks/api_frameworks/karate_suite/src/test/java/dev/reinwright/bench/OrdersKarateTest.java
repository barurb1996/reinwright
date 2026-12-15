package dev.reinwright.bench;

import com.intuit.karate.junit5.Karate;

class OrdersKarateTest {
    @Karate.Test
    Karate testOrdersApi() {
        return Karate.run("classpath:orders.feature");
    }
}
