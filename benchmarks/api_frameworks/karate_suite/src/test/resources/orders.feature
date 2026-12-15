Feature: Idiomatic Karate DSL Orders & Payments API Suite

  Background:
    * url karate.properties['api.baseUrl']
    * def aliceAuth = 'Bearer bench-tok-alice'

  Scenario: Health, auth, order schema match, create order, and sequential idempotency
    # 1. Health check
    Given path '/health'
    When method get
    Then status 200
    And match response.status == 'ok'

    # 2. Authenticated GET /orders/ord-100 with idiomatic Karate schema match
    Given path '/orders/ord-100'
    And header Authorization = aliceAuth
    When method get
    Then status 200
    And match response ==
      """
      {
        id: 'ord-100',
        owner: '#string',
        item: '#string',
        amount_cents: '#number',
        currency: '#string',
        status: 'paid'
      }
      """

    # 3. Unauthenticated GET returns 401
    Given path '/orders/ord-100'
    When method get
    Then status 401

    # 4. Create order (POST /orders)
    Given path '/orders'
    And header Authorization = aliceAuth
    And request { item: 'enterprise-seat', amount_cents: 4900, currency: 'USD' }
    When method post
    Then status 201
    And match response.item == 'enterprise-seat'
    And match response.status == 'paid'

    # 5. Sequential idempotent payment retry (POST /payments)
    Given path '/payments'
    And header Idempotency-Key = 'karate-idem-key-1'
    And request { amount_cents: 4900 }
    When method post
    Then assert responseStatus == 200 || responseStatus == 201
    * def firstId = response.id

    Given path '/payments'
    And header Idempotency-Key = 'karate-idem-key-1'
    And request { amount_cents: 4900 }
    When method post
    Then assert responseStatus == 200 || responseStatus == 201
    And match response.id == firstId
