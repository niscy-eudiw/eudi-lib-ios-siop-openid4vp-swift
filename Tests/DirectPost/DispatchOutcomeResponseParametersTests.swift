/*
 * Copyright (c) 2023 European Commission
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
import XCTest
@preconcurrency import SwiftyJSON

@testable import OpenID4VP

final class DispatchOutcomeResponseParametersTests: XCTestCase {

  private let responseURI = URL(string: "https://example.org/response")!

  private func dispatch(
    json: JSON,
    statusCode: Int = 200,
    service: AuthorisationServiceType = AuthorisationService()
  ) async throws -> DispatchOutcome {
    let dispatcher = ErrorDispatcher(
      service: service,
      error: ValidationError.invalidTransactionData("Invalid"),
      details: .init(
        responseMode: .directPost(responseURI: responseURI),
        nonce: "nonce",
        state: "state",
        clientId: nil,
        responseEncryptionSpecification: nil
      )
    )
    let poster = Poster(session: NetworkingMock(json: json, statusCode: statusCode))
    return try await dispatcher.dispatch(poster: poster)
  }

  func testAcceptedOutcomeExposesAdditionalParameters() async throws {
    let outcome = try await dispatch(json: [
      "redirect_uri": "https://example.org/callback",
      "transaction_id": "abc-123",
      "nested": ["flag": true]
    ])

    guard case .accepted(let redirectURI, let responseParameters) = outcome else {
      return XCTFail("Expected accepted outcome, got \(outcome)")
    }
    XCTAssertEqual(redirectURI, URL(string: "https://example.org/callback"))
    XCTAssertEqual(responseParameters?["transaction_id"].string, "abc-123")
    XCTAssertEqual(responseParameters?["nested"]["flag"].bool, true)
    XCTAssertEqual(responseParameters?["redirect_uri"].string, "https://example.org/callback")
  }

  func testAcceptedOutcomeWithoutRedirectURIStillExposesParameters() async throws {
    let outcome = try await dispatch(json: ["transaction_id": "abc-123"])

    guard case .accepted(let redirectURI, let responseParameters) = outcome else {
      return XCTFail("Expected accepted outcome, got \(outcome)")
    }
    XCTAssertNil(redirectURI)
    XCTAssertEqual(responseParameters?["transaction_id"].string, "abc-123")
  }

  func testRejectedOutcomeExposesResponseParameters() async throws {
    let outcome = try await dispatch(
      json: ["error": "invalid_request", "redirect_uri": "https://example.org/error"],
      statusCode: 400
    )

    guard case .rejected(let redirectURI, let responseParameters) = outcome else {
      return XCTFail("Expected rejected outcome, got \(outcome)")
    }
    XCTAssertEqual(redirectURI, URL(string: "https://example.org/error"))
    XCTAssertEqual(responseParameters?["error"].string, "invalid_request")
  }

  func testNonJSONObjectBodyHasNoResponseParameters() {
    let plainText = DispatchOutcome(responseBody: Data("OK".utf8), success: true)
    XCTAssertEqual(plainText, .accepted(redirectURI: nil, responseParameters: nil))

    let array = DispatchOutcome(responseBody: Data("[1,2]".utf8), success: false)
    XCTAssertEqual(array, .rejected(redirectURI: nil, responseParameters: nil))
  }

  func testCodableRoundTripKeepsResponseParameters() throws {
    let outcome = DispatchOutcome.accepted(
      redirectURI: URL(string: "https://example.org/callback"),
      responseParameters: ["redirect_uri": "https://example.org/callback", "transaction_id": "abc-123"]
    )

    let data = try JSONEncoder().encode(outcome)
    let decoded = try JSONDecoder().decode(DispatchOutcome.self, from: data)

    XCTAssertEqual(decoded, outcome)
  }

  func testLegacyServiceFallsBackToRedirectURIOnly() async throws {
    let outcome = try await dispatch(
      json: ["redirect_uri": "https://example.org/callback", "transaction_id": "abc-123"],
      service: LegacyAuthorisationService()
    )

    guard case .accepted(let redirectURI, let responseParameters) = outcome else {
      return XCTFail("Expected accepted outcome, got \(outcome)")
    }
    XCTAssertEqual(redirectURI, URL(string: "https://example.org/callback"))
    XCTAssertEqual(responseParameters, ["redirect_uri": "https://example.org/callback"])
  }
}

/// A conformer written against the protocol before `formCheckResponse` existed.
private struct LegacyAuthorisationService: AuthorisationServiceType {
  func formPost<T: Codable & Sendable>(
    poster: Posting,
    response: AuthorizationResponse
  ) async throws -> T {
    throw AuthorizationError.invalidResponseMode
  }

  func formCheck(
    poster: Posting,
    response: AuthorizationResponse
  ) async throws -> (String, Bool) {
    try await AuthorisationService().formCheck(poster: poster, response: response)
  }
}
