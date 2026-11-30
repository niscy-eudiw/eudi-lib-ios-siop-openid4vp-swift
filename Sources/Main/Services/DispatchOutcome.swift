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
import Foundation
@preconcurrency import SwiftyJSON

/// The outcome of posting an authorization response to the verifier's Response Endpoint.
///
/// `responseParameters` holds the JSON object returned by the Response Endpoint, when the body
/// is a JSON object. Besides `redirect_uri` it includes any additional parameters the verifier
/// defined (OpenID4VP 1.0, section 8.2).
public enum DispatchOutcome: Codable, Equatable, Sendable {
  case accepted(redirectURI: URL?, responseParameters: JSON? = nil)
  case rejected(redirectURI: URL?, responseParameters: JSON? = nil)

  enum CodingKeys: String, CodingKey {
    case accepted
    case rejected
    case redirectURI = "redirect_uri"
    case responseParameters = "response_parameters"
  }
}

public extension DispatchOutcome {

  internal init() {
    self = .accepted(redirectURI: nil)
  }

  init(from decoder: Decoder) throws {
    let container = try decoder.container(keyedBy: CodingKeys.self)

    if container.contains(.accepted) {
      let redirectURI = try container.decode(URL?.self, forKey: .accepted)
      let responseParameters = try container.decodeIfPresent(JSON.self, forKey: .responseParameters)
      self = .accepted(redirectURI: redirectURI, responseParameters: responseParameters)
    } else if container.contains(.rejected) {
      let redirectURI = try container.decodeIfPresent(URL.self, forKey: .redirectURI)
      let responseParameters = try container.decodeIfPresent(JSON.self, forKey: .responseParameters)
      self = .rejected(redirectURI: redirectURI, responseParameters: responseParameters)
    } else {
      throw DecodingError.dataCorruptedError(
          forKey: CodingKeys.accepted,
          in: container,
          debugDescription: "Invalid DispatchOutcome"
      )
    }
  }

  func encode(to encoder: Encoder) throws {
    var container = encoder.container(keyedBy: CodingKeys.self)

    switch self {
    case .accepted(let redirectURI, let responseParameters):
      try container.encode(redirectURI, forKey: .accepted)
      try container.encodeIfPresent(responseParameters, forKey: .responseParameters)
    case .rejected(let redirectURI, let responseParameters):
      try container.encode(true, forKey: .rejected)
      try container.encodeIfPresent(redirectURI, forKey: .redirectURI)
      try container.encodeIfPresent(responseParameters, forKey: .responseParameters)
    }
  }

  /// Builds an outcome from the Response Endpoint's reply.
  internal init(responseBody: Data, success: Bool) {
    let json = try? JSON(data: responseBody)
    let responseParameters = json?.type == .dictionary ? json : nil
    let redirectURI = responseParameters?["redirect_uri"].string.flatMap { URL(string: $0) }

    self = success
      ? .accepted(redirectURI: redirectURI, responseParameters: responseParameters)
      : .rejected(redirectURI: redirectURI, responseParameters: responseParameters)
  }
}
