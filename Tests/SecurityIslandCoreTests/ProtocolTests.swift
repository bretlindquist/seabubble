import XCTest
@testable import SecurityIslandCore

/// Reads the same fixtures as the daemon's own tests, so the two sides can't
/// drift apart without one of them failing.
final class ProtocolTests: XCTestCase {
    private func fixture(_ name: String) throws -> [Data] {
        let url = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .appendingPathComponent("fixtures/\(name)")
        let text = try String(contentsOf: url, encoding: .utf8)
        return text.split(separator: "\n").map { Data($0.utf8) }
    }

    func testReadsEveryDaemonMessage() throws {
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        let messages = try fixture("daemon-messages.jsonl").map {
            try decoder.decode(DaemonMessage.self, from: $0)
        }

        guard case .incident(let incident) = messages.first else {
            return XCTFail("expected an incident first")
        }
        XCTAssertEqual(incident.id, "SI-000001")
        XCTAssertEqual(incident.state, .pendingDecision)
        XCTAssertEqual(incident.allowedActions, [.allowOnce, .continueWatched, .deny, .kill])
        XCTAssertEqual(messages.count, 7)
    }

    func testWritesDecisionsTheDaemonAccepts() throws {
        let expected = try fixture("dashboard-messages.jsonl").map {
            try JSONSerialization.jsonObject(with: $0) as? NSDictionary
        }
        let actual = try AllowedAction.allCases.map { action in
            let command = DecisionCommand(payload: .init(incidentId: "SI-000001", action: action))
            let data = try JSONEncoder().encode(command)
            return try JSONSerialization.jsonObject(with: data) as? NSDictionary
        }
        XCTAssertEqual(actual, expected)
    }
}
