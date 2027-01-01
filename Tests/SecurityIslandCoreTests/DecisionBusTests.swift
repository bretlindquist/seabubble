import XCTest
@testable import SecurityIslandCore

@MainActor
final class DecisionBusTests: XCTestCase {
    func testAnIncidentSentAgainIsNotListedTwice() {
        let bus = DecisionBus()
        DemoSeeder.seed(bus: bus)
        let count = bus.incidents.count

        bus.add(bus.incidents[0])

        XCTAssertEqual(bus.incidents.count, count)
    }

    func testADecidedIncidentStopsWaiting() throws {
        let bus = DecisionBus()
        DemoSeeder.seed(bus: bus)
        let waiting = try XCTUnwrap(bus.waiting)

        bus.update(waiting.id, to: .denied)

        XCTAssertNil(bus.waiting)
    }
}
