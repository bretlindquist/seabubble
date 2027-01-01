import Foundation

/// The incidents the dashboard shows.
///
/// This is a view of the daemon's state and nothing more. The daemon holds
/// the requests and signals the processes, so the app never does either.
@MainActor
public final class DecisionBus: ObservableObject {
    @Published public private(set) var incidents: [Incident] = []

    public init() {}

    /// The newest incident that is holding up an agent.
    public var waiting: Incident? {
        incidents.last { $0.state == .pendingDecision }
    }

    /// Adds an incident. After a reconnect the daemon sends open incidents
    /// again, so one that is already listed is replaced.
    public func add(_ incident: Incident) {
        if let index = incidents.firstIndex(where: { $0.id == incident.id }) {
            incidents[index] = incident
        } else {
            incidents.append(incident)
        }
    }

    public func update(_ incidentId: String, to state: IncidentState) {
        guard let index = incidents.firstIndex(where: { $0.id == incidentId }) else { return }
        incidents[index].state = state
    }
}
