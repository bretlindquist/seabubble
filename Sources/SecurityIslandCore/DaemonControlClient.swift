import Foundation
import Network

public enum DaemonConnectionState: String {
    case disconnected
    case connecting
    case connected
    case reconnecting
    case failed
}

/// Native Swift UNIX Domain Socket Client to receive Incidents from the Rust Daemon.
public final class DaemonControlClient: ObservableObject {
    @Published public private(set) var connectionState: DaemonConnectionState = .disconnected
    @Published public private(set) var lastError: String?
    @Published public private(set) var incidentErrors: [String: String] = [:]
    
    private var connection: NWConnection?
    private let controlSocketURL: URL
    private var receiveBuffer = Data()
    private let maxFrameSize = 1_048_576
    
    private weak var bus: DecisionBus?
    private let isDemo: Bool
    
    /// In a demo nothing is connected, and decisions only change the screen.
    public init(bus: DecisionBus, isDemo: Bool = false) {
        self.bus = bus
        self.isDemo = isDemo
        let path = ProcessInfo.processInfo.environment["SECURITY_ISLAND_CONTROL_SOCKET"]?
            .trimmingCharacters(in: .whitespacesAndNewlines)
        if let path, !path.isEmpty {
            self.controlSocketURL = URL(fileURLWithPath: path)
        } else {
            self.controlSocketURL = URL(fileURLWithPath: "/tmp/security-island-\(getuid())/control.sock")
        }
    }
    
    public func start() {
        guard !isDemo else { return }
        updateConnectionState(.connecting)
        let endpoint = NWEndpoint.unix(path: controlSocketURL.path)
        let parameters = NWParameters.tcp
        parameters.requiredLocalEndpoint = nil // We are the client
        
        let connection = NWConnection(to: endpoint, using: parameters)
        self.connection = connection
        receiveBuffer.removeAll(keepingCapacity: true)
        
        connection.stateUpdateHandler = { [weak self] state in
            switch state {
            case .ready:
                print("✅ Connected to Rust Daemon control socket.")
                self?.updateConnectionState(.connected)
                self?.receiveLoop()
            case .waiting(let error):
                print("⏳ Control socket waiting: \(error)")
                self?.scheduleReconnect(error: error)
            case .failed(let error):
                print("❌ Control socket failed: \(error)")
                self?.scheduleReconnect(error: error)
            case .cancelled:
                self?.updateConnectionState(.disconnected)
            default:
                break
            }
        }
        
        connection.start(queue: .global(qos: .background))
    }
    
    private func scheduleReconnect(error: NWError?) {
        connection?.stateUpdateHandler = nil
        connection?.cancel()
        updateConnectionState(.reconnecting, error: error.map { String(describing: $0) })
        DispatchQueue.global().asyncAfter(deadline: .now() + 2) { [weak self] in
            self?.start()
        }
    }
    
    private func updateConnectionState(_ state: DaemonConnectionState, error: String? = nil) {
        DispatchQueue.main.async { [weak self] in
            self?.connectionState = state
            self?.lastError = error
        }
    }
    
    private func receiveLoop() {
        guard let connection = connection else { return }
        connection.receive(minimumIncompleteLength: 1, maximumLength: 65536) { [weak self] data, _, isComplete, error in
            if let data = data, !data.isEmpty {
                self?.appendReceived(data)
            }
            
            if let error = error {
                print("⚠️ Control socket receive failed: \(error)")
                self?.scheduleReconnect(error: error)
                return
            }
            
            if isComplete {
                self?.scheduleReconnect(error: nil)
                return
            }
            
            self?.receiveLoop()
        }
    }
    
    private func appendReceived(_ data: Data) {
        receiveBuffer.append(data)
        
        if receiveBuffer.count > maxFrameSize {
            print("⚠️ Control socket frame exceeded max size; dropping buffer.")
            receiveBuffer.removeAll(keepingCapacity: true)
            return
        }
        
        while let newlineRange = receiveBuffer.firstRange(of: Data([0x0A])) {
            let frame = receiveBuffer[..<newlineRange.lowerBound]
            receiveBuffer.removeSubrange(...newlineRange.lowerBound)
            
            if !frame.isEmpty {
                process(data: Data(frame))
            }
        }
    }
    
    private func process(data: Data) {
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601

        do {
            let message = try decoder.decode(DaemonMessage.self, from: data)
            Task { @MainActor [weak self] in
                self?.apply(message)
            }
        } catch {
            print("Ignored a message from the daemon: \(error)")
        }
    }

    @MainActor
    private func apply(_ message: DaemonMessage) {
        switch message {
        case .incident(let incident):
            bus?.add(incident)
        case .incidentUpdate(let id, let state):
            bus?.update(id, to: state)
            incidentErrors.removeValue(forKey: id)
        case .decisionAck(let id, let accepted, let message):
            // An accepted decision also arrives as an incident update.
            if !accepted {
                incidentErrors[id] = message ?? "The daemon refused this decision."
            }
        }
    }

    /// Asks the daemon to apply a decision. The incident changes on screen
    /// only once the daemon confirms it.
    @MainActor
    public func sendDecision(action: AllowedAction, incidentId: String) {
        if isDemo {
            bus?.update(incidentId, to: action.resultingState)
            return
        }
        guard let connection, connectionState == .connected else {
            incidentErrors[incidentId] = "Not connected to the daemon."
            return
        }
        let command = DecisionCommand(payload: .init(incidentId: incidentId, action: action))
        guard var data = try? JSONEncoder().encode(command) else { return }
        data.append(0x0A)

        connection.send(content: data, completion: .contentProcessed { [weak self] error in
            guard let error else { return }
            DispatchQueue.main.async {
                self?.incidentErrors[incidentId] = "Couldn't reach the daemon: \(error.localizedDescription)"
            }
        })
    }

    public func lastIncidentError(for incidentId: String) -> String? {
        return incidentErrors[incidentId]
    }
}

/// What the daemon sends: `{"type": ..., "payload": ...}`, one per line.
enum DaemonMessage: Decodable {
    case incident(Incident)
    case incidentUpdate(id: String, state: IncidentState)
    case decisionAck(id: String, accepted: Bool, message: String?)

    private enum CodingKeys: String, CodingKey { case type, payload }

    private struct Update: Decodable {
        let incident_id: String
        let state: IncidentState
    }

    private struct Ack: Decodable {
        let incident_id: String
        let accepted: Bool
        let message: String?
    }

    init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        let type = try container.decode(String.self, forKey: .type)
        switch type {
        case "incident":
            self = .incident(try container.decode(Incident.self, forKey: .payload))
        case "incident_update":
            let update = try container.decode(Update.self, forKey: .payload)
            self = .incidentUpdate(id: update.incident_id, state: update.state)
        case "decision_ack":
            let ack = try container.decode(Ack.self, forKey: .payload)
            self = .decisionAck(id: ack.incident_id, accepted: ack.accepted, message: ack.message)
        default:
            throw DecodingError.dataCorruptedError(
                forKey: .type, in: container, debugDescription: "unknown message type \(type)")
        }
    }
}

struct DecisionCommand: Encodable {
    struct Payload: Encodable {
        let incidentId: String
        let action: AllowedAction

        enum CodingKeys: String, CodingKey {
            case incidentId = "incident_id"
            case action
        }
    }

    let type = "decision"
    let payload: Payload
}
