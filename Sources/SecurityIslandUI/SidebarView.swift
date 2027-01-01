import SwiftUI
import SecurityIslandCore

public struct SidebarView: View {
    @EnvironmentObject var bus: DecisionBus
    @Binding var selectedIncidentId: String?
    
    public init(selectedIncidentId: Binding<String?>) {
        self._selectedIncidentId = selectedIncidentId
    }
    
    public var body: some View {
        ScrollViewReader { proxy in
            List(selection: $selectedIncidentId) {
                Section("Requests") {
                    ForEach(bus.incidents.reversed()) { incident in
                        NavigationLink(value: incident.id) {
                            HStack {
                                Circle()
                                    .fill(color(for: incident.state, severity: incident.severity))
                                    .frame(width: 10, height: 10)
                                
                                VStack(alignment: .leading) {
                                    Text(incident.request.payload)
                                        .font(.system(.body, design: .monospaced))
                                        .lineLimit(1)
                                        .truncationMode(.middle)
                                    Text("\(incident.state.label) · \(incident.actor.agentId)")
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                }
                                
                                Spacer()
                                
                                Text("\(incident.risk)")
                                    .font(.caption.monospacedDigit())
                                    .foregroundStyle(incident.risk > 80 ? .red : .secondary)
                                    .help("Risk, from 0 to 100")
                            }
                        }
                        .id(incident.id)
                    }
                }
            }
            .navigationTitle("Security Island")
            .onChange(of: bus.waiting?.id) { waitingId in
                // An agent is stuck until someone decides, so show why.
                guard let waitingId else { return }
                withAnimation {
                    selectedIncidentId = waitingId
                    proxy.scrollTo(waitingId, anchor: .center)
                }
            }
        }
    }
    
    private func color(for state: IncidentState, severity: Severity) -> Color {
        switch state {
        case .killed, .denied: return .gray
        case .resolvedAllowed, .safe: return .green
        case .pendingDecision:
            return severity >= .high ? .red : .yellow
        default:
            return severity >= .high ? .red : (severity == .medium ? .yellow : .green)
        }
    }
}
