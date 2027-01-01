import SwiftUI
import SecurityIslandCore

public struct ForensicDetailView: View {
    @EnvironmentObject var daemonClient: DaemonControlClient
    let incident: Incident
    
    public init(incident: Incident) {
        self.incident = incident
    }
    
    public var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 20) {
                
                // HEADER
                HStack(alignment: .top) {
                    VStack(alignment: .leading, spacing: 4) {
                        Text(incident.reason.prefix(1).uppercased() + incident.reason.dropFirst())
                            .font(.title2.bold())
                        Text("\(incident.actor.agentId) · process \(incident.actor.process)")
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                        Text("\(incident.id) · rule \(incident.ruleId ?? "none") · \(incident.cmux.workspaceId), \(incident.cmux.surfaceId)")
                            .font(.caption)
                            .foregroundStyle(.tertiary)
                    }
                    Spacer()
                    Text(incident.state.label)
                        .font(.caption.bold())
                        .padding(.horizontal, 10)
                        .padding(.vertical, 6)
                        .background(stateColor.opacity(0.2))
                        .foregroundStyle(stateColor)
                        .clipShape(Capsule())
                }
                
                Divider()
                
                // FORENSIC DATA
                VStack(alignment: .leading, spacing: 10) {
                    Text("Request").font(.headline)
                    Text(incident.request.capability)
                        .font(.system(.body, design: .monospaced))
                        .padding()
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(Color.blue.opacity(0.1))
                        .foregroundStyle(.blue)
                        .cornerRadius(8)
                    
                    Text("Content").font(.headline).padding(.top, 10)
                    Text(incident.request.payload.trimmingCharacters(in: .newlines))
                        .textSelection(.enabled)
                        .font(.system(.body, design: .monospaced))
                        .padding()
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(Color.black.opacity(0.8))
                        .foregroundStyle(.green)
                        .cornerRadius(8)
                    
                    Text("Evidence").font(.headline).padding(.top, 10)
                    ForEach(incident.evidence, id: \.self) { ev in
                        HStack(alignment: .top) {
                            Image(systemName: "exclamationmark.triangle.fill")
                                .foregroundStyle(.yellow)
                                .font(.caption)
                            Text(ev)
                        }
                    }
                }
            }
            .padding()
        }
        // Always in view, however long the request is.
        .safeAreaInset(edge: .bottom, spacing: 0) { decision }
    }

    private var decision: some View {
        VStack(alignment: .leading, spacing: 12) {
            if incident.state == .pendingDecision || incident.state == .watch {
                Text(incident.state == .pendingDecision ? "Waiting for your decision" : "Already forwarded").font(.headline)
                
                HStack(spacing: 16) {
                    if incident.allowedActions.contains(.allowOnce) {
                        actionButton("Allow Once", icon: "checkmark.seal.fill", color: .green) {
                            apply(.allowOnce)
                        }
                        // Not Command-A. That is a habit, and this can't be undone.
                        .keyboardShortcut("a", modifiers: [.command, .shift])
                    }
                    
                    if incident.allowedActions.contains(.continueWatched) {
                        actionButton("Looks Fine", icon: "eye.fill", color: .blue) {
                            apply(.continueWatched)
                        }
                        .keyboardShortcut("w", modifiers: [.command, .shift])
                    }
                    
                    if incident.allowedActions.contains(.deny) {
                        actionButton("Deny", icon: "hand.raised.fill", color: .orange) {
                            apply(.deny)
                        }
                        .keyboardShortcut("d", modifiers: [.command])
                    }
                    
                    Spacer()
                    
                    if incident.allowedActions.contains(.kill) {
                        actionButton("Kill Agent", icon: "xmark.octagon.fill", color: .red) {
                            apply(.kill)
                        }
                        .keyboardShortcut("k", modifiers: [.command])
                    }
                }

                if let error = daemonClient.lastIncidentError(for: incident.id) {
                    Label(error, systemImage: "exclamationmark.circle.fill")
                        .foregroundStyle(.red)
                }
            } else {
                HStack {
                    Image(systemName: "info.circle.fill")
                    Text("Nothing left to decide.")
                }
                .foregroundStyle(.secondary)
                .padding()
                .background(Color.gray.opacity(0.1))
                .cornerRadius(8)
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding()
        .background(.bar)
        .overlay(alignment: .top) { Divider() }
    }

    private var stateColor: Color {
        if incident.state == .killed || incident.state == .denied { return .gray }
        if incident.state == .safe || incident.state == .resolvedAllowed { return .green }
        return incident.severity >= .high ? .red : .yellow
    }

    private func apply(_ action: AllowedAction) {
        daemonClient.sendDecision(action: action, incidentId: incident.id)
    }
    
    private func actionButton(_ title: String, icon: String, color: Color, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            HStack {
                Image(systemName: icon)
                Text(title).bold()
            }
            .padding(.horizontal, 12)
            .padding(.vertical, 8)
            .background(color.opacity(0.2))
            .foregroundStyle(color)
            .cornerRadius(8)
        }
        .buttonStyle(.plain)
    }
}
