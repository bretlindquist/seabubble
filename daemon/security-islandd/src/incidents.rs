use shared::control::{AllowedAction, ControlMessage, IncidentUpdate};
use shared::{Incident, IncidentState};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use tokio::sync::{mpsc, oneshot};

/// Watched requests have already gone through, so only recent ones are kept.
const MAX_WATCHED: usize = 200;

/// Open incidents, and the dashboards that are told about them.
#[derive(Default)]
pub struct Incidents {
    counter: AtomicU64,
    inner: Mutex<Inner>,
}

#[derive(Default)]
struct Inner {
    open: VecDeque<Open>,
    dashboards: Vec<mpsc::UnboundedSender<ControlMessage>>,
}

struct Open {
    incident: Incident,
    /// Present when a request is being held for this incident.
    decide: Option<oneshot::Sender<AllowedAction>>,
}

impl Incidents {
    pub fn next_id(&self) -> String {
        let next = self.counter.fetch_add(1, Ordering::Relaxed) + 1;
        format!("SI-{next:06}")
    }

    /// Records a request that was forwarded and should still be seen.
    pub fn watch(&self, incident: Incident) {
        let mut inner = self.lock();
        inner.add(incident, None);
        while inner.open.iter().filter(|o| o.decide.is_none()).count() > MAX_WATCHED {
            if let Some(oldest) = inner.open.iter().position(|o| o.decide.is_none()) {
                inner.open.remove(oldest);
            }
        }
    }

    /// Records a request that is being held. The receiver gets the decision.
    pub fn hold(&self, incident: Incident) -> oneshot::Receiver<AllowedAction> {
        let (tx, rx) = oneshot::channel();
        self.lock().add(incident, Some(tx));
        rx
    }

    /// Applies a dashboard's decision. Returns the incident, or why it failed.
    pub fn decide(&self, id: &str, action: AllowedAction) -> Result<Incident, &'static str> {
        let mut inner = self.lock();
        let index = inner
            .open
            .iter()
            .position(|o| o.incident.incident_id == id)
            .ok_or("This incident is no longer open.")?;
        if !inner.open[index].incident.allowed_actions.contains(&action) {
            return Err("This action isn't available for this incident.");
        }

        let open = inner.open.remove(index).expect("index was just found");
        if let Some(decide) = open.decide {
            // The holder is gone if the client disconnected at this moment.
            if decide.send(action).is_err() {
                return Err("The client that sent this request has disconnected.");
            }
        }
        inner.broadcast(ControlMessage::IncidentUpdate(IncidentUpdate {
            incident_id: id.to_string(),
            state: state_after(action),
        }));
        Ok(open.incident)
    }

    /// Closes a held incident that nobody decided.
    pub fn expire(&self, id: &str) {
        let mut inner = self.lock();
        inner.open.retain(|o| o.incident.incident_id != id);
        inner.broadcast(ControlMessage::IncidentUpdate(IncidentUpdate {
            incident_id: id.to_string(),
            state: IncidentState::Denied,
        }));
    }

    /// Drops what an agent left behind, so a later Kill can't reach whatever
    /// process has been given its ID since.
    pub fn forget_agent(&self, agent_id: &str) {
        self.lock()
            .open
            .retain(|o| o.incident.actor.agent_id != agent_id || o.decide.is_some());
    }

    /// Registers a dashboard and sends it everything that is still open, so
    /// one that starts late still sees a request that is waiting for it.
    pub fn subscribe(&self) -> mpsc::UnboundedReceiver<ControlMessage> {
        let (tx, rx) = mpsc::unbounded_channel();
        let mut inner = self.lock();
        for open in &inner.open {
            let _ = tx.send(ControlMessage::Incident(Box::new(open.incident.clone())));
        }
        inner.dashboards.push(tx);
        rx
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }
}

impl Inner {
    fn add(&mut self, incident: Incident, decide: Option<oneshot::Sender<AllowedAction>>) {
        self.broadcast(ControlMessage::Incident(Box::new(incident.clone())));
        self.open.push_back(Open { incident, decide });
    }

    fn broadcast(&mut self, message: ControlMessage) {
        self.dashboards.retain(|d| d.send(message.clone()).is_ok());
    }
}

fn state_after(action: AllowedAction) -> IncidentState {
    match action {
        AllowedAction::AllowOnce => IncidentState::ResolvedAllowed,
        AllowedAction::ContinueWatched => IncidentState::ContinuedWatched,
        AllowedAction::Deny => IncidentState::Denied,
        AllowedAction::Kill => IncidentState::Killed,
    }
}
