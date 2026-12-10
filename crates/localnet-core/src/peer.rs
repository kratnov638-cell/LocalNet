#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ActivePath {
    Direct,
    Relay,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PeerState {
    Offline,
    Registered,
    Discovering,
    CheckingDirect,
    AllocatingRelay,
    Connected,
    Recovering,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PeerEvent {
    Register,
    StartDiscovery,
    StartDirectCheck,
    DirectAuthenticated,
    StartRelayAllocation,
    RelayAuthenticated,
    PathLost,
    Retry,
    Disconnect,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StateTransitionError {
    pub state: PeerState,
    pub event: PeerEvent,
}

/// Small deterministic peer-path state machine.
///
/// A path is selected only after the tunnel reports authenticated traffic or
/// handshake success. Merely sending a UDP probe never activates a path.
/// The current active path is retained while a replacement is being probed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PeerStateMachine {
    state: PeerState,
    active_path: Option<ActivePath>,
}

impl Default for PeerStateMachine {
    fn default() -> Self {
        Self::new()
    }
}

impl PeerStateMachine {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            state: PeerState::Offline,
            active_path: None,
        }
    }

    #[must_use]
    pub const fn state(&self) -> PeerState {
        self.state
    }

    #[must_use]
    pub const fn active_path(&self) -> Option<ActivePath> {
        self.active_path
    }

    pub fn apply(&mut self, event: PeerEvent) -> Result<(), StateTransitionError> {
        use ActivePath::{Direct, Relay};
        use PeerEvent as E;
        use PeerState as S;

        let next = match (self.state, event) {
            (S::Offline, E::Register) => (S::Registered, None),
            (S::Registered, E::StartDiscovery)
            | (S::Recovering, E::StartDiscovery)
            | (S::Connected, E::StartDiscovery) => (S::Discovering, self.active_path),
            (S::Discovering, E::StartDirectCheck) => (S::CheckingDirect, self.active_path),
            (S::CheckingDirect, E::DirectAuthenticated)
            | (S::AllocatingRelay, E::DirectAuthenticated) => (S::Connected, Some(Direct)),
            (S::Discovering, E::StartRelayAllocation)
            | (S::CheckingDirect, E::StartRelayAllocation) => {
                (S::AllocatingRelay, self.active_path)
            }
            (S::AllocatingRelay, E::RelayAuthenticated) => (S::Connected, Some(Relay)),
            (S::Connected, E::PathLost) => (S::Recovering, None),
            (S::Discovering, E::PathLost)
            | (S::CheckingDirect, E::PathLost)
            | (S::AllocatingRelay, E::PathLost)
                if self.active_path.is_some() =>
            {
                (self.state, None)
            }
            (S::Discovering, E::Retry)
            | (S::CheckingDirect, E::Retry)
            | (S::AllocatingRelay, E::Retry)
            | (S::Recovering, E::Retry) => (S::Registered, self.active_path),
            (_, E::Disconnect) if self.state != S::Offline => (S::Offline, None),
            _ => {
                return Err(StateTransitionError {
                    state: self.state,
                    event,
                });
            }
        };

        self.state = next.0;
        self.active_path = next.1;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::{ActivePath, PeerEvent as E, PeerState as S, PeerStateMachine};

    #[test]
    fn direct_path_activates_only_after_authentication() {
        let mut peer = PeerStateMachine::new();
        peer.apply(E::Register).unwrap();
        peer.apply(E::StartDiscovery).unwrap();
        peer.apply(E::StartDirectCheck).unwrap();
        assert_eq!(peer.state(), S::CheckingDirect);
        assert_eq!(peer.active_path(), None);
        peer.apply(E::DirectAuthenticated).unwrap();
        assert_eq!(peer.state(), S::Connected);
        assert_eq!(peer.active_path(), Some(ActivePath::Direct));
    }

    #[test]
    fn relay_is_a_fallback_after_direct_check() {
        let mut peer = PeerStateMachine::new();
        for event in [
            E::Register,
            E::StartDiscovery,
            E::StartDirectCheck,
            E::StartRelayAllocation,
        ] {
            peer.apply(event).unwrap();
        }
        assert_eq!(peer.active_path(), None);
        peer.apply(E::RelayAuthenticated).unwrap();
        assert_eq!(peer.active_path(), Some(ActivePath::Relay));
    }

    #[test]
    fn probing_replacement_keeps_current_authenticated_path() {
        let mut peer = PeerStateMachine::new();
        for event in [
            E::Register,
            E::StartDiscovery,
            E::StartRelayAllocation,
            E::RelayAuthenticated,
        ] {
            peer.apply(event).unwrap();
        }
        peer.apply(E::StartDiscovery).unwrap();
        peer.apply(E::StartDirectCheck).unwrap();
        assert_eq!(peer.active_path(), Some(ActivePath::Relay));
        peer.apply(E::DirectAuthenticated).unwrap();
        assert_eq!(peer.active_path(), Some(ActivePath::Direct));
    }

    #[test]
    fn direct_authentication_wins_race_with_relay_allocation() {
        let mut peer = PeerStateMachine::new();
        for event in [
            E::Register,
            E::StartDiscovery,
            E::StartDirectCheck,
            E::StartRelayAllocation,
            E::DirectAuthenticated,
        ] {
            peer.apply(event).unwrap();
        }
        assert_eq!(peer.state(), S::Connected);
        assert_eq!(peer.active_path(), Some(ActivePath::Direct));
        assert!(peer.apply(E::RelayAuthenticated).is_err());
    }

    #[test]
    fn active_path_can_be_lost_while_replacement_is_being_probed() {
        let mut peer = PeerStateMachine::new();
        for event in [
            E::Register,
            E::StartDiscovery,
            E::StartRelayAllocation,
            E::RelayAuthenticated,
            E::StartDiscovery,
            E::StartDirectCheck,
            E::PathLost,
        ] {
            peer.apply(event).unwrap();
        }
        assert_eq!(peer.state(), S::CheckingDirect);
        assert_eq!(peer.active_path(), None);
    }

    #[test]
    fn path_loss_clears_path_and_disconnect_resets_state() {
        let mut peer = PeerStateMachine::new();
        for event in [
            E::Register,
            E::StartDiscovery,
            E::StartDirectCheck,
            E::DirectAuthenticated,
            E::PathLost,
        ] {
            peer.apply(event).unwrap();
        }
        assert_eq!(peer.state(), S::Recovering);
        assert_eq!(peer.active_path(), None);
        peer.apply(E::Disconnect).unwrap();
        assert_eq!(peer.state(), S::Offline);
    }

    #[test]
    fn invalid_transition_does_not_mutate_state() {
        let mut peer = PeerStateMachine::new();
        assert!(peer.apply(E::DirectAuthenticated).is_err());
        assert_eq!(peer.state(), S::Offline);
        assert_eq!(peer.active_path(), None);
    }
}
