package netbird

import "github.com/sagernet/sing-box/option"

// OutboundOptions explicitly selects normal physical networking or a fail-closed VLESS underlay.
// There is no automatic fallback between modes.
type OutboundOptions struct {
	option.DialerOptions
	ConnectionMode   string `json:"connection_mode,omitempty"`
	DirectICESeconds int    `json:"direct_ice_timeout_seconds,omitempty"`
	ManagementURL    string `json:"management_url"`
	SetupKey         string `json:"setup_key"`
	Hostname         string `json:"hostname,omitempty"`
	StateDirectory   string `json:"state_directory"`
	// Local materialization only. A setup-key reference or ordinary imported
	// profile cannot grant ownership of a managed SDK namespace.
	ManagedNamespace string `json:"managed_namespace,omitempty"`
	// Local projection only. These fields are never accepted from a remote policy or
	// from an imported document. Android derives the namespace from the peer.
	LocalNamespace        string `json:"local_namespace,omitempty"`
	LocalIdentityEvidence string `json:"local_identity_evidence,omitempty"`
	// Reopen a sealed peer after setup. This does not confirm registration.
	LocalRecoveryEvidence string `json:"local_recovery_evidence,omitempty"`
	// Owner-selected, manual-only TCP check in a local route plan.
	LocalPeerService string `json:"local_peer_service,omitempty"`
	// Local-only fail-closed placeholder. It cannot start the SDK or touch
	// identity storage while addressed credentials are unavailable.
	CredentialPending bool `json:"credential_pending,omitempty"`
	RecoverExisting   bool `json:"recover_existing,omitempty"`
	// Local, in-memory launch only. Android supplies the registered identity
	// evidence. The hold never enrolls a peer or starts the SDK.
	HoldForPath          bool   `json:"hold_for_path,omitempty"`
	HoldIdentityEvidence string `json:"hold_identity_evidence,omitempty"`
}
