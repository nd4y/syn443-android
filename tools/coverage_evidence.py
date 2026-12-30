"""Check required report classes independently of JaCoCo rule-name matching."""
import xml.etree.ElementTree as ET

IDENTITY_CLASSES = {'io.syn443.identity.' + name for name in (
    'LocalTrialIntent', 'LocalTrialIntent.Companion', 'LocalTrialAdmission', 'LocalTrialAdmission.Companion',
    'LocalTrialReview', 'LocalTrialReview.Companion', 'LocalTrialInspection',
    'LocalTrialInspection.Delivery', 'LocalTrialConfirmation',
    'RemoteArchiveUpload', 'RemoteArchiveUpload.Companion', 'RemoteSupportArchive', 'RemoteSupportArchive.Companion', 'RemoteArchiveProjection',
    'SupportArchiveDelivery', 'SupportArchiveSession', 'SupportArchiveOffer', 'SupportArchivePreview',
    'SupportArchiveSubmission', 'SupportArchiveReceipt', 'PendingArchiveBody',
    'ChatRefreshGate', 'Identity', 'Bootstrap', 'Pending', 'BoundedHttp', 'BoundedHttpKt', 'BoundedHttp.Scope',
    'AdminDiscovery', 'AdminDiscoveryGuard', 'AdminProtocol.Companion',
    'AdminControl', 'AdminControl.Read', 'AdminActivation', 'AdminDeviceSummary', 'AdminDevicePage', 'AdminUserPage',
    'AdminDiagnosticWindow', 'AdminDiagnosticResult', 'AdminDiagnostics', 'AdminRevocationStatus', 'AdminRevocationReview', 'AdminRevocationReceipt',
    'AdminInvitationRecipient', 'AdminInvitationIssue', 'AdminInvitationSnapshot', 'AdminInvitationWire', 'AdminInvitationResult',
    'AdminDeviceConfiguration', 'AdminRuntimeReport', 'AdminDeviceRuntime', 'AdminControlJson', 'AdminControlJson.Reader',
    'AdminServiceDiscovery', 'AdminServiceDiscovery.Companion', 'AdminServiceManifest',
    'AdminLayerControl', 'AdminLayerAction', 'AdminLayerEdit',
    'AdminLayerRequest', 'AdminLayerExpected', 'AdminLayerProposal', 'AdminLayerReply',
    'AdminLayerInventory', 'AdminPublicationFacts', 'AdminLayerDraft', 'AdminLayerDraftSummary', 'AdminLayerDraftList',
    'AdminLayerDiscarded', 'AdminLayerPublishedHead', 'AdminLayerPreview', 'AdminLayerJob',
    'AdminLayerJson', 'AdminLayerJson.Reader', 'AdminLayerJson.Document', 'AdminLayerOwnership',
    'AdminLayerConflict', 'AdminLayerDifference', 'AdminLayerDiff', 'AdminLayerComparison', 'AdminLayerInitial', 'AdminLayerRestore',
    'AdminPublicationDelta', 'AdminPublicationDelta.Row', 'AdminPublicationDelta.Companion',
    'AdminLayerComparison.Inputs', 'AdminLayerComparison.Row', 'AdminLayerComparison.Companion',
    'AdminLayerProjectionException', 'AdminLayerProjection', 'AdminLayerValues', 'AdminLayerProjector',
    'AdminOperationRequest', 'AdminOperationJob', 'AdminOperationReceipt', 'AdminOperationReconcile',
    'AdminOperationIntent', 'AdminOperationOutcome', 'AdminOperationJobState',
    'RuntimeObservation', 'RuntimeObservation.Report', 'RuntimeObservation.Selection', 'RuntimeObservation.Snapshot',
    'SupportStatusDelivery', 'SupportStatusSnapshot', 'SupportStatusOffer', 'SupportStatusResult', 'SupportStatusResult.Companion', 'SupportStatusReceipt',
    'SupportReconnectDelivery', 'SupportReconnectOffer', 'SupportReconnectSubmission',
    'SupportReconnectSubmission.Companion', 'SupportReconnectReceipt',
    'AuthProtocol', 'IdentityScope', 'TrustedTime', 'TrustedTime.Companion',
    'IdentityOperation', 'IdentityOperation.Companion',
    'LoginRecovery', 'LoginIntent', 'RegistrationTombstone', 'LoginPayload', 'LoginPayload.Companion', 'CapabilityNegotiation',
    'Assignments', 'AssignmentIdentity', 'AssignmentState', 'AssignmentPermit', 'ProvisioningRetry', 'BootstrapTrust', 'AuthenticatedInvite',
    'OverlayProviderType', 'OverlayProviderType.Companion', 'OverlayIdentityRef', 'OverlayProviderConfig.NetBird', 'OverlayConnection',
    'InvitationProtocol', 'InvitationOperation', 'InvitationOperation.Companion', 'InvitationState', 'InvitationPending', 'ManagedOverlay', 'OverlayAddress', 'OverlayCredentials', 'OverlayCredentialBinding', 'OverlaySetupSecret', 'OverlayOperation', 'OverlayEnrollment', 'OverlayEnrollments', 'OverlayAssignments')}


POLICY_CHECK_PLAN_CLASSES = {
    'io.syn443.policy.RouteCheckProfile', 'io.syn443.policy.RouteCheckProfile.Companion',
    'io.syn443.policy.RouteCheckProfiles', 'io.syn443.policy.RouteCheckProfiles.Inspection',
}


ADAPTIVE_BUDGET_CLASSES = {
    'io.syn443.decision.AdaptiveProbeBudget', 'io.syn443.decision.AdaptiveProbeBudget.Companion',
    'io.syn443.decision.AdaptiveProbeBudget.Checkpoint', 'io.syn443.decision.AdaptiveProbeBudget.Entry',
}


OWNER_HEALTH_CLASSES = {'io.syn443.decision.RouteHealthMemory'}


def verify_classes(path, required):
    found = set()
    for row in ET.parse(path).getroot().iter('class'):
        name = row.get('name', '').replace('/', '.').replace('$', '.')
        if name not in required:
            continue
        assert name not in found, 'Duplicate required coverage class'
        found.add(name)
        lines = [c for c in row.findall('counter') if c.get('type') == 'LINE']
        assert len(lines) == 1, 'Missing required class line counter'
        covered, missed = (int(lines[0].get(k)) for k in ('covered', 'missed'))
        assert covered >= 0 and missed >= 0 and covered + missed > 0, 'Invalid class line counts'
        assert covered * 10 >= (covered + missed) * 9, 'Required class line coverage below90%: ' + name
    assert found == required, 'Missing required coverage classes'
