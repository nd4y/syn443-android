package io.syn443.android.vpn;
import android.os.ParcelFileDescriptor;
import io.syn443.android.vpn.IPlatform;
import io.syn443.android.vpn.IAssignedRouteCheck;
import io.syn443.android.vpn.IRestrictedManagementCheck;
interface IEngineHost {
    int pid();
    long invalidateAdaptiveContext(String token);
    oneway void start(in ParcelFileDescriptor tun, String config, String routeSelection, String token, String interfaceName, int interfaceIndex, long leaseDeadline, long initialGeneration, long initialEpoch, boolean localRouteSession, IPlatform platform);
    oneway void leaseDeadline(String token, long deadline);
    oneway void stop(String token);
    oneway void pulse(String token, boolean localIdentityConfirmed);
    boolean fencePeerStarts(String token);
    oneway void diagnoseNetBird(String token, long latestStartMs);
    oneway void checkRoutes(String token, String request);
    oneway void cancelRouteChecks(String token);
    oneway void selectVerifiedRoute(String token, String receipt, String checkId, String group, String previous, String candidate);
    oneway void debugFatal(String token, String kind);
    oneway void networkChanged(String token, String interfaceName, int interfaceIndex, long intentGeneration, long networkEpoch, boolean measure);
    oneway void netBirdView(String token, String request);
    oneway void cancelNetBirdDiagnostic(String token, String jobId);
    IAssignedRouteCheck prepareAssignedRouteCheck(String token, IBinder owner, String outbound, String profileId, long profileRevision, long deadline);
    oneway void recheckFinalTcp(String token, long intentGeneration, long networkEpoch, long issuedAt, String targetHash, boolean armOnly);
    IRestrictedManagementCheck beginRestrictedManagement(String token, IBinder owner, String tag, String namespace, String detour, long nativeEpoch, String scope, long deadline, long latestStartMs);
    IRestrictedManagementCheck beginDirectReturn(String token, IBinder owner, String tag, String namespace, String origin, String address, long nativeEpoch, String scope, long deadline, long latestStartMs, in ParcelFileDescriptor connected);
    String localGroups(String session);
    boolean selectLocalGroup(String session, int index, int member);
    String localActivity(String session);
}
