package io.syn443.android.vpn;
import android.os.ParcelFileDescriptor;
interface IPlatform {
    boolean claimPeerStart(String token, long latestStartMs);
    boolean protect(in ParcelFileDescriptor fd, String token);
    byte[] exchangeDNS(in byte[] query, String token);
    String physicalInterfaces(String token);
    oneway void overlayState(String token, String state);
    oneway void overlayIdentity(String token, String proof);
    oneway void routeState(String token, String state);
    oneway void routeSelected(String token, String receipt, boolean selected);
    oneway void event(String token, int kind);
    oneway void networkApplied(String token, long intentGeneration, long networkEpoch, long appliedElapsedMs);
    oneway void reserveAdmission(String token, long intentGeneration, long networkEpoch, long issuedAt, boolean admitted);
    oneway void finalTcpObservation(String session, long generation, long epoch, long observedAt, long serial);
    long routeNetworkHandle(String session, String interfaceName, int interfaceIndex);
    int connectionOwnerUid(String session, int protocol, String source, int sourcePort, String destination, int destinationPort);
}
