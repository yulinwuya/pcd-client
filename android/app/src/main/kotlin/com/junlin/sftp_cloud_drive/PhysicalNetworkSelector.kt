package com.junlin.sftp_cloud_drive

import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import kotlin.math.max
import kotlin.math.min

/**
 * Pure Kotlin metadata snapshot of a physical Android network candidate.
 * Kept free of Android SDK types so selection, scoring, dual-stack ordering,
 * and timeout-budget rules can be verified directly on the JVM.
 */
data class PhysicalNetworkCandidate<N>(
    val network: N,
    val isNotVpn: Boolean,
    val hasVpnTransport: Boolean,
    val hasInternet: Boolean,
    val isNotRestricted: Boolean,
    val isValidated: Boolean,
    val hasIms: Boolean,
    val hasMms: Boolean,
    val hasEims: Boolean,
    val hasEthernet: Boolean,
    val hasWifi: Boolean,
    val hasCellular: Boolean,
    val isActiveDefault: Boolean,
    val hasDefaultRoute: Boolean,
    val hasDnsServers: Boolean,
    val hasUsableLinkAddresses: Boolean,
    val isIpv6OnlyGlobal: Boolean,
)

/**
 * Filters and scores non-VPN physical networks.
 *
 * - When [preferLanOnly] is true, cellular transports are excluded unconditionally,
 *   Ethernet/Wi-Fi are admitted without requiring public internet validation, and
 *   any other non-cellular transport still requires [PhysicalNetworkCandidate.hasInternet].
 * - When [preferLanOnly] is false, candidates must expose public unrestricted internet
 *   and must not carry IMS/MMS/EIMS specialized bearer capabilities.
 * - Uses positive scoring only (no negative penalty for temporarily empty DNS lists
 *   such as VPN + Private DNS DoT transitions).
 */
fun <N> selectCandidatePhysicalNetworks(
    candidates: List<PhysicalNetworkCandidate<N>>,
    preferLanOnly: Boolean,
    maxCandidates: Int = 2,
): List<PhysicalNetworkCandidate<N>> {
    if (maxCandidates <= 0 || candidates.isEmpty()) {
        return emptyList()
    }
    val scored = mutableListOf<Pair<Int, PhysicalNetworkCandidate<N>>>()
    for (candidate in candidates) {
        if (!candidate.isNotVpn || candidate.hasVpnTransport) continue
        if (preferLanOnly) {
            if (candidate.hasCellular) continue
            val eligible = candidate.hasEthernet || candidate.hasWifi || candidate.hasInternet
            if (!eligible) continue
            val transportScore = when {
                candidate.hasEthernet -> 400
                candidate.hasWifi -> 300
                else -> 100
            }
            val score = transportScore +
                (if (candidate.isActiveDefault) 50 else 0) +
                (if (candidate.hasUsableLinkAddresses) 20 else 0)
            scored.add(score to candidate)
        } else {
            if (!candidate.hasInternet || !candidate.isNotRestricted) continue
            if (candidate.hasIms || candidate.hasMms || candidate.hasEims) continue
            val transportScore = when {
                candidate.hasEthernet -> 40
                candidate.hasWifi -> 30
                candidate.hasCellular -> 20
                else -> 10
            }
            val score = (if (candidate.isActiveDefault) 1000 else 0) +
                (if (candidate.isValidated) 500 else 0) +
                (if (candidate.hasDefaultRoute) 200 else 0) +
                (if (candidate.hasDnsServers) 100 else 0) +
                transportScore
            scored.add(score to candidate)
        }
    }
    return scored
        .sortedByDescending { it.first }
        .take(maxCandidates)
        .map { it.second }
}

/**
 * Deduplicates resolved addresses by raw byte representation, orders IPv4/IPv6
 * according to [preferIpv6First] while retaining the alternate stack as fallback,
 * and caps the result at [maxAddresses].
 */
fun orderResolvedAddresses(
    addresses: List<InetAddress>,
    preferIpv6First: Boolean,
    maxAddresses: Int = 4,
): List<InetAddress> {
    if (maxAddresses <= 0 || addresses.isEmpty()) {
        return emptyList()
    }
    val deduped = mutableListOf<InetAddress>()
    for (addr in addresses) {
        val raw = addr.address
        if (deduped.none { it.address.contentEquals(raw) }) {
            deduped.add(addr)
        }
    }
    val v6 = deduped.filterIsInstance<Inet6Address>()
    val v4 = deduped.filterIsInstance<Inet4Address>()
    val others = deduped.filter { it !is Inet6Address && it !is Inet4Address }
    val primary = if (preferIpv6First) v6 else v4
    val secondary = if (preferIpv6First) v4 else v6
    if (primary.isNotEmpty() && secondary.isNotEmpty() && maxAddresses >= 2) {
        val primaryQuota = min(primary.size, maxAddresses - 1)
        val selectedPrimary = primary.take(primaryQuota)
        val selectedSecondary = secondary.take(maxAddresses - primaryQuota)
        val remaining = maxAddresses - selectedPrimary.size - selectedSecondary.size
        val selectedOthers = if (remaining > 0) others.take(remaining) else emptyList()
        return selectedPrimary + selectedSecondary + selectedOthers
    }
    return (primary + secondary + others).take(maxAddresses)
}

/**
 * Computes the time budget allocated to the current physical network candidate.
 */
fun computeCardBudgetMs(remainingMs: Int, cardsLeft: Int): Int {
    if (remainingMs <= 0) return 0
    if (cardsLeft <= 1) return remainingMs
    return min(remainingMs, max(250, remainingMs / cardsLeft))
}

/**
 * Computes the DNS lookup budget inside the current candidate's time slice.
 * Caps DNS at 3000 ms unless this is the final IP-literal candidate.
 */
fun computeDnsBudgetMs(cardBudgetMs: Int, cardsLeft: Int, isIpLiteral: Boolean): Int {
    if (cardBudgetMs <= 0) return 0
    return if (cardsLeft <= 1 && isIpLiteral) cardBudgetMs else min(cardBudgetMs, 3000)
}

/**
 * Computes the TCP connect budget for a single resolved address candidate.
 */
fun computeConnectBudgetMs(
    remainingTotalMs: Int,
    remainingCardMs: Int,
    cardsLeft: Int,
    addrsLeft: Int,
): Int {
    if (remainingTotalMs <= 0) return 0
    if (cardsLeft > 1 && remainingCardMs <= 0) return 0
    if (addrsLeft <= 1 && cardsLeft <= 1) return remainingTotalMs
    val cap = if (cardsLeft <= 1) remainingTotalMs else min(remainingTotalMs, remainingCardMs)
    return min(cap, max(250, cap / max(1, addrsLeft)))
}
