package org.snow.network

import org.snow.protocol.ErrorCode
import java.security.SecureRandom
import java.time.Instant
import java.util.Locale
import java.util.concurrent.ConcurrentHashMap

/**
 * Authoritative host-side overlapping-membership consent engine for SNOW v7.1.1.
 *
 * Implements a single unified per-member consent model across all network mutations:
 * - `pair_only`: direct peer relationship only, zero network memberships added.
 * - `form_network` (Standalone A + B): requires BOTH A and B approval; reject -> stay direct peers.
 * - `join_network` / `invite_peers` (Existing S + Candidate C):
 *   - Candidate C rejects -> REJECTED (S stays intact, C remains outside).
 *   - C + all S approve -> APPROVED_FULL (S adds C).
 *   - C + strict subset of S approve while others reject/offline -> APPROVED_SUBSET
 *     (S stays completely intact; overlapping subset network `{approvers} U {C}` is created/reused).
 *   - Zero S members approve -> REJECTED.
 * - `merge_network` (Existing S1 + Existing S2):
 *   - Unanimous -> APPROVED_FULL (merged network S1 U S2).
 *   - Partial across BOTH sides (>=1 from S1 and >=1 from S2) while others reject/offline ->
 *     APPROVED_SUBSET (S1 and S2 BOTH stay intact; approvers form overlapping network).
 *   - Zero from either side -> REJECTED.
 *
 * Security invariants:
 * - `requiredVoterIds` are derived strictly host-side from authoritative memberships.
 * - Offline members NEVER count as approvals.
 * - Caller-supplied `required_voter_ids`, `online_member_ids`, or `finalize` are NEVER honored.
 */
class NetworkConsentEngine(
    private val localDeviceId: String,
    internal var clockMillis: () -> Long = { System.currentTimeMillis() }
) {
    companion object {
        const val DEFAULT_PROPOSAL_TTL_MS = 5 * 60_000L
        const val POLICY_ALL_MEMBERS = "all_members"
        private val NETWORK_ID_REGEX = Regex("^SNW-NET-[A-Z0-9]{8}$")
        private val random = SecureRandom()

        fun generateProposalId(): String {
            val bytes = ByteArray(6)
            random.nextBytes(bytes)
            return "prop-" + bytes.joinToString("") { "%02x".format(it) }
        }
    }

    data class AuthoritativeNetwork(
        val networkId: String,
        var ownerDeviceId: String,
        val memberDeviceIds: LinkedHashSet<String> = linkedSetOf(),
        val createdAtMs: Long = System.currentTimeMillis(),
        var networkName: String = "SNOW Network"
    ) {
        fun toMap(): Map<String, Any?> = mapOf(
            "network_id" to networkId,
            "network_name" to networkName,
            "owner_device_id" to ownerDeviceId,
            "approval_policy" to POLICY_ALL_MEMBERS,
            "member_count" to memberDeviceIds.size,
            "member_ids" to memberDeviceIds.toList().sorted(),
            "members" to memberDeviceIds.toList().sorted().map { devId ->
                mapOf(
                    "device_id" to devId,
                    "role" to if (devId == ownerDeviceId) "owner" else "member"
                )
            }
        )
    }

    data class ConsentProposal(
        val proposalId: String,
        val proposalType: String, // form_network | join_network | invite_peers | merge_network
        val targetNetworkId: String?,
        val sourceNetworkId: String?,
        val candidateDeviceId: String,
        val candidateName: String,
        val candidateSnowId: String?,
        val sponsorDeviceId: String,
        val sponsorName: String,
        val existingSideVoters: Set<String>,
        val candidateSideVoters: Set<String>,
        val requiredVoterIds: Set<String>,
        val votes: ConcurrentHashMap<String, String> = ConcurrentHashMap(), // voterId -> "approve"|"reject"
        var status: String = "PENDING", // PENDING | APPROVED_FULL | APPROVED_SUBSET | REJECTED | EXPIRED
        var resultingNetworkId: String? = null,
        val createdAtMs: Long,
        val expiresAtMs: Long
    ) {
        fun signatureKey(): String {
            val tgt = targetNetworkId.orEmpty()
            val src = sourceNetworkId.orEmpty()
            val sortedVoters = requiredVoterIds.sorted().joinToString(",")
            return "$proposalType|$tgt|$src|$sortedVoters"
        }

        fun toMap(): Map<String, Any?> {
            val approvers = votes.filterValues { it == "approve" }.keys.sorted()
            val rejectors = votes.filterValues { it == "reject" }.keys.sorted()
            val pendingVoters = requiredVoterIds.filter { !votes.containsKey(it) }.sorted()
            val createdIso = Instant.ofEpochMilli(createdAtMs).toString()
            return mapOf(
                "proposal_id" to proposalId,
                "proposal_type" to proposalType,
                "action_type" to proposalType,
                "network_id" to (targetNetworkId ?: ""),
                "target_network_id" to (targetNetworkId ?: ""),
                "source_network_id" to (sourceNetworkId ?: ""),
                "candidate_device_id" to candidateDeviceId,
                "candidate_name" to candidateName,
                "candidate_device_name" to candidateName,
                "candidate_snow_id" to (candidateSnowId ?: ""),
                "sponsor_device_id" to sponsorDeviceId,
                "sponsor_name" to sponsorName,
                "approval_policy" to POLICY_ALL_MEMBERS,
                "required_voter_ids" to requiredVoterIds.sorted(),
                "approvers" to approvers,
                "approvals" to approvers,
                "rejectors" to rejectors,
                "rejections" to rejectors,
                "pending_voters" to pendingVoters,
                "votes" to votes.entries.sortedBy { it.key }.map { (k, v) ->
                    mapOf("voter_device_id" to k, "vote" to v)
                },
                "status" to status,
                "resulting_network_id" to resultingNetworkId,
                "created_at" to createdIso,
                "created_timestamp" to createdIso,
                "expires_at" to Instant.ofEpochMilli(expiresAtMs).toString()
            )
        }
    }

    data class VoteOutcome(
        val success: Boolean,
        val proposal: ConsentProposal? = null,
        val eventName: String = "vote_recorded",
        val errorCode: String? = null,
        val errorMessage: String? = null
    )

    private val networks = ConcurrentHashMap<String, AuthoritativeNetwork>()
    private val proposals = ConcurrentHashMap<String, ConsentProposal>()

    private fun normalizeNetId(raw: String?): String? {
        val clean = raw?.trim()?.uppercase(Locale.ROOT) ?: return null
        return if (NETWORK_ID_REGEX.matches(clean)) clean else null
    }

    @Synchronized
    fun seedNetwork(
        networkId: String,
        ownerDeviceId: String = localDeviceId,
        memberDeviceIds: Collection<String> = emptyList(),
        networkName: String = "SNOW Network"
    ): AuthoritativeNetwork? {
        val cleanNet = normalizeNetId(networkId) ?: return null
        val existing = networks[cleanNet]
        val cleanOwner = ownerDeviceId.trim().ifBlank { localDeviceId }
        val cleanMembers = linkedSetOf<String>()
        memberDeviceIds.map { it.trim() }.filter { it.isNotEmpty() }.forEach { cleanMembers.add(it) }
        if (existing != null) {
            existing.memberDeviceIds.addAll(cleanMembers)
            if (existing.ownerDeviceId.isBlank()) existing.ownerDeviceId = cleanOwner
            return existing
        }
        val net = AuthoritativeNetwork(
            networkId = cleanNet,
            ownerDeviceId = cleanOwner,
            memberDeviceIds = cleanMembers.apply { if (cleanOwner.isNotBlank()) add(cleanOwner) },
            createdAtMs = clockMillis(),
            networkName = networkName
        )
        networks[cleanNet] = net
        return net
    }

    @Synchronized
    fun replaceAllNetworks(seeded: List<AuthoritativeNetwork>) {
        networks.clear()
        seeded.forEach { net ->
            val clean = normalizeNetId(net.networkId) ?: return@forEach
            val copy = LinkedHashSet(net.memberDeviceIds.map { it.trim() }.filter { it.isNotEmpty() })
            networks[clean] = net.copy(networkId = clean, memberDeviceIds = copy)
        }
    }

    @Synchronized
    fun removeMemberFromNetwork(networkId: String, memberDeviceId: String) {
        val cleanNet = normalizeNetId(networkId) ?: return
        val net = networks[cleanNet] ?: return
        net.memberDeviceIds.remove(memberDeviceId.trim())
    }

    @Synchronized
    fun getNetwork(networkId: String?): AuthoritativeNetwork? {
        val clean = normalizeNetId(networkId) ?: return null
        return networks[clean]
    }

    @Synchronized
    fun listNetworksForDevice(deviceId: String? = null): List<AuthoritativeNetwork> {
        val filterId = deviceId?.trim()?.takeIf { it.isNotEmpty() }
        return networks.values.filter { net ->
            filterId == null || net.memberDeviceIds.any { it.equals(filterId, ignoreCase = false) }
        }.sortedBy { it.createdAtMs }
    }

    @Synchronized
    fun getPrimaryNetworkIdForDevice(deviceId: String = localDeviceId): String? {
        return listNetworksForDevice(deviceId).firstOrNull()?.networkId
    }

    @Synchronized
    fun expireStaleProposals(): List<ConsentProposal> {
        val now = clockMillis()
        val expired = mutableListOf<ConsentProposal>()
        proposals.values.forEach { prop ->
            if (prop.status == "PENDING" && now > prop.expiresAtMs) {
                prop.status = "EXPIRED"
                expired.add(prop)
            }
        }
        return expired
    }

    @Synchronized
    fun listPendingProposalsForDevice(deviceId: String? = null): List<ConsentProposal> {
        expireStaleProposals()
        val filterId = deviceId?.trim()?.takeIf { it.isNotEmpty() }
        return proposals.values.filter { prop ->
            prop.status == "PENDING" &&
                (filterId == null || filterId in prop.requiredVoterIds || filterId == prop.sponsorDeviceId)
        }.sortedByDescending { it.createdAtMs }
    }

    @Synchronized
    fun getProposal(proposalId: String?): ConsentProposal? {
        expireStaleProposals()
        val clean = proposalId?.trim()?.takeIf { it.isNotEmpty() } ?: return null
        return proposals[clean]
    }

    @Synchronized
    fun createOrReuseProposal(
        proposalType: String,
        targetNetworkId: String?,
        sourceNetworkId: String?,
        candidateDeviceId: String,
        candidateName: String,
        candidateSnowId: String?,
        sponsorDeviceId: String,
        sponsorName: String,
        candidateExistingMembers: Collection<String> = emptyList(),
        ttlMs: Long = DEFAULT_PROPOSAL_TTL_MS
    ): ConsentProposal {
        expireStaleProposals()
        val now = clockMillis()
        val normType = when (proposalType.trim().lowercase(Locale.ROOT)) {
            "form_network", "join_network", "invite_peers", "merge_network" -> proposalType.trim().lowercase(Locale.ROOT)
            "merge_networks" -> "merge_network"
            else -> when {
                normalizeNetId(sourceNetworkId) != null && normalizeNetId(targetNetworkId) != null -> "merge_network"
                normalizeNetId(targetNetworkId) != null -> "join_network"
                else -> "form_network"
            }
        }
        val cleanTargetNet = normalizeNetId(targetNetworkId)
        val cleanSourceNet = normalizeNetId(sourceNetworkId)
        val cleanCandidate = candidateDeviceId.trim()
        val cleanSponsor = sponsorDeviceId.trim().ifBlank { localDeviceId }

        val existingSide = linkedSetOf<String>()
        val candidateSide = linkedSetOf<String>()

        when (normType) {
            "form_network" -> {
                if (cleanSponsor.isNotBlank()) existingSide.add(cleanSponsor)
                if (cleanCandidate.isNotBlank()) candidateSide.add(cleanCandidate)
            }
            "merge_network", "merge_networks" -> {
                val targetNet = cleanTargetNet?.let { networks[it] }
                if (targetNet != null && targetNet.memberDeviceIds.isNotEmpty()) {
                    existingSide.addAll(targetNet.memberDeviceIds)
                } else if (cleanSponsor.isNotBlank()) {
                    existingSide.add(cleanSponsor)
                }
                val sourceNet = cleanSourceNet?.let { networks[it] }
                if (sourceNet != null && sourceNet.memberDeviceIds.isNotEmpty()) {
                    candidateSide.addAll(sourceNet.memberDeviceIds)
                }
                candidateExistingMembers.map { it.trim() }.filter { it.isNotEmpty() }.forEach { candidateSide.add(it) }
                if (cleanCandidate.isNotBlank()) candidateSide.add(cleanCandidate)
            }
            else -> { // join_network / invite_peers
                val targetNet = cleanTargetNet?.let { networks[it] }
                if (targetNet != null && targetNet.memberDeviceIds.isNotEmpty()) {
                    existingSide.addAll(targetNet.memberDeviceIds)
                } else {
                    if (cleanSponsor.isNotBlank()) existingSide.add(cleanSponsor)
                    if (localDeviceId.isNotBlank()) existingSide.add(localDeviceId)
                }
                if (cleanCandidate.isNotBlank()) candidateSide.add(cleanCandidate)
            }
        }

        val requiredVoters = linkedSetOf<String>().apply {
            addAll(existingSide)
            addAll(candidateSide)
        }
        val candidateSig = ConsentProposal(
            proposalId = "tmp",
            proposalType = normType,
            targetNetworkId = cleanTargetNet,
            sourceNetworkId = cleanSourceNet,
            candidateDeviceId = cleanCandidate,
            candidateName = candidateName.trim().ifBlank { cleanCandidate },
            candidateSnowId = candidateSnowId?.trim()?.uppercase(Locale.ROOT)?.takeIf { it.isNotBlank() },
            sponsorDeviceId = cleanSponsor,
            sponsorName = sponsorName.trim().ifBlank { cleanSponsor },
            existingSideVoters = existingSide,
            candidateSideVoters = candidateSide,
            requiredVoterIds = requiredVoters,
            createdAtMs = now,
            expiresAtMs = now + ttlMs.coerceAtLeast(10_000L)
        ).signatureKey()

        // Idempotent reuse of any active matching open proposal (never create duplicates on retry)
        proposals.values.firstOrNull { it.status == "PENDING" && it.signatureKey() == candidateSig }?.let {
            return it
        }

        val prop = ConsentProposal(
            proposalId = generateProposalId(),
            proposalType = normType,
            targetNetworkId = cleanTargetNet,
            sourceNetworkId = cleanSourceNet,
            candidateDeviceId = cleanCandidate,
            candidateName = candidateName.trim().ifBlank { cleanCandidate },
            candidateSnowId = candidateSnowId?.trim()?.uppercase(Locale.ROOT)?.takeIf { it.isNotBlank() },
            sponsorDeviceId = cleanSponsor,
            sponsorName = sponsorName.trim().ifBlank { cleanSponsor },
            existingSideVoters = existingSide,
            candidateSideVoters = candidateSide,
            requiredVoterIds = requiredVoters,
            createdAtMs = now,
            expiresAtMs = now + ttlMs.coerceAtLeast(10_000L)
        )
        proposals[prop.proposalId] = prop
        return prop
    }

    @Synchronized
    fun castVote(
        proposalId: String,
        voterDeviceId: String,
        decisionRaw: String,
        onlineDeviceIds: Set<String>? = null
    ): VoteOutcome {
        expireStaleProposals()
        val prop = proposals[proposalId.trim()] ?: return VoteOutcome(
            success = false,
            errorCode = ErrorCode.INVALID_PAYLOAD,
            errorMessage = "Membership proposal '$proposalId' not found."
        )
        if (prop.status != "PENDING") {
            return VoteOutcome(
                success = false,
                proposal = prop,
                errorCode = ErrorCode.INVALID_PAYLOAD,
                errorMessage = "Proposal '${prop.proposalId}' is already resolved (${prop.status})."
            )
        }
        val voter = voterDeviceId.trim()
        if (voter.isEmpty() || voter !in prop.requiredVoterIds) {
            return VoteOutcome(
                success = false,
                proposal = prop,
                errorCode = ErrorCode.UNAUTHORIZED,
                errorMessage = "Device '$voterDeviceId' is not an eligible voter for proposal '${prop.proposalId}'."
            )
        }
        val normVote = when (decisionRaw.trim().lowercase(Locale.ROOT)) {
            "approve", "accept", "yes", "approved", "merge", "true" -> "approve"
            "reject", "deny", "no", "rejected", "decline", "keep_separate", "false" -> "reject"
            else -> return VoteOutcome(
                success = false,
                proposal = prop,
                errorCode = ErrorCode.INVALID_PAYLOAD,
                errorMessage = "Invalid vote decision '$decisionRaw'. Expected 'approve' or 'reject'."
            )
        }
        prop.votes[voter] = normVote

        val effectiveOnline: Set<String> = linkedSetOf<String>().apply {
            onlineDeviceIds?.map { it.trim() }?.filter { it.isNotEmpty() }?.forEach { add(it) }
            addAll(prop.votes.keys)
            if (onlineDeviceIds == null) {
                addAll(prop.requiredVoterIds)
            }
        }

        val settled = evaluateSettlement(prop, effectiveOnline)
        val eventName = if (settled) "proposal_settled" else "vote_recorded"
        return VoteOutcome(
            success = true,
            proposal = prop,
            eventName = eventName
        )
    }

    private fun evaluateSettlement(prop: ConsentProposal, onlineDeviceIds: Set<String>): Boolean {
        val votes = prop.votes
        val allVoted = prop.requiredVoterIds.all { votes.containsKey(it) }
        val undecidedOnline = prop.requiredVoterIds.filter { !votes.containsKey(it) && it in onlineDeviceIds }

        when (prop.proposalType) {
            "form_network" -> {
                if (prop.requiredVoterIds.any { votes[it] == "reject" }) {
                    prop.status = "REJECTED"
                    prop.resultingNetworkId = null
                    return true
                }
                if (prop.requiredVoterIds.isNotEmpty() && prop.requiredVoterIds.all { votes[it] == "approve" }) {
                    val newNetId = findExactNetwork(prop.requiredVoterIds)?.networkId
                        ?: AndroidPeerHostManager.generateCanonicalNetworkId()
                    seedNetwork(
                        networkId = newNetId,
                        ownerDeviceId = prop.sponsorDeviceId,
                        memberDeviceIds = prop.requiredVoterIds
                    )
                    prop.status = "APPROVED_FULL"
                    prop.resultingNetworkId = newNetId
                    return true
                }
                return false
            }

            "join_network", "invite_peers" -> {
                val candVote = votes[prop.candidateDeviceId]
                // Candidate declining ALWAYS rejects immediately without disturbing existing network
                if (candVote == "reject") {
                    prop.status = "REJECTED"
                    prop.resultingNetworkId = null
                    return true
                }
                // If every existing member explicitly rejected, zero members can ever approve -> reject immediately
                if (prop.existingSideVoters.isNotEmpty() && prop.existingSideVoters.all { votes[it] == "reject" }) {
                    prop.status = "REJECTED"
                    prop.resultingNetworkId = null
                    return true
                }
                // Never settle positively without explicit candidate consent
                if (candVote != "approve") {
                    if (allVoted) {
                        prop.status = "REJECTED"
                        prop.resultingNetworkId = null
                        return true
                    }
                    return false
                }

                val existingApprovers = prop.existingSideVoters.filter { votes[it] == "approve" }.toSortedSet()
                val unanimousExisting = prop.existingSideVoters.isNotEmpty() &&
                    existingApprovers.size == prop.existingSideVoters.size

                if (unanimousExisting) {
                    val targetNet = prop.targetNetworkId?.let { networks[it] }
                        ?: prop.targetNetworkId?.let {
                            seedNetwork(it, prop.sponsorDeviceId, prop.existingSideVoters)
                        }
                        ?: seedNetwork(
                            AndroidPeerHostManager.generateCanonicalNetworkId(),
                            prop.sponsorDeviceId,
                            prop.existingSideVoters
                        )!!
                    targetNet.memberDeviceIds.add(prop.candidateDeviceId)
                    prop.status = "APPROVED_FULL"
                    prop.resultingNetworkId = targetNet.networkId
                    return true
                }

                // Wait while any host-observed online voter still hasn't voted
                if (undecidedOnline.isNotEmpty()) {
                    return false
                }

                // Offline members NEVER count as approvals; settle based strictly on explicit approvals
                if (existingApprovers.isEmpty()) {
                    prop.status = "REJECTED"
                    prop.resultingNetworkId = null
                    return true
                }

                // Overlapping subset: original targetNetworkId stays completely intact!
                val subsetMembers = linkedSetOf<String>().apply {
                    addAll(existingApprovers)
                    add(prop.candidateDeviceId)
                }
                val existingSubset = findExactNetwork(subsetMembers)
                val subsetNetId = existingSubset?.networkId ?: AndroidPeerHostManager.generateCanonicalNetworkId()
                if (existingSubset == null) {
                    seedNetwork(
                        networkId = subsetNetId,
                        ownerDeviceId = existingApprovers.first(),
                        memberDeviceIds = subsetMembers,
                        networkName = "${prop.targetNetworkId ?: "SNOW"} (Subset)"
                    )
                }
                prop.status = "APPROVED_SUBSET"
                prop.resultingNetworkId = subsetNetId
                return true
            }

            "merge_network", "merge_networks" -> {
                val allApproved = prop.requiredVoterIds.isNotEmpty() &&
                    prop.requiredVoterIds.all { votes[it] == "approve" }
                if (allApproved) {
                    val survivingId = prop.targetNetworkId
                        ?: prop.sourceNetworkId
                        ?: AndroidPeerHostManager.generateCanonicalNetworkId()
                    seedNetwork(
                        networkId = survivingId,
                        ownerDeviceId = prop.sponsorDeviceId,
                        memberDeviceIds = prop.requiredVoterIds
                    )
                    prop.sourceNetworkId?.let { srcId ->
                        if (!srcId.equals(survivingId, ignoreCase = true)) {
                            networks.remove(srcId)
                        }
                    }
                    prop.status = "APPROVED_FULL"
                    prop.resultingNetworkId = survivingId
                    return true
                }
                if (undecidedOnline.isNotEmpty()) {
                    return false
                }
                val side1Approvers = prop.existingSideVoters.filter { votes[it] == "approve" }
                val side2Approvers = prop.candidateSideVoters.filter { votes[it] == "approve" }
                if (side1Approvers.isEmpty() || side2Approvers.isEmpty()) {
                    prop.status = "REJECTED"
                    prop.resultingNetworkId = null
                    return true
                }
                val overlapMembers = linkedSetOf<String>().apply {
                    addAll(side1Approvers)
                    addAll(side2Approvers)
                }
                val existingOverlap = findExactNetwork(overlapMembers)
                val overlapId = existingOverlap?.networkId ?: AndroidPeerHostManager.generateCanonicalNetworkId()
                if (existingOverlap == null) {
                    seedNetwork(
                        networkId = overlapId,
                        ownerDeviceId = side1Approvers.first(),
                        memberDeviceIds = overlapMembers,
                        networkName = "SNOW Merged Subset"
                    )
                }
                prop.status = "APPROVED_SUBSET"
                prop.resultingNetworkId = overlapId
                return true
            }

            else -> return false
        }
    }

    @Synchronized
    fun findExactNetwork(memberIds: Set<String>): AuthoritativeNetwork? {
        val clean = memberIds.map { it.trim() }.filter { it.isNotEmpty() }.toSet()
        if (clean.isEmpty()) return null
        return networks.values.firstOrNull { it.memberDeviceIds == clean }
    }
}
