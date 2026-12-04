"""
BOTO Framework Mathematical Evaluation Engine
Includes deterministic IRV tie-breaking and accurate Top-3 Consensus naming.
"""
from __future__ import annotations
from typing import Any, Dict, List

DEFAULT_WEIGHTS = {
    "mss": 0.25,
    "cs": 0.20,
    "pss": 0.25,
    "wcs": 0.10,
    "wri": 0.20,
}


def compute_boto_results(
    candidates: List[Dict[str, Any]],
    ranked_ballots: List[List[str]],
    weights: Dict[str, float] | None = None,
) -> Dict[str, Any]:
    w = weights or DEFAULT_WEIGHTS
    m = len(candidates)
    n = len(ranked_ballots)
    cand_ids = [c["id"] for c in candidates]
    cand_map = {c["id"]: c for c in candidates}

    if m == 0 or n == 0:
        return {
            "total_ballots": n,
            "weights": w,
            "candidates": [
                {
                    "id": c["id"],
                    "name": c["name"],
                    "party": c.get("party_or_slate", "Independent"),
                    "first_choice_votes": 0,
                    "vote_pct": 0.0,
                    "borda_score": 0,
                    "top3_consensus_count": 0,
                    "copeland_score": 0,
                    "mss": 0.0,
                    "cs": 0.0,
                    "pss": 0.0,
                    "wcs": 0.0,
                    "wri": 0.0,
                    "boto_score": 0.0,
                    "rank": idx + 1,
                }
                for idx, c in enumerate(candidates)
            ],
            "irv_winner_id": None,
            "irv_rounds": [],
        }

    first_choice = {cid: 0 for cid in cand_ids}
    top3_count = {cid: 0 for cid in cand_ids}
    rank_sum = {cid: 0 for cid in cand_ids}
    borda = {cid: 0 for cid in cand_ids}
    top_k_consensus = min(3, m)

    # Pre-index positions per ballot for O(1) Copeland lookups
    ballot_pos_maps: List[Dict[str, int]] = []
    for ballot in ranked_ballots:
        seen = set()
        ordered = []
        for cid in ballot:
            if cid in cand_map and cid not in seen:
                ordered.append(cid)
                seen.add(cid)
        for cid in cand_ids:
            if cid not in seen:
                ordered.append(cid)

        pos_map: Dict[str, int] = {}
        for idx, cid in enumerate(ordered):
            rank = idx + 1
            pos_map[cid] = idx
            rank_sum[cid] += rank
            borda[cid] += (m - rank)
            if rank == 1:
                first_choice[cid] += 1
            if rank <= top_k_consensus:
                top3_count[cid] += 1
        ballot_pos_maps.append(pos_map)

    copeland = {cid: 0.0 for cid in cand_ids}
    for i in range(m):
        for j in range(i + 1, m):
            ci, cj = cand_ids[i], cand_ids[j]
            wins_i = 0
            wins_j = 0
            for pos_map in ballot_pos_maps:
                if pos_map[ci] < pos_map[cj]:
                    wins_i += 1
                elif pos_map[cj] < pos_map[ci]:
                    wins_j += 1
            if wins_i > wins_j:
                copeland[ci] += 1
                copeland[cj] -= 1
            elif wins_j > wins_i:
                copeland[cj] += 1
                copeland[ci] -= 1

    # IRV with deterministic tie-breaking (lowest current votes, then lowest first-choice, then name, then id)
    irv_active = set(cand_ids)
    irv_rounds = []
    irv_winner = None
    majority_threshold = (n // 2) + 1

    for rnd in range(1, m + 1):
        round_counts = {cid: 0 for cid in irv_active}
        for ballot in ranked_ballots:
            for cid in ballot:
                if cid in irv_active:
                    round_counts[cid] += 1
                    break
        irv_rounds.append({"round": rnd, "counts": dict(round_counts)})
        leader = max(round_counts, key=lambda c: (round_counts[c], first_choice[c], -cand_ids.index(c)))
        if round_counts[leader] >= majority_threshold or len(irv_active) == 1:
            irv_winner = leader
            break
        eliminated = min(
            irv_active,
            key=lambda c: (round_counts[c], first_choice[c], cand_map[c]["name"].lower(), c),
        )
        irv_active.remove(eliminated)

    sorted_first = sorted(first_choice.values(), reverse=True)
    max_first = sorted_first[0] if sorted_first else 0
    second_first = sorted_first[1] if len(sorted_first) > 1 else 0
    max_borda = max((m - 1) * n, 1)

    results = []
    for cid in cand_ids:
        mss_raw = first_choice[cid] / n
        cs_raw = top3_count[cid] / n
        avg_rank = rank_sum[cid] / n
        pss_raw = (m - avg_rank) / (m - 1) if m > 1 else 1.0
        wcs_raw = ((max_first - second_first) / n) if first_choice[cid] == max_first and max_first > second_first else 0.0
        wri_raw = borda[cid] / max_borda

        w_mss = round(w["mss"] * mss_raw, 4)
        w_cs = round(w["cs"] * cs_raw, 4)
        w_pss = round(w["pss"] * pss_raw, 4)
        w_wcs = round(w["wcs"] * wcs_raw, 4)
        w_wri = round(w["wri"] * wri_raw, 4)
        boto_score = round(w_mss + w_cs + w_pss + w_wcs + w_wri, 4)

        results.append({
            "id": cid,
            "name": cand_map[cid]["name"],
            "party": cand_map[cid].get("party_or_slate", "Independent"),
            "first_choice_votes": first_choice[cid],
            "vote_pct": round((first_choice[cid] / n) * 100, 1),
            "borda_score": borda[cid],
            "top3_consensus_count": top3_count[cid],
            "copeland_score": copeland[cid],
            "avg_rank": round(avg_rank, 4),
            "mss": w_mss,
            "cs": w_cs,
            "pss": w_pss,
            "wcs": w_wcs,
            "wri": w_wri,
            "boto_score": boto_score,
        })

    results.sort(key=lambda r: (-r["boto_score"], -r["first_choice_votes"], r["name"]))
    for idx, r in enumerate(results):
        r["rank"] = idx + 1

    return {
        "total_ballots": n,
        "weights": w,
        "candidates": results,
        "irv_winner_id": irv_winner,
        "irv_rounds": irv_rounds,
    }
