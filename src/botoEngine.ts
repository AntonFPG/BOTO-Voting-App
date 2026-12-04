export interface BotoCandidateInput {
  id: string;
  name: string;
  party_or_slate?: string;
}

export interface BotoWeights {
  mss: number;
  cs: number;
  pss: number;
  wcs: number;
  wri: number;
}

export interface BotoCandidateResult {
  id: string;
  name: string;
  party: string;
  first_choice_votes: number;
  vote_pct: number;
  borda_score: number;
  top3_consensus_count: number;
  copeland_score: number;
  avg_rank?: number;
  mss: number;
  cs: number;
  pss: number;
  wcs: number;
  wri: number;
  boto_score: number;
  rank: number;
}

export interface BotoResult {
  total_ballots: number;
  weights: BotoWeights;
  candidates: BotoCandidateResult[];
  irv_winner_id: string | null;
  irv_rounds: Array<{ round: number; counts: Record<string, number> }>;
}

export const DEFAULT_WEIGHTS: BotoWeights = {
  mss: 0.25,
  cs: 0.20,
  pss: 0.25,
  wcs: 0.10,
  wri: 0.20,
};

function round4(val: number): number {
  return Math.round(val * 10000) / 10000;
}

function round1(val: number): number {
  return Math.round(val * 10) / 10;
}

export function computeBotoResults(
  candidates: BotoCandidateInput[],
  rankedBallots: string[][],
  weights?: BotoWeights
): BotoResult {
  const w = weights ?? DEFAULT_WEIGHTS;
  const m = candidates.length;
  const n = rankedBallots.length;
  const candIds = candidates.map((c) => c.id);
  const candMap = new Map<string, BotoCandidateInput>(candidates.map((c) => [c.id, c]));

  if (m === 0 || n === 0) {
    return {
      total_ballots: n,
      weights: w,
      candidates: candidates.map((c, idx) => ({
        id: c.id,
        name: c.name,
        party: c.party_or_slate || 'Independent',
        first_choice_votes: 0,
        vote_pct: 0.0,
        borda_score: 0,
        top3_consensus_count: 0,
        copeland_score: 0,
        mss: 0.0,
        cs: 0.0,
        pss: 0.0,
        wcs: 0.0,
        wri: 0.0,
        boto_score: 0.0,
        rank: idx + 1,
      })),
      irv_winner_id: null,
      irv_rounds: [],
    };
  }

  const firstChoice: Record<string, number> = {};
  const top3Count: Record<string, number> = {};
  const rankSum: Record<string, number> = {};
  const borda: Record<string, number> = {};
  const copeland: Record<string, number> = {};

  for (const cid of candIds) {
    firstChoice[cid] = 0;
    top3Count[cid] = 0;
    rankSum[cid] = 0;
    borda[cid] = 0;
    copeland[cid] = 0;
  }

  const topKConsensus = Math.min(3, m);
  const ballotPosMaps: Array<Record<string, number>> = [];

  for (const ballot of rankedBallots) {
    const seen = new Set<string>();
    const ordered: string[] = [];
    for (const cid of ballot) {
      if (candMap.has(cid) && !seen.has(cid)) {
        ordered.push(cid);
        seen.add(cid);
      }
    }
    for (const cid of candIds) {
      if (!seen.has(cid)) {
        ordered.push(cid);
      }
    }

    const posMap: Record<string, number> = {};
    for (let idx = 0; idx < ordered.length; idx++) {
      const cid = ordered[idx];
      const rank = idx + 1;
      posMap[cid] = idx;
      rankSum[cid] += rank;
      borda[cid] += m - rank;
      if (rank === 1) firstChoice[cid] += 1;
      if (rank <= topKConsensus) top3Count[cid] += 1;
    }
    ballotPosMaps.push(posMap);
  }

  for (let i = 0; i < m; i++) {
    for (let j = i + 1; j < m; j++) {
      const ci = candIds[i];
      const cj = candIds[j];
      let winsI = 0;
      let winsJ = 0;
      for (const posMap of ballotPosMaps) {
        if (posMap[ci] < posMap[cj]) {
          winsI += 1;
        } else if (posMap[cj] < posMap[ci]) {
          winsJ += 1;
        }
      }
      if (winsI > winsJ) {
        copeland[ci] += 1;
        copeland[cj] -= 1;
      } else if (winsJ > winsI) {
        copeland[cj] += 1;
        copeland[ci] -= 1;
      }
    }
  }

  // IRV with deterministic tie-breaking
  const irvActive = new Set<string>(candIds);
  const irvRounds: Array<{ round: number; counts: Record<string, number> }> = [];
  let irvWinner: string | null = null;
  const majorityThreshold = Math.floor(n / 2) + 1;

  for (let rnd = 1; rnd <= m; rnd++) {
    const roundCounts: Record<string, number> = {};
    for (const cid of irvActive) roundCounts[cid] = 0;

    for (const ballot of rankedBallots) {
      for (const cid of ballot) {
        if (irvActive.has(cid)) {
          roundCounts[cid] += 1;
          break;
        }
      }
    }

    irvRounds.push({ round: rnd, counts: { ...roundCounts } });

    const activeList = Array.from(irvActive);
    let leader = activeList[0];
    for (const c of activeList.slice(1)) {
      const cScore = [roundCounts[c], firstChoice[c], -candIds.indexOf(c)];
      const lScore = [roundCounts[leader], firstChoice[leader], -candIds.indexOf(leader)];
      if (
        cScore[0] > lScore[0] ||
        (cScore[0] === lScore[0] && cScore[1] > lScore[1]) ||
        (cScore[0] === lScore[0] && cScore[1] === lScore[1] && cScore[2] > lScore[2])
      ) {
        leader = c;
      }
    }

    if (roundCounts[leader] >= majorityThreshold || irvActive.size === 1) {
      irvWinner = leader;
      break;
    }

    let eliminated = activeList[0];
    for (const c of activeList.slice(1)) {
      const cName = (candMap.get(c)?.name ?? '').toLowerCase();
      const eName = (candMap.get(eliminated)?.name ?? '').toLowerCase();
      if (
        roundCounts[c] < roundCounts[eliminated] ||
        (roundCounts[c] === roundCounts[eliminated] && firstChoice[c] < firstChoice[eliminated]) ||
        (roundCounts[c] === roundCounts[eliminated] &&
          firstChoice[c] === firstChoice[eliminated] &&
          cName < eName) ||
        (roundCounts[c] === roundCounts[eliminated] &&
          firstChoice[c] === firstChoice[eliminated] &&
          cName === eName &&
          c < eliminated)
      ) {
        eliminated = c;
      }
    }
    irvActive.delete(eliminated);
  }

  const sortedFirst = Object.values(firstChoice).sort((a, b) => b - a);
  const maxFirst = sortedFirst[0] ?? 0;
  const secondFirst = sortedFirst.length > 1 ? sortedFirst[1] : 0;
  const maxBorda = Math.max((m - 1) * n, 1);

  const results: BotoCandidateResult[] = candIds.map((cid) => {
    const cand = candMap.get(cid)!;
    const mssRaw = firstChoice[cid] / n;
    const csRaw = top3Count[cid] / n;
    const avgRank = rankSum[cid] / n;
    const pssRaw = m > 1 ? (m - avgRank) / (m - 1) : 1.0;
    const wcsRaw =
      firstChoice[cid] === maxFirst && maxFirst > secondFirst
        ? (maxFirst - secondFirst) / n
        : 0.0;
    const wriRaw = borda[cid] / maxBorda;

    const wMss = round4(w.mss * mssRaw);
    const wCs = round4(w.cs * csRaw);
    const wPss = round4(w.pss * pssRaw);
    const wWcs = round4(w.wcs * wcsRaw);
    const wWri = round4(w.wri * wriRaw);
    const botoScore = round4(wMss + wCs + wPss + wWcs + wWri);

    return {
      id: cid,
      name: cand.name,
      party: cand.party_or_slate || 'Independent',
      first_choice_votes: firstChoice[cid],
      vote_pct: round1((firstChoice[cid] / n) * 100),
      borda_score: borda[cid],
      top3_consensus_count: top3Count[cid],
      copeland_score: copeland[cid],
      avg_rank: round4(avgRank),
      mss: wMss,
      cs: wCs,
      pss: wPss,
      wcs: wWcs,
      wri: wWri,
      boto_score: botoScore,
      rank: 0,
    };
  });

  results.sort((a, b) => {
    if (b.boto_score !== a.boto_score) return b.boto_score - a.boto_score;
    if (b.first_choice_votes !== a.first_choice_votes) {
      return b.first_choice_votes - a.first_choice_votes;
    }
    return a.name < b.name ? -1 : a.name > b.name ? 1 : 0;
  });

  results.forEach((r, idx) => {
    r.rank = idx + 1;
  });

  return {
    total_ballots: n,
    weights: w,
    candidates: results,
    irv_winner_id: irvWinner,
    irv_rounds: irvRounds,
  };
}
