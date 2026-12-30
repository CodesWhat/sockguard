// Point-in-time numbers for the hero proof band. These are a snapshot, not
// live-fetched: refresh them when cutting a release.
export const PROOF_SNAPSHOT = {
  checkedAt: "2026-12-30",
  stars: "24",
  forks: "5",
  // Docker Hub pull_count for codeswhat/sockguard, 107,602 on the date above.
  pulls: "107K",
} as const;

// "6 alternatives compared": Tecnativa, LinuxServer, wollomatic, 11notes, CetusGuard, YorvoGate.
export const ALTERNATIVES_COMPARED = 6;
// The CI statement-coverage floor, also stated in the FAQ.
export const COVERAGE_FLOOR = "96%+";
