import {
  COMPETITOR_VERSIONS,
  COMPETITOR_VERSIONS_CHECKED_AT,
  type ComparisonCell,
  type ComparisonTool,
  cellState,
} from "@/app/data/comparison-rows";
import { ComparisonCellIcon, ComparisonLegend } from "@/components/comparison-cell-icon";
import { Icon, type IconName } from "@/components/icon";
import { MarketingShell } from "@/components/marketing-shell";
import { TrackedLink } from "@/components/tracked-link";
import { GITHUB_URL, SITE_CONFIG } from "@/lib/site-config";

export type ComparisonRow = {
  feature: string;
  competitor: string;
  self: string;
  verdict: "self" | "competitor" | "tie";
};

export type Highlight = {
  icon: IconName;
  title: string;
  description: string;
};

type Props = {
  competitorName: string;
  competitorTool: Exclude<ComparisonTool, "sockguard">;
  heroTitle: string;
  heroDescription: React.ReactNode;
  comparisonData: ComparisonRow[];
  highlights: Highlight[];
  highlightsSubheading?: string;
  migrationGuide?: string;
  migrationTitle: string;
  migrationDescription: string;
  jsonLd: Record<string, unknown>;
};

const isNo = (value: string) => value === "No" || value === "None";

function CompetitorCell({ row, name }: { row: ComparisonRow; name: string }) {
  if (isNo(row.competitor)) {
    return (
      <span className="v">
        <ComparisonCellIcon value="no" />
        <span className="sr">{name} does not offer this</span>
      </span>
    );
  }
  return <VerdictCell text={row.competitor} stronger={row.verdict === "competitor"} />;
}

const STATE_ICON: Record<ComparisonCell, { icon: IconName; label: string }> = {
  yes: { icon: "check", label: "Yes" },
  partial: { icon: "minus", label: "Partial" },
  no: { icon: "x", label: "No" },
};

// The icon says what the cell says (yes, partial, no). Which side is stronger
// is a separate thing, shown by bold text.
function VerdictCell({ text, stronger }: { text: string; stronger: boolean }) {
  const state = cellState(text);
  const mark = state ? STATE_ICON[state] : null;
  // Skip the spoken label when the text already opens with the same word.
  const label = mark && !text.startsWith(mark.label) ? `${mark.label}: ` : "";
  return (
    <span className={`v${state ? ` s-${state}` : ""}${stronger ? " good" : ""}`}>
      {mark ? <Icon name={mark.icon} /> : <span className="ic" aria-hidden="true" />}
      {label ? <span className="sr">{label}</span> : null}
      {stronger ? <span className="sr">Stronger: </span> : null}
      <span>{text}</span>
    </span>
  );
}

export function ComparisonPage({
  competitorName,
  competitorTool,
  heroTitle,
  heroDescription,
  comparisonData,
  highlights,
  highlightsSubheading,
  migrationGuide,
  migrationTitle,
  migrationDescription,
  jsonLd,
}: Props) {
  const isYorvoGate = competitorTool === "yorvogate";
  const regionLabel = `${competitorName} vs ${SITE_CONFIG.name} feature table. Scroll sideways if it does not fit.`;
  return (
    <>
      <script
        type="application/ld+json"
        dangerouslySetInnerHTML={{ __html: JSON.stringify(jsonLd) }}
      />
      <MarketingShell>
        <section className="cmp-hero cs" aria-labelledby="cmp-h1">
          <div className="wrap">
            <h1 className="cp long" id="cmp-h1">
              {heroTitle}
            </h1>
            <div className="cp-sub">{heroDescription}</div>
            {isYorvoGate ? null : (
              <div className="badges2">
                <span className="chip t-info nocase">
                  <Icon name="check" />
                  {competitorName}: Active
                </span>
                <span className="chip t-primary nocase">
                  <Icon name="check" />
                  {SITE_CONFIG.name}: Active
                </span>
              </div>
            )}
          </div>
        </section>

        <section className="cs" aria-labelledby="cmp-ft">
          <div className="wrap">
            <div className="sec-h">
              <h2 className="title" id="cmp-ft">
                Feature Comparison
              </h2>
              {isYorvoGate ? null : (
                <p className="sub">Here&apos;s how we compare on the features that matter most.</p>
              )}
            </div>
            <div className="mx">
              {/* biome-ignore lint/a11y/noNoninteractiveTabindex: a horizontally scrollable region must be keyboard reachable */}
              <section className="scroll" tabIndex={0} aria-label={regionLabel}>
                <table className="cmp vs mxt">
                  <caption className="sr">
                    {competitorName} vs {SITE_CONFIG.name}: {comparisonData.length} features
                  </caption>
                  <thead>
                    <tr>
                      <th scope="col">Feature</th>
                      <th scope="col">{competitorName}</th>
                      <th scope="col" className="me">
                        {SITE_CONFIG.name}
                      </th>
                    </tr>
                  </thead>
                  <tbody>
                    {comparisonData.map((row) => (
                      <tr key={row.feature}>
                        <th scope="row">{row.feature}</th>
                        <td>
                          <CompetitorCell row={row} name={competitorName} />
                        </td>
                        <td className="me">
                          <VerdictCell text={row.self} stronger={row.verdict === "self"} />
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </section>
              <ComparisonLegend>
                <span>· Bold text is the stronger side</span>
              </ComparisonLegend>
            </div>
            <p className="src">
              Claims on this page were checked {COMPETITOR_VERSIONS_CHECKED_AT} against{" "}
              {competitorName} {COMPETITOR_VERSIONS[competitorTool]}. Re-checked at every release
              cut.
            </p>
          </div>
        </section>

        <section className="cs" aria-labelledby="cmp-d">
          <div className="wrap">
            <div className="sec-h">
              <h2 className="title" id="cmp-d">
                Key Differentiators
              </h2>
              <p className="sub">
                {highlightsSubheading ?? `What we built that ${competitorName} doesn't cover.`}
              </p>
            </div>
            <ul className="cards3">
              {highlights.map((item) => (
                <li key={item.title} className="hc">
                  <div className="hh">
                    <span className="tn">
                      <Icon name={item.icon} />
                    </span>
                    <h3>{item.title}</h3>
                  </div>
                  <p>{item.description}</p>
                </li>
              ))}
            </ul>
          </div>
        </section>

        <section className="cs" aria-labelledby="cmp-m">
          <div className="wrap">
            <div className="mig">
              <span className="tn">
                <Icon name="clock-counter-clockwise" />
              </span>
              <div className="migc">
                <h2 id="cmp-m">{migrationTitle}</h2>
                <p>{migrationDescription}</p>
                <a
                  className="btn"
                  href={
                    migrationGuide
                      ? `/docs/migration#${migrationGuide}`
                      : "/docs/getting-started#installation"
                  }
                >
                  <Icon name="book-open" />
                  {migrationGuide ? "Read the migration guide" : "Follow the installation guide"}
                </a>
              </div>
            </div>
          </div>
        </section>

        <section className="cs last" aria-labelledby="cmp-cta">
          <div className="wrap">
            <div className="cta2">
              <h2 id="cmp-cta">{`Ready to try ${SITE_CONFIG.name}?`}</h2>
              <p>
                Default-deny, MIT, no SaaS required. Drop it in front of your socket in minutes.
              </p>
              <div className="ctas">
                <TrackedLink
                  className="btn primary"
                  href={GITHUB_URL}
                  ctaId="github_repository"
                  placement="comparison"
                  target="_blank"
                  rel="noopener noreferrer"
                >
                  <Icon name="github-logo" />
                  View on GitHub
                </TrackedLink>
                <TrackedLink className="btn" href="/docs" ctaId="docs_root" placement="comparison">
                  <Icon name="book-open" />
                  Documentation
                </TrackedLink>
              </div>
            </div>
          </div>
        </section>
      </MarketingShell>
    </>
  );
}
