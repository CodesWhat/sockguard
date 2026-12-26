import { COMPETITOR_VERSIONS } from "../src/app/data/comparison-rows";
import { expect, test } from "./fixtures";

test("the desktop mascot shifts toward the headline starting at 1100px", async ({ page }) => {
  await page.setViewportSize({ width: 1099, height: 900 });
  await page.goto("/");
  const mascot = page.locator(".hero .heroobj");
  await expect(mascot).toHaveCSS("translate", "none");

  await page.setViewportSize({ width: 1100, height: 900 });
  await expect(mascot).toHaveCSS("translate", /^-55px(?: 0px)?$/);
});

test("mobile documentation wraps below the first actions as a text link", async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 900 });
  await page.goto("/");
  const hero = page.locator(".hero");
  const first = hero.getByRole("link", { name: "Get started" });
  const second = hero.getByRole("link", { name: "View on GitHub" });
  const docs = hero.getByRole("link", { name: "Documentation" });
  await expect(docs).toHaveAttribute("href", "/docs");
  await expect(docs).toHaveCSS("text-decoration-line", "underline");
  await expect(docs).toHaveCSS("text-underline-offset", "4px");
  await expect(docs).toHaveCSS("border-top-width", "0px");
  await expect(docs).toHaveCSS("padding-inline-start", "0px");

  const [firstBox, secondBox, docsBox] = await Promise.all(
    [first, second, docs].map((action) => action.boundingBox()),
  );
  expect(docsBox?.x).toBe(firstBox?.x);
  expect(docsBox?.y ?? 0).toBeGreaterThan(secondBox?.y ?? 0);
});

test("YorvoGate keeps scope and sources in a keyboard-operable disclosure", async ({ page }) => {
  await page.goto("/compare/yorvogate");
  const hero = page.locator(".cmp-hero");
  await expect(
    hero.getByText(
      "Sockguard is a YorvoGate alternative that checks Docker requests against client policies. YorvoGate scopes each client to its own Compose project. Both support operator approvals.",
      { exact: true },
    ),
  ).toBeVisible();
  await expect(hero.getByText("YorvoGate: Active")).toHaveCount(0);
  await expect(
    page.getByText("Here's how we compare on the features that matter most."),
  ).toHaveCount(0);

  const details = hero.locator("details");
  const summary = details.locator("summary");
  const version = COMPETITOR_VERSIONS.yorvogate;
  const releaseNotes = details.getByRole("link", { name: `YorvoGate ${version} release notes` });
  await expect(summary).toHaveText("Versions, scope and sources");
  await expect(releaseNotes).toBeHidden();
  await summary.focus();
  await summary.press("Enter");
  await expect(releaseNotes).toBeVisible();
  await expect(releaseNotes).toHaveAttribute(
    "href",
    `https://github.com/yorvolabs/yorvogate/releases/tag/${version}`,
  );

  await page.goto("/compare/tecnativa");
  await expect(page.locator(".cmp-hero").getByText("Sockguard: Active")).toBeVisible();
});

test("the docs roadmap expands each historical line without losing release anchors", async ({
  page,
}) => {
  await page.goto("/docs/roadmap#shipped-in-v233");
  await expect(page.getByRole("heading", { name: "Shipped in v2.3.3" })).toHaveAttribute(
    "id",
    "shipped-in-v233",
  );
  const v23 = page.locator("details").filter({ hasText: "v2.3 release summary" });
  const v22 = page.locator("details").filter({ hasText: "v2.2 release summary" });
  await expect(v23).toHaveJSProperty("open", false);
  await expect(v22).toHaveJSProperty("open", false);

  await v23.locator("summary").press("Enter");
  await expect(v23.getByText("The v2.3 line shipped", { exact: false })).toBeVisible();
  await expect(v22).toHaveJSProperty("open", false);

  await v22.locator("summary").click();
  await expect(v22.getByText("whose final release is v2.2.11", { exact: false })).toBeVisible();
});
