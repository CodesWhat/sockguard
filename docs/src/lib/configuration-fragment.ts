import { BASE_PATH } from "@/lib/site-config";

export function redirectLegacyFragment(hash: string) {
  const { location } = window;
  const configurationPath = `${BASE_PATH}/configuration`;
  if (!hash || location.pathname.replace(/\/$/, "") !== configurationPath) return;

  let target: URL;
  try {
    const id = decodeURIComponent(hash.slice(1));
    const link = document.getElementById(id);
    if (!(link instanceof HTMLAnchorElement) || !link.hasAttribute("data-config-guide")) return;
    target = new URL(link.href);
  } catch {
    return;
  }

  if (
    target.origin !== location.origin ||
    !target.pathname.startsWith(`${BASE_PATH}/`) ||
    target.pathname.replace(/\/$/, "") === configurationPath
  ) {
    return;
  }
  target.search = location.search;
  location.replace(target.href);
}
