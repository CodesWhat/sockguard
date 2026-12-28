"use client";

import { useEffect } from "react";
import { redirectLegacyFragment } from "@/lib/configuration-fragment";

export function ConfigurationFragmentRedirect() {
  useEffect(() => {
    redirectLegacyFragment(window.location.hash);
  }, []);

  return null;
}
