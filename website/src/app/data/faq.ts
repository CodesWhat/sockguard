export const faqItems: Array<{
  question: string;
  answer: string;
  links?: Array<{ label: string; href: string }>;
}> = [
  {
    question: "Is this the same project as Buildkite's Sockguard?",
    answer:
      "CodesWhat develops and maintains this Sockguard at getsockguard.com, with source code at github.com/CodesWhat/sockguard. Buildkite's Sockguard is a separate project that was archived in 2021. The documentation, releases, and container images on this site belong to CodesWhat's project.",
    links: [
      { label: "Sockguard website", href: "https://www.getsockguard.com" },
      { label: "CodesWhat/sockguard", href: "https://github.com/CodesWhat/sockguard" },
    ],
  },
  {
    question: "What is Sockguard and how does the default-deny model work?",
    answer:
      "Sockguard checks each request by method and path and denies it if no rule matches. It inspects the request body when a route policy or a rule requires it.",
    links: [{ label: "Start with a preset", href: "/docs/presets" }],
  },
  {
    question: "How is Sockguard different from Tecnativa's docker-socket-proxy?",
    answer:
      "Tecnativa uses environment variables to control access to groups of Docker routes. Sockguard also lets you give each client its own rules and restrict which host directories a container can mount.",
    links: [{ label: "Compare with Tecnativa", href: "/compare/tecnativa" }],
  },
  {
    question: "Does Sockguard inspect request bodies?",
    answer:
      "Yes. For example, you can let a client create containers while blocking privileged mode and limiting which host paths it can mount.",
    links: [{ label: "Configure request checks", href: "/docs/request-body-policy" }],
  },
  {
    question: "Can Sockguard listen over TCP, and is remote access secure?",
    answer:
      "Sockguard can listen on TCP, a Unix socket or both. By default, clients connecting over a non-loopback TCP address need a certificate for mutual TLS 1.3.",
    links: [{ label: "Set up mutual TLS", href: "/docs/security" }],
  },
  {
    question: "What are signed policy bundles and container image trust?",
    answer:
      "A signed policy bundle lets Sockguard verify who signed your configuration before it loads or reloads it. Image trust lets you check who signed a container image before Docker creates the container.",
    links: [
      { label: "Configure signature checks", href: "/docs/configuration#signed-policy-bundles" },
    ],
  },
  {
    question: "Is Sockguard production-ready and what license does it use?",
    answer:
      "Sockguard is MIT licensed and has been used in production since v1.0.0. Each release includes signed images, a software bill of materials and build provenance you can verify.",
    links: [{ label: "Verify a release", href: "/docs/verification" }],
  },
  {
    question: "How do I migrate from Tecnativa's docker-socket-proxy?",
    answer:
      "Point DOCKER_HOST at Sockguard and check your existing section variables against the migration guide. Broad grants such as CONTAINERS=1 include logs and file downloads, so Sockguard refuses to start unless you narrow the rules or explicitly accept that access.",
    links: [{ label: "Migrate from Tecnativa", href: "/docs/migration" }],
  },
];
