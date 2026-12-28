"use client";

import { usePathname } from "next/navigation";
import { type KeyboardEvent, type ReactNode, useState } from "react";
import { CopyButton } from "@/components/copy-button";
import { Icon, type IconName } from "@/components/icon";
import { TrackedLink } from "@/components/tracked-link";
import { captureCta } from "@/lib/analytics";
import { SITE_CONFIG } from "@/lib/site-config";

type Tab = "quick" | "secure";

const TABS: { id: Tab; label: string; icon: IconName }[] = [
  { id: "quick", label: "Quick", icon: "lightning" },
  { id: "secure", label: "Secure", icon: "shield-check" },
];

const K = ({ children }: { children: ReactNode }) => <span className="y-k">{children}</span>;
const V = ({ children }: { children: ReactNode }) => <span className="y-v">{children}</span>;
const C = ({ children }: { children: ReactNode }) => <span className="y-c">{children}</span>;

function Quick({ onCopy }: { onCopy: () => void }) {
  return (
    <div className="code" onCopy={onCopy}>
      <div className="lab">
        <Icon name="terminal-window" />
        Quick start · docker run
        <CopyButton label="docker run command" onCopied={onCopy} />
      </div>
      <pre>
        <code>
          <C>$</C> <V>docker run</V> -d \{"\n"}
          {"  "}--name sockguard \{"\n"}
          {"  "}--read-only --cap-drop ALL \{"\n"}
          {"  "}--security-opt no-new-privileges:true \{"\n"}
          {"  "}--group-add "$DOCKER_SOCK_GID" \{"\n"}
          {"  "}-v /var/run/docker.sock:/var/run/docker.sock:ro \{"\n"}
          {"  "}-v sockguard-socket:/var/run/sockguard \{"\n"}
          {"  "}-e SOCKGUARD_LISTEN_SOCKET=/var/run/sockguard/sockguard.sock \{"\n"}
          {"  "}
          <V>{SITE_CONFIG.dockerImage}</V>
        </code>
      </pre>
    </div>
  );
}

function ComposeFile({ onCopy }: { onCopy: () => void }) {
  return (
    <div className="code" onCopy={onCopy}>
      <div className="lab">
        <Icon name="terminal-window" />
        docker-compose.yml · template
        <CopyButton label="docker-compose.yml" onCopied={onCopy} />
      </div>
      <pre>
        <code>
          <K>services</K>:{"\n"}
          {"  "}
          <K>sockguard</K>:{"\n"}
          {"    "}
          <K>image</K>: <V>{SITE_CONFIG.dockerImage}:latest</V>
          {"\n"}
          {"    "}
          <K>restart</K>: <V>unless-stopped</V>
          {"\n"}
          {"    "}
          <K>read_only</K>: <V>true</V>
          {"\n"}
          {"    "}
          <K>cap_drop</K>:{"\n"}
          {"      "}- ALL{"\n"}
          {"    "}
          <K>security_opt</K>:{"\n"}
          {"      "}- no-new-privileges:true{"\n"}
          {"    "}
          <K>group_add</K>:{"\n"}
          {"      "}- &quot;${"{"}DOCKER_SOCK_GID:?set to the GID of /var/run/docker.sock{"}"}&quot;
          {"\n"}
          {"    "}
          <K>volumes</K>:{"\n"}
          {"      "}- /var/run/docker.sock:/var/run/docker.sock:ro{"\n"}
          {"      "}- ./sockguard.yaml:/etc/sockguard/sockguard.yaml:ro{"\n"}
          {"      "}- sockguard-socket:/var/run/sockguard{"\n"}
          {"    "}
          <K>environment</K>:{"\n"}
          {"      "}- SOCKGUARD_LISTEN_SOCKET=/var/run/sockguard/sockguard.sock{"\n"}
          {"\n"}
          {"  "}
          <K>your-app</K>:{"\n"}
          {"    "}
          <K>image</K>: &quot;$&#123;APP_IMAGE:?set APP_IMAGE to your client image&#125;&quot;{"\n"}
          {"    "}
          <C># The filtered socket accepts UID 65532 or root by default.</C>
          {"\n"}
          {"    "}
          <K>depends_on</K>:{"\n"}
          {"      "}- sockguard{"\n"}
          {"    "}
          <K>volumes</K>:{"\n"}
          {"      "}- sockguard-socket:/var/run/sockguard:ro{"\n"}
          {"    "}
          <K>environment</K>:{"\n"}
          {"      "}- DOCKER_HOST=unix:///var/run/sockguard/sockguard.sock{"\n"}
          {"\n"}
          <K>volumes</K>:{"\n"}
          {"  "}
          <K>sockguard-socket</K>:
        </code>
      </pre>
    </div>
  );
}

function PolicyFile() {
  const rule = (path: string) => (
    <>
      {"  "}- match: {"{"} method: GET, path: <V>&quot;{path}&quot;</V> {"}"}
      {"\n"}
      {"    "}
      <K>action</K>: <V>allow</V>
      {"\n"}
    </>
  );
  return (
    <div className="code" style={{ marginTop: 12 }}>
      <div className="lab">
        <Icon name="file-code" />
        sockguard.yaml
        <CopyButton label="sockguard.yaml" />
      </div>
      <pre>
        <code>
          <C># Default-deny: any request not matched below gets a 403.</C>
          {"\n"}
          <K>rules</K>:{"\n"}
          {rule("/_ping")}
          {rule("/version")}
          {rule("/containers/json")}
          {rule("/containers/*/json")}
          {"  "}- match: {"{"} method: GET, path: <V>&quot;/events&quot;</V> {"}"}
          {"\n"}
          {"    "}
          <K>action</K>: <V>allow</V>
        </code>
      </pre>
    </div>
  );
}

const SOCKET_GID: { platform: string; note: string; command: string }[] = [
  {
    platform: "Docker Engine on Linux",
    note: "",
    command: "export DOCKER_SOCK_GID=$(stat -Lc '%g' /var/run/docker.sock)",
  },
  {
    platform: "Docker Desktop for Linux",
    note: "The host CLI uses ~/.docker/desktop/docker.sock. This reads the group of the socket these examples mount inside the VM.",
    command:
      "export DOCKER_SOCK_GID=$(docker --context desktop-linux run --rm --network none --user 65532:65532 -v /var/run/docker.sock:/var/run/docker.sock:ro busybox:1.37 stat -c '%g' /var/run/docker.sock)",
  },
  {
    platform: "Docker Desktop on macOS",
    note: "First turn on “Allow the default Docker socket to be used” in Settings > Advanced.",
    command: "export DOCKER_SOCK_GID=$(stat -Lf '%g' /var/run/docker.sock)",
  },
];

function SocketGroup() {
  return (
    <div className="gid">
      <p className="note">
        Set DOCKER_SOCK_GID to the group of your Docker socket. Run the command for your platform.
      </p>
      {SOCKET_GID.map(({ platform, note, command }) => (
        <div key={platform}>
          {note ? <p className="note">{note}</p> : null}
          <div className="code cmd">
            <div className="lab">
              <Icon name="terminal-window" />
              {platform}
              <CopyButton label={`command for ${platform}`} />
            </div>
            <pre>
              <code>{command}</code>
            </pre>
          </div>
        </div>
      ))}
    </div>
  );
}

export function GetStarted() {
  const [tab, setTab] = useState<Tab>("quick");
  const pathname = usePathname();

  const activate = (id: Tab, focus = false) => {
    setTab(id);
    captureCta(pathname, "install_tab", "get_started");
    if (focus) document.getElementById(`tab-${id}`)?.focus();
  };

  const onKeyDown = (e: KeyboardEvent<HTMLDivElement>) => {
    const i = TABS.findIndex((t) => t.id === tab);
    let next = -1;
    if (e.key === "ArrowRight") next = (i + 1) % TABS.length;
    else if (e.key === "ArrowLeft") next = (i - 1 + TABS.length) % TABS.length;
    else if (e.key === "Home") next = 0;
    else if (e.key === "End") next = TABS.length - 1;
    if (next < 0) return;
    e.preventDefault();
    activate(TABS[next].id, true);
  };

  return (
    <>
      <div className="tabs" role="tablist" aria-label="Install method" onKeyDown={onKeyDown}>
        {TABS.map((t) => (
          <button
            key={t.id}
            id={`tab-${t.id}`}
            type="button"
            role="tab"
            aria-selected={tab === t.id}
            aria-controls={`panel-${t.id}`}
            tabIndex={tab === t.id ? 0 : -1}
            onClick={() => activate(t.id)}
          >
            <Icon name={t.icon} />
            {t.label}
          </button>
        ))}
      </div>
      <SocketGroup />
      <noscript>
        <style>{"#panel-secure[hidden]{display:block;margin-top:24px}"}</style>
      </noscript>
      <div id="panel-quick" role="tabpanel" aria-labelledby="tab-quick" hidden={tab !== "quick"}>
        <Quick onCopy={() => captureCta(pathname, "install_quick", "get_started")} />
        <p className="note t-warning">
          <span className="chip">
            <Icon name="warning" />
            Heads up
          </span>
          This example uses the default policy. Use the Secure tab to define rules for your app.
        </p>
      </div>
      <div id="panel-secure" role="tabpanel" aria-labelledby="tab-secure" hidden={tab !== "secure"}>
        <p className="note" style={{ marginBottom: 12 }}>
          <span>
            Save the policy below as <code>sockguard.yaml</code> beside{" "}
            <code>docker-compose.yml</code>. Make sure UID 65532 can read the policy file. Restart
            Sockguard after each policy edit.
          </span>
        </p>
        <ComposeFile onCopy={() => captureCta(pathname, "install_secure", "get_started")} />
        <PolicyFile />
        <p className="note t-success">
          <span className="chip">
            <Icon name="shield-check" />
            Scoped
          </span>
          Set APP_IMAGE to your client image. Run the client as UID 65532 or root to access the
          filtered socket. Before you allow builds, image loads or <code>docker cp</code>, add{" "}
          <TrackedLink
            href="/docs/request-body-policy#temporary-storage-for-uploads"
            ctaId="docs_root"
            placement="get_started"
          >
            temporary storage for uploads
          </TrackedLink>
          .{" "}
          <TrackedLink href="/docs/configuration" ctaId="docs_root" placement="get_started">
            Full configuration docs →
          </TrackedLink>
        </p>
      </div>
      <p className="note">
        <TrackedLink
          href="/docs/getting-started#installation"
          ctaId="docs_root"
          placement="get_started"
        >
          Install with Helm, a release binary, or go install →
        </TrackedLink>
      </p>
    </>
  );
}
