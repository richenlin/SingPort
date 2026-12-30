import { BrandMark, Icon, type IconName } from "./Icon";
import { useStore, useT, type Page } from "../store";

const items: Array<{ page: Page; labelKey: string; icon: IconName }> = [
  { page: "connection", labelKey: "nav.connection", icon: "plug" },
  { page: "nodes", labelKey: "nav.nodes", icon: "nodes" },
  { page: "subscriptions", labelKey: "nav.subscriptions", icon: "rss" },
  { page: "settings", labelKey: "nav.settings", icon: "sliders" },
];

export function Rail() {
  const t = useT();
  const page = useStore((state) => state.page);
  const navigate = useStore((state) => state.navigate);
  const version = useStore((state) => state.snapshot?.version.appVersion ?? import.meta.env.VITE_APP_VERSION);

  return (
    <aside className="rail" aria-label={t("nav.workspace")}>
      <div className="brand">
        <span className="brand-mark">
          <BrandMark />
        </span>
        <span className="brand-name">SingPort</span>
      </div>

      <div className="rail-label">{t("nav.workspace")}</div>
      <nav className="rail-nav">
        {items.map((item) => (
          <button
            key={item.page}
            type="button"
            className={item.page === "settings" ? "nav-item rail-settings" : "nav-item"}
            aria-current={page === item.page ? "page" : undefined}
            onClick={() => navigate(item.page)}
          >
            <Icon name={item.icon} size={17} />
            <span>{t(item.labelKey)}</span>
          </button>
        ))}
      </nav>

      <div className="rail-foot">
        <div className="rail-note">
          {t("nav.build")} {version} · M4
        </div>
      </div>
    </aside>
  );
}
