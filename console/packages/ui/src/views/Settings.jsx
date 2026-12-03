import { useConsole } from "../console/context.jsx";
import { visible } from "../console/registry.js";
import { MODE } from "../data/index.js";

/* The Settings page shows the sections registered for this edition
 * (createConsole's settingsSections), each when its show(ctx) allows. */
export default function Settings({ data, refresh }) {
  const ctx = useConsole();
  const sections = visible(ctx.settingsSections, ctx);
  return (
    <div className="view-inner">
      <div className="page-head">
        <div className="ph-top">
          <div>
            <span className="eyebrow">Account · console</span>
            <h1>Settings</h1>
            <p className="lead">{ctx.settingsIntro || "How this console is set up."}</p>
          </div>
          {MODE === "live" && ctx.capabilities.setup && <a className="btn sm" href="#/setup">Run setup again</a>}
        </div>
      </div>
      {sections.map(({ id, component: Section }) => <Section key={id} data={data} refresh={refresh} />)}
    </div>
  );
}
