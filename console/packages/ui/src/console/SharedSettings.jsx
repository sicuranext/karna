import { Icon } from "../components/icons.jsx";

/* Settings sections every edition has: they show what the dashboard payload
 * reports, and change nothing. */

export function RedisSection({ data }) {
  const r = data.redis;
  return (
    <div className="card" style={{ marginBottom: "var(--gap)" }}>
      <div className="card-head"><div className="ct">Redis backend</div><span className={"tag dot " + (r.inspect_enabled ? "success" : "")}>{r.inspect_enabled ? "inspection on" : "not in use"}</span></div>
      <div className="dlist">
        <div className="between"><span className="hint">Host</span><span className="mono" style={{ fontSize: 12.5 }}>{r.host}:{r.port}</span></div>
        <div className="between"><span className="hint">Database</span><span className="mono tnum">{r.database}</span></div>
        <div className="between"><span className="hint">redis_inspect_enabled</span><span className="tag">{r.inspect_enabled ? "on" : "off"}</span></div>
        <div className="between"><span className="hint">redis_on_error</span><span className="mono">{r.on_error}</span></div>
        <div className="between"><span className="hint">Timeout / pool</span><span className="mono tnum">{r.timeout_ms}ms · {r.keepalive_pool_size}</span></div>
      </div>
      <p className="hint" style={{ marginTop: 14 }}>Counters and rate limits persist in Redis — no per-worker drift, no shared-dict eviction surprises. The console reports the configured backend; live connectivity is owned by the Kong workers (per-worker pools), not measured here.</p>
    </div>
  );
}

export function EventStoreSection({ data }) {
  return (
    <div className="card flush" style={{ marginBottom: "var(--gap)" }}>
      <div className="card-head" style={{ padding: "var(--card-pad) var(--card-pad) 14px" }}>
        <div><div className="ct">Audit log store</div><div className="cs" style={{ marginTop: 3 }}>where this console reads events from · audit v2</div></div>
      </div>
      <table className="tbl">
        <thead><tr><th>Source</th><th>Detail</th><th>Format</th><th className="right">Status</th></tr></thead>
        <tbody>
          {data.logSources.map((s) => (
            <tr key={s.id}>
              <td className="row" style={{ gap: 10 }}><Icon name="server" size={15} /><span style={{ fontWeight: 500 }}>{s.name}</span></td>
              <td className="mono hint">{s.detail}</td>
              <td className="hint">{s.format}</td>
              <td className="right"><span className={"tag dot " + (s.on ? "success" : "")}>{s.on ? "active" : "off"}</span></td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
