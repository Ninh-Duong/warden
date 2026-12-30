import { api } from "../api";
import { useText } from "../i18n";
import type { Standard } from "../standards";

/** The official rules behind a finding. Without one, it says so instead of naming a rule that does not fit. */
export function Violates({ standards, plain }: { standards: Standard[]; plain?: boolean }) {
  const m = useText();
  if (!standards.length) return <p className="violates muted">{m.detail.recommendation}</p>;
  return (
    <p className="violates">
      {!plain && <span className="muted">{m.detail.violates}: </span>}
      {standards.map((s, i) => (
        <span key={s.code}>
          {i > 0 && "; "}
          <button className="link" title={s.url} onClick={() => void api.openLink(s.url)}>{s.code}: {s.name}</button>
        </span>
      ))}
    </p>
  );
}
