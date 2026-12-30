import { useEffect, useRef, useState } from "react";
import { api, type Candidate, folderOf, nameOf } from "../api";
import { fill, useText } from "../i18n";

interface Props {
  folder: string;
  onOther: () => void;
  onAdd: (paths: string[], scan: boolean) => void;
  onClose: () => void;
}

/** Shows what is in a folder and lets the user choose. Nothing is added before that. */
export function AddRepos({ folder, onOther, onAdd, onClose }: Props) {
  const m = useText();
  const box = useRef<HTMLDialogElement>(null);
  const [found, setFound] = useState<Candidate[]>();
  const [failed, setFailed] = useState(false);
  const [picked, setPicked] = useState<Set<string>>(new Set());
  const [text, setText] = useState("");

  useEffect(() => { if (!box.current?.open) box.current?.showModal(); }, []);
  useEffect(() => {
    let current = true;
    void api.find(folder).then(
      (list) => {
        if (!current) return;
        const free = list.filter((c) => !c.listed);
        setFound(list.sort((a, b) => a.path.localeCompare(b.path)));
        if (free.length === 1) setPicked(new Set([free[0].path])); // nothing to choose from
      },
      () => { if (current) setFailed(true); },
    );
    return () => { current = false; };
  }, [folder]);

  const shown = (found ?? []).filter((c) => c.path.toLowerCase().includes(text.toLowerCase()));
  const free = shown.filter((c) => !c.listed);
  const all = free.length > 0 && free.every((c) => picked.has(c.path));
  const tick = (paths: string[], on: boolean) => {
    const next = new Set(picked);
    for (const p of paths) if (on) next.add(p); else next.delete(p);
    setPicked(next);
  };

  return (
    <dialog ref={box} aria-labelledby="add-title" onClose={onClose}>
      <h2 id="add-title">{m.add.title}</h2>
      <div className="add-folder">
        <code>{folder}</code>
        <button onClick={onOther}>{m.add.other}</button>
      </div>
      <p className="muted" role="status">
        {failed ? m.add.failed
          : !found ? m.add.looking
          : !found.length ? m.add.none
          : found.every((c) => c.listed) ? m.add.allListed
          : fill(m.add.found, { n: found.length })}
      </p>
      {found && found.length > 0 && (
        <>
          {found.length > 8 && <input type="search" placeholder={m.repos.search} aria-label={m.repos.search} value={text} onChange={(e) => setText(e.target.value)} />}
          {free.length > 1 && (
            <label className="add-all">
              <input type="checkbox" checked={all} onChange={(e) => tick(free.map((c) => c.path), e.target.checked)} /> {fill(m.add.all, { n: free.length })}
            </label>
          )}
          <ul className="add-list">
            {shown.map((c) => (
              <li key={c.path}>
                <label>
                  <input type="checkbox" disabled={c.listed} checked={c.listed || picked.has(c.path)} onChange={(e) => tick([c.path], e.target.checked)} />
                  <span>
                    <strong>{nameOf(c)}</strong>
                    {!c.is_git && <span className="tag">{m.repos.noGit}</span>}
                    {c.listed && <span className="tag">{m.add.listed}</span>}
                    {!c.listed && c.scanned && <span className="tag">{m.add.scanned}</span>}
                    <span className="muted path">{folderOf(c)}</span>
                  </span>
                </label>
              </li>
            ))}
          </ul>
        </>
      )}
      <div className="add-end">
        <button onClick={() => box.current?.close()}>{m.common.cancel}</button>
        <button disabled={!picked.size} onClick={() => onAdd([...picked], false)}>{m.add.only}</button>
        <button className="primary" disabled={!picked.size} onClick={() => onAdd([...picked], true)}>{picked.size ? fill(m.add.scan, { n: picked.size }) : m.add.scanNone}</button>
      </div>
    </dialog>
  );
}
