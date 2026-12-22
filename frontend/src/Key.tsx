import { useEffect, useRef, useState, type FormEvent } from "react";
import { api, errorText } from "./api";
import { withYear } from "./lib";
import { Icon } from "./ui";

interface Saved { saved: boolean; login: string | null; expires: string | null }

// GitHub fills in its form from these: a key that can only read, for 90 days.
const NEW_KEY = "https://github.com/settings/personal-access-tokens/new?" + new URLSearchParams({
  name: "RepoDoctor", description: "Lets RepoDoctor on my computer read the repositories I choose.", expires_in: "90", contents: "read",
});
const MY_KEYS = "https://github.com/settings/personal-access-tokens";

/** The key for private repositories. The page sends it once and never gets it back. */
export function Key() {
  const [state, setState] = useState<Saved | null>(null);
  const [text, setText] = useState("");
  const [problem, setProblem] = useState<string | null>(null);
  const [sending, setSending] = useState(false);
  const [removed, setRemoved] = useState(false);
  const field = useRef<HTMLInputElement>(null);
  const note = useRef<HTMLParagraphElement>(null);

  useEffect(() => { api<Saved>("/api/key").then(setState, () => {}); }, []);
  if (!state) return null;

  const old = !!state.expires && state.expires < new Date().toISOString().slice(0, 10);

  async function save(event: FormEvent) {
    event.preventDefault();
    if (sending) return;
    setSending(true);
    setProblem(null);
    try {
      setState(await api<Saved>("/api/key", { method: "PUT", body: JSON.stringify({ key: text }) }));
      setText("");
      setRemoved(false);
      setTimeout(() => note.current?.focus());
    } catch (error) {
      setProblem(errorText(error));
      field.current?.focus();
    } finally {
      setSending(false);
    }
  }

  async function remove() {
    setProblem(null);
    try {
      await api("/api/key", { method: "DELETE" });
      setState({ saved: false, login: null, expires: null });
      setRemoved(true);
      setTimeout(() => note.current?.focus());
    } catch (error) {
      setProblem(errorText(error));
    }
  }

  const removal = <button type="button" className="btn" onClick={() => void remove()}>Remove the key</button>;
  const alert = problem && <p id="key-problem" role="alert" className="error small"><Icon name="warn" className="s" />{problem}</p>;
  if (state.saved && !old) {
    return (
      <div className="private">
        <Icon name="key" className="s" />
        <p ref={note} tabIndex={-1} className="small grow">
          <b>Private repositories are on.</b> RepoDoctor can read the ones you chose on GitHub, with the key of {state.login}
          {state.expires ? `, until ${withYear(state.expires)}.` : "."}
        </p>
        {removal}
        {alert}
      </div>
    );
  }
  return (
    <>
      {removed && (
        <p ref={note} tabIndex={-1} className="small private">
          <span>The key is deleted on this computer. <a href={MY_KEYS} target="_blank" rel="noreferrer">Delete it on GitHub too</a></span>
        </p>
      )}
      <details className="changed key" open={old || undefined}>
        <summary><Icon name="right" className="s" /><Icon name="key" className="s" />{old ? "Your GitHub key has expired" : "Check a private repository"}</summary>
        <p className="soft small">You make a key on GitHub that can only read, and only the repositories you choose.</p>
        <ol className="small">
          <li><a className="btn" href={NEW_KEY} target="_blank" rel="noreferrer">Open the key page on GitHub<Icon name="out" /></a></li>
          <li>There, choose <b>Only select repositories</b>, and pick yours. Leave the rest as it is, and select <b>Generate token</b>. For a repository of an organization, choose it first as <b>Resource owner</b>.</li>
          <li>
            <form onSubmit={(event) => void save(event)} noValidate>
              <label htmlFor="key">Copy the key and paste it here</label>
              <div className="line">
                <input ref={field} id="key" type="password" className="field" value={text} onChange={(e) => setText(e.target.value)}
                  autoComplete="off" spellCheck={false} placeholder="github_pat_..." aria-invalid={!!problem}
                  aria-describedby={problem ? "key-problem" : undefined} />
                <button className="btn main" disabled={sending || !text.trim()}>Save the key</button>
              </div>
              {alert}
            </form>
          </li>
        </ol>
        <p className="soft small">Windows stores the key for your account on this computer. RepoDoctor uses it only for repositories that are not public. The package names and versions of a private project are sent to osv.dev too.</p>
        {old && <p className="row end">{removal}</p>}
      </details>
    </>
  );
}
