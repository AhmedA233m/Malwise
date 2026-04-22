import { useContext, useState } from "react";
import { AppContext } from "../context/AppContext";

export default function Settings() {
  const {
    darkMode, setDarkMode,
    pauseHistory, setPauseHistory,
    clearHistory,
    apiUrl, updateApiUrl
  } = useContext(AppContext);

  const [apiUrlInput, setApiUrlInput] = useState(apiUrl);
  const [apiUrlSaved, setApiUrlSaved] = useState(false);

  const handleSaveApiUrl = () => {
    if (apiUrlInput.trim()) {
      updateApiUrl(apiUrlInput.trim());
      setApiUrlSaved(true);
      setTimeout(() => setApiUrlSaved(false), 2000);
    }
  };

  return (
    <div className="page">
      <h1>Settings</h1>

      <div className="setting-row">
        <span className="setting-title">Mode</span>
        <button
          type="button"
          className={`mode-toggle ${darkMode ? "dark" : "light"}`}
          onClick={() => setDarkMode(!darkMode)}
          role="switch"
          aria-checked={darkMode}
          aria-label="Toggle mode"
        >
          <span className="mode-option" aria-hidden="true">☀</span>
          <span className="mode-option" aria-hidden="true">🌙</span>
          <span className="mode-thumb" />
        </button>
      </div>

      <div className="setting-row">
        <span className="setting-title">Pause History</span>
        <button
          type="button"
          className={`switch-toggle ${pauseHistory ? "on" : "off"}`}
          onClick={() => setPauseHistory(!pauseHistory)}
          role="switch"
          aria-checked={pauseHistory}
          aria-label="Toggle pause history"
        >
          <span className="switch-thumb" />
        </button>
      </div>

      <div className="setting-row api-url-row">
        <div className="api-url-content">
          <span className="setting-title">API Server URL</span>
          <p className="setting-hint">Configure the backend API endpoint</p>
          <div className="api-url-input-group">
            <input
              type="text"
              value={apiUrlInput}
              onChange={(e) => setApiUrlInput(e.target.value)}
              placeholder="http://localhost:8000"
              className="api-url-input"
            />
            <button
              onClick={handleSaveApiUrl}
              className={`api-url-btn ${apiUrlSaved ? 'saved' : ''}`}
            >
              {apiUrlSaved ? '✓ Saved' : 'Save'}
            </button>
          </div>
          <p className="current-url">Current: {apiUrl}</p>
        </div>
      </div>

      <button onClick={clearHistory}>Clear History</button>
    </div>
  );
}