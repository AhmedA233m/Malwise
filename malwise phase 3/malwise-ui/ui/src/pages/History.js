import { useContext, useState } from "react";
import { AppContext } from "../context/AppContext";
import "./History.css";

export default function History() {
  const { history, clearHistory } = useContext(AppContext);
  const [filterType, setFilterType] = useState("all"); // all, malware, benign
  const [sortBy, setSortBy] = useState("date"); // date, confidence

  // Filter history
  const filtered = history.filter(item => {
    if (filterType === "all") return true;
    const pred = (item.prediction || item.label || "").toLowerCase();
    return pred.includes(filterType);
  });

  // Sort history
  const sorted = [...filtered].sort((a, b) => {
    if (sortBy === "date") {
      return new Date(b.date) - new Date(a.date);
    }
    if (sortBy === "confidence") {
      return (b.confidence || 0) - (a.confidence || 0);
    }
    return 0;
  });

  const getPredictionColor = (prediction) => {
    const pred = (prediction || "").toLowerCase();
    if (pred.includes("malware")) return "malware";
    if (pred.includes("benign")) return "benign";
    return "unknown";
  };

  const getRiskColor = (risk) => {
    const r = (risk || "").toLowerCase();
    if (r === "high") return "high";
    if (r === "medium") return "medium";
    return "low";
  };

  return (
    <div className="page">
      <h1>Scan History</h1>

      <div className="history-controls">
        <div className="control-group">
          <label>Filter:</label>
          <select
            value={filterType}
            onChange={(e) => setFilterType(e.target.value)}
            className="filter-select"
          >
            <option value="all">All Results</option>
            <option value="malware">Malware Only</option>
            <option value="benign">Benign Only</option>
          </select>
        </div>

        <div className="control-group">
          <label>Sort By:</label>
          <select
            value={sortBy}
            onChange={(e) => setSortBy(e.target.value)}
            className="filter-select"
          >
            <option value="date">Most Recent First</option>
            <option value="confidence">Highest Confidence</option>
          </select>
        </div>

        <button
          onClick={clearHistory}
          className="clear-btn"
          disabled={history.length === 0}
        >
          Clear All
        </button>
      </div>

      {sorted.length === 0 ? (
        <div className="empty-state">
          <p>No scan history yet. Upload and scan a file to get started.</p>
        </div>
      ) : (
        <div className="history-list">
          {sorted.map((item, i) => (
            <div key={i} className="history-card">
              <div className="history-header">
                <div className="prediction-badge">
                  <span className={`pred-icon pred-${getPredictionColor(item.prediction)}`}>
                    {getPredictionColor(item.prediction) === "malware" ? "⚠" : "✓"}
                  </span>
                  <span className={`pred-text ${getPredictionColor(item.prediction)}`}>
                    {(item.prediction || item.label || "Unknown").toUpperCase()}
                  </span>
                </div>

                <div className={`risk-badge risk-${getRiskColor(item.risk)}`}>
                  {(item.risk || "Unknown").toUpperCase()}
                </div>
              </div>

              <div className="history-content">
                <div className="file-info">
                  <p className="file-name">{item.file || item.fileName || "Unknown"}</p>
                  <p className="analysis-time">{item.date}</p>
                </div>

                <div className="metrics">
                  <div className="metric">
                    <span className="metric-label">Confidence</span>
                    <span className="metric-value">{item.confidence || 0}%</span>
                  </div>
                  {item.risk && (
                    <div className="metric">
                      <span className="metric-label">Risk</span>
                      <span className={`metric-value risk-${getRiskColor(item.risk)}`}>
                        {item.risk}
                      </span>
                    </div>
                  )}
                </div>
              </div>

              <div className="history-footer">
                <button className="details-btn">View Details →</button>
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}